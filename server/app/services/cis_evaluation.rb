# Evaluates CIS-aligned rules on hosts and stores the results (P2-S06, FR-2.2, DEC-12). Agents are never
# involved: a host is evaluated from its latest config snapshot and the os of its inventory, by the pure
# CisRules::Evaluator. Run by CisEvaluationJob after a new config snapshot or a change of operating system (that
# host, every rule), and after a rule is created, edited, enabled, or disabled (every host, that rule).
#
# - One CisResult per host and rule that can apply to it, always naming the rule version and the snapshot used. A
#   disabled rule is not_evaluated, as is every rule on a host that has sent no config report, or that was re-enrolled and
#   whose new machine has not sent its inventory and config report (HostEvidence, #430).
# - A rule whose applies_to cannot match the host's os (a Debian host and an Ubuntu rule) gets no row and no history
#   (UB-CIS-SKIP, ADR 0036 section 7): readers derive what it would have stored from the host's os (stored?, derived).
#   A host whose os is unknown gets a row for every rule, since nothing says the rule cannot apply. When a rule stops
#   applying (the host's os changed, or the rule's applies_to was edited), its row is deleted, and a CisResultChange
#   to the derived result is kept only where the row held a real result (pass, fail, or not_readable).
# - A CisResultChange is written only when the result changes (pass to fail, fail to not_readable, ...), never
#   for the same result with another observed value, so running evaluation again writes no history.
# - A re-enrollment writes none either (#430): the results become not_evaluated while the host waits for its new machine,
#   each row keeping the last recorded result (before_reenrollment, with "none" for no recorded one, and "disabled" for not_evaluated because the rule was), however often it is
#   re-enrolled. The next result is compared with that one, and a change from it says it follows a re-enrollment. A rule
#   that stops applying meanwhile keeps its row until then; readers derive over a not_evaluated row as over no row.
# - Hosts are evaluated in chunks, each in its own short transaction holding the chunk's host rows (FOR UPDATE in id
#   order, as AgentHostLock takes one for every agent write), so a config report in progress is waited for, never
#   half seen, and two runs for one host are serialised. Locking in id order means two runs never deadlock; a chunk
#   holds its rows for one set-based read and write, not for the whole run (#197). A chunk is sized by its work, at
#   most EVALUATIONS_PER_CHUNK host-and-rule evaluations (counting the rules that can apply to the most rules' platform,
#   not every rule: rules_per_host) and LOCK_CHUNK hosts, and then by time: each next chunk is
#   scaled so it holds its locks for about LOCK_TARGET, so a heartbeat or report waits about that long at most
#   (review of #204).
#   Idempotent: a retried or duplicated run changes nothing more.
# - The rules, the snapshots, and the time are all read once the chunk is locked, bypassing the query cache, so
#   a run that waited for the lock never writes an older rule's result over a newer one or dates a change
#   before the one it follows (review of #110).
# - Only what a result needs is read (#197): the facts the rules name, and those only on hosts where at least one
#   of the rules is enabled and applies. A host none of them applies to is not_applicable (or not_evaluated, or
#   not_readable) from its operating system and whether it has a snapshot, without reading its facts.
module CisEvaluation
  # changed_host_ids: the hosts whose shown compliance changed (a result, the rule version a failure is counted under,
  # since its severity comes from that version, or whether the results are of the latest config report, #529), for the live
  # refresh (P2-D05).
  Outcome = Data.define(:hosts, :results, :changes, :changed_host_ids)

  DISABLED = "The rule is disabled."
  NO_REPORT = "The host has not sent a config report."
  REENROLLED = "The host was re-enrolled, and its new machine has not sent its inventory and config report yet."
  NO_REPORTS = [ NO_REPORT, REENROLLED ].freeze # nothing from the host's current machine
  LATEST_SNAPSHOT = { received_at: :desc, id: :desc }.freeze # a host's latest config snapshot comes first
  OS = Arel.sql("stable -> 'os'") # the os-release id and version_id applies_to is matched against, from HostInventory
  COLUMNS = %i[host_id cis_rule_id cis_rule_version_id config_snapshot_id result observed reason evaluated_at changed_at before_reenrollment].freeze
  # The results a host can drop out from: a row holding one keeps a change to not_applicable in the history when its
  # rule stops applying; any other row (not_applicable, not_evaluated) goes with no history row.
  REAL_RESULTS = %w[pass fail not_readable].freeze
  NOT_RECORDED = "none".freeze
  RULE_DISABLED = "disabled".freeze

  module_function

  # The most hosts locked at once: a chunk is read, evaluated, and written while its rows are held.
  LOCK_CHUNK = 100
  # The most host-and-rule evaluations in one chunk: 100 hosts for one rule, 14 for the 71 Debian 13 rules, 13 for the
  # 73 Ubuntu 26.04 rules (with both files imported, too: a host is evaluated only against the rules that can apply).
  EVALUATIONS_PER_CHUNK = 1_000
  # How long a chunk should hold its host rows, in seconds; the next chunk is sized from the last one's time.
  LOCK_TARGET = 0.2

  # host_ids: the hosts to evaluate (retired hosts are skipped); rule_ids: the rules, or nil for every rule.
  # now: the evaluation time, by default the time each chunk's locks are taken.
  def evaluate!(host_ids, rule_ids: nil, now: nil)
    outcome = Hash.new(0)
    changed_host_ids = []
    return Outcome.new(hosts: 0, results: 0, changes: 0, changed_host_ids:) if rule_ids&.empty?

    ids = Host.in_fleet.where(id: host_ids).order(:id).pluck(:id)
    cap = chunk_cap(rules_per_host(rule_ids)) # read unlocked, only to size the chunks
    size = cap
    until ids.empty?
      chunk = ids.shift(size)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      CisResult.transaction do
        CisResult.uncached do
          locked = Host.lock.in_fleet.where(id: chunk).order(:id).pluck(:id) # FOR UPDATE: waits for config reports in progress
          next if locked.empty?

          # Every rule is evaluated below on what the locked hosts sent, so nothing they asked for waits any more (#529). A rule
          # change's run does not do that work.
          HostJobRequest.done!(HostJobRequest::CIS, locked) unless rule_ids
          rules = (rule_ids ? CisRule.where(id: rule_ids) : CisRule.all).includes(:current_version).order(:id).to_a
          next if rules.empty?

          written, changes, shown_changed = evaluate_hosts(locked, rules, now || Time.current)
          outcome[:hosts] += locked.size
          outcome[:results] += written
          outcome[:changes] += changes
          changed_host_ids.concat(shown_changed)
        end
      end
      size = next_chunk_size(size, Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, cap)
    end
    Outcome.new(hosts: outcome[:hosts], results: outcome[:results], changes: outcome[:changes], changed_host_ids:)
  end

  # The most hosts in a chunk for this many rules: EVALUATIONS_PER_CHUNK evaluations, at most LOCK_CHUNK hosts.
  def chunk_cap(rule_count) = (EVALUATIONS_PER_CHUNK / [ rule_count, 1 ].max).clamp(1, LOCK_CHUNK)

  # The most of these rules (every rule when nil) a host evaluates: the count for the platform the most of them can
  # apply to, so a fleet of Debian and Ubuntu hosts is chunked by one file's rules, not both. One query, unlocked, only
  # to size the chunks. A host whose os is unknown evaluates every rule; such hosts (enrolled, no inventory yet) are
  # few, and a chunk of them is cut short by LOCK_TARGET's timing.
  def rules_per_host(rule_ids)
    scope = rule_ids ? CisRuleVersion.where(id: CisRule.where(id: rule_ids).select(:current_version_id)) : CisRuleVersion.where(id: CisRule.select(:current_version_id))
    platforms = scope.pluck(:applies_to)
    return 0 if platforms.empty?

    named = platforms.flatten.group_by { |platform| platform["distribution"] }.transform_values { |entries| entries.flat_map { |entry| Array(entry["versions"]) }.uniq << nil }
    named.flat_map { |id, versions| versions.map { |version_id| platforms.count { |applies_to| CisRules::Evaluator.applies?(applies_to, { "id" => id, "version_id" => version_id }) } } }.max
  end

  # Whether the evaluator stores a row for a rule with this applies_to on a host with this os (from HostInventory): when
  # the rule can apply, or the os is unknown. Readers derive the result of the rest (derived).
  def stored?(applies_to, os) = !CisRules::Evaluator.os_known?(os) || CisRules::Evaluator.applies?(applies_to, os)

  # What the evaluator would have stored for a rule it keeps no row for on this host (stored? is false), as
  # CisEvaluation.outcome gives it: not_evaluated when the rule is disabled or the host has sent no config report
  # (reported), not_applicable otherwise. nil when the rule has a row (or will have one once evaluated).
  def derived(definition, enabled:, reported:, os:)
    return if stored?(definition.applies_to, os)

    outcome(definition, enabled:, facts: reported ? {} : nil, os:)
  end

  # Why a host with no report of its current machine is not evaluated: it sent none, or it was re-enrolled since (superseded).
  def no_report(superseded) = superseded ? REENROLLED : NO_REPORT

  # The next chunk's size, scaled from how long the last one held its locks so it takes about LOCK_TARGET.
  def next_chunk_size(size, seconds, cap) = (size * LOCK_TARGET / [ seconds, 0.001 ].max).floor.clamp(1, cap)

  # Evaluates the locked hosts with one read of each kind and one write, plus one delete when a rule stopped applying.
  # Returns how many results were written, how many changed, and the hosts whose shown compliance changed: a result,
  # the version a failure is counted under, or the config snapshot a result is from (the pages say when it is not the latest).
  def evaluate_hosts(host_ids, rules, now)
    os = HostInventory.where(host_id: host_ids).pluck(:host_id, OS).to_h
    superseded = HostEvidence.superseded_configs(host_ids) # a re-enrolled host's previous machine's reports (#430)
    snapshots = latest_snapshot_ids(host_ids).except(*superseded)
    facts = latest_facts(host_ids.select { |id| snapshots.key?(id) && needs_facts?(rules, os[id]) }, snapshots, rules)
    existing = CisResult.where(host_id: host_ids, cis_rule_id: rules.map(&:id)).index_by { |result| [ result.host_id, result.cis_rule_id ] }
    rows = []
    stale = []
    changes = []
    shown_changed = []
    host_ids.each do |host_id|
      snapshot_id = snapshots[host_id]
      # A host with a snapshot whose facts were not read needs none of them: every rule is decided before a fact is.
      host_facts = facts.fetch(host_id) { snapshot_id && {} }
      shown = false
      rules.each do |rule|
        outcome = outcome(rule.current_version, enabled: rule.enabled, facts: host_facts, os: os[host_id])
        outcome = outcome.with(reason: no_report(superseded.include?(host_id))) if outcome.reason == NO_REPORT
        before = existing[[ host_id, rule.id ]]
        recorded = recorded_result(before) # the last result in the history
        waiting = outcome.reason == REENROLLED # for the new machine's reports: nothing is recorded
        after_reenrollment = kept?(before) && outcome.result != "not_evaluated" && !before.before_reenrollment.in?([ NOT_RECORDED, "not_evaluated" ])
        unless stored?(rule.current_version.applies_to, os[host_id]) || (waiting && REAL_RESULTS.include?(recorded))
          next unless before

          # The rule stopped applying: its row goes, and only a real result leaves a change in the history.
          stale << before.id
          next unless REAL_RESULTS.include?(recorded)

          shown = true
          changes << { host_id:, cis_rule_id: rule.id, cis_rule_version_id: rule.current_version_id, config_snapshot_id: snapshot_id, from_result: recorded,
                       to_result: outcome.result, observed: nil, reason: outcome.reason, occurred_at: now, after_reenrollment: }
          next
        end
        changed = change?(before&.result, outcome.result)
        evaluated = outcome.result != "not_evaluated"
        version_id = evaluated ? rule.current_version_id : nil
        used_snapshot = evaluated ? snapshot_id : nil
        rows << { host_id:, cis_rule_id: rule.id, cis_rule_version_id: version_id, config_snapshot_id: used_snapshot, result: outcome.result,
                  observed: outcome.observed, reason: outcome.reason, evaluated_at: now, changed_at: changed ? now : before.changed_at,
                  before_reenrollment: (keep(before) if waiting) }
        shown ||= changed || (outcome.result == "fail" && before.cis_rule_version_id != version_id) || (evaluated && before.config_snapshot_id != used_snapshot)
        next if waiting || !change?(recorded, outcome.result)

        changes << { host_id:, cis_rule_id: rule.id, cis_rule_version_id: version_id, config_snapshot_id: used_snapshot, from_result: recorded,
                     to_result: outcome.result, observed: outcome.observed, reason: outcome.reason, occurred_at: now, after_reenrollment: }
      end
      shown_changed << host_id if shown
    end
    CisResult.where(id: stale).delete_all if stale.any?
    CisResult.upsert_all(rows, unique_by: %i[host_id cis_rule_id], update_only: COLUMNS - %i[host_id cis_rule_id], record_timestamps: false) if rows.any?
    CisResultChange.insert_all!(changes, record_timestamps: false) if changes.any?
    [ rows.size, changes.size, shown_changed ]
  end

  # Whether any of the rules needs the host's facts: it is enabled and applies to the host's operating system.
  def needs_facts?(rules, os)
    CisRules::Evaluator.os_known?(os) && rules.any? { |rule| rule.enabled && CisRules::Evaluator.applies?(rule.current_version.applies_to, os) }
  end

  # { host_id => id of its latest config snapshot }, for hosts that have one.
  def latest_snapshot_ids(host_ids)
    Partitions.with_set_aside(ConfigSnapshot).where(host_id: host_ids).order(:host_id, LATEST_SNAPSHOT)
                  .pluck(Arel.sql("DISTINCT ON (config_snapshots.host_id) config_snapshots.host_id"), :id).to_h
  end

  # { host_id => { fact => reported } } from the given snapshots, reading only the facts the rules name.
  def latest_facts(host_ids, snapshots, rules)
    return {} if host_ids.empty?

    names = rules.map { |rule| rule.current_version.fact }.uniq
    named = ConfigSnapshot.sanitize_sql_array([ "(SELECT COALESCE(jsonb_object_agg(fact.key, fact.value), '{}') " \
                                                "FROM jsonb_each(config_snapshots.facts) fact WHERE fact.key IN (?))", names ])
    Partitions.with_set_aside(ConfigSnapshot).where(id: host_ids.map { |id| snapshots[id] }).pluck(:host_id, Arel.sql(named)).to_h
  end

  # The result a rule definition has on a host, as stored: not_evaluated when the rule is disabled or the host
  # has sent no config report (facts nil), otherwise the evaluator's. Shared with the dry run (CisDryRun, P2-S14).
  def outcome(definition, enabled:, facts:, os:, manifest: ConfigManifest.current)
    return CisRules::Evaluator::Outcome.new(result: "not_evaluated", observed: nil, reason: DISABLED) unless enabled
    return CisRules::Evaluator::Outcome.new(result: "not_evaluated", observed: nil, reason: NO_REPORT) unless facts

    CisRules::Evaluator.call(definition, facts, os, manifest:)
  end

  # Whether the row holds a result from before a re-enrollment. Only a not_evaluated one does: a value the older code left
  # beside a newer result (after a rollback) says nothing.
  def kept?(row) = !row.nil? && row.result == "not_evaluated" && !row.before_reenrollment.nil?

  # The last result the history has for a stored row, or nil for none.
  def recorded_result(row)
    return row&.result unless kept?(row)

    { NOT_RECORDED => nil, RULE_DISABLED => "not_evaluated" }.fetch(row.before_reenrollment, row.before_reenrollment)
  end

  # What a row of a host waiting for its new machine keeps in before_reenrollment. A rule that was disabled is told from a
  # host that had sent no config report: once enabled, its next result is the new machine's, after one of the old.
  def keep(row)
    return NOT_RECORDED unless row
    return row.before_reenrollment if kept?(row)

    row.result == "not_evaluated" && row.reason == DISABLED ? RULE_DISABLED : row.result
  end

  # Whether going from the stored result (nil when there is none) to this one is a change, which is recorded.
  def change?(before, after) = before != after

  private_class_method :chunk_cap, :rules_per_host, :next_chunk_size, :evaluate_hosts, :needs_facts?, :latest_snapshot_ids, :latest_facts, :kept?, :recorded_result, :keep
end
