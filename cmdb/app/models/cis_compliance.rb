# A host's compliance summary (P2-S06, FR-2.2), from its current CIS results: how many rules passed, failed, did
# not apply, could not be read, and were not evaluated. A rule with no result for the host yet (created before
# its evaluation ran) counts as not evaluated, so the five always add up to the number of rules.
module CisCompliance
  #
  # The pass rate (P2-D02, owner decision on the P2-D01 review, Q3) is passed / (passed + failed + not readable):
  # a check that could not be read counts against the host, because "we could not look" is not a pass. Not
  # applicable and not evaluated checks are left out. nil when no check counts.
  Summary = Data.define(:passed, :failed, :not_applicable, :not_readable, :not_evaluated) do
    def total = passed + failed + not_applicable + not_readable + not_evaluated
    def counted = passed + failed + not_readable
    def attention = failed + not_readable
    def pass_rate = counted.zero? ? nil : passed.fdiv(counted)
  end

  COLUMNS = { "pass" => :passed, "fail" => :failed, "not_applicable" => :not_applicable, "not_readable" => :not_readable, "not_evaluated" => :not_evaluated }.freeze

  module_function

  # A result the evaluator keeps no row for, because its rule cannot apply to the host's os (UB-CIS-SKIP): what it
  # would have stored (CisEvaluation.derived), read like a CisResult. version is the rule's current version.
  Derived = Data.define(:result, :reason, :cis_rule_version) do
    def observed = nil
    def config_snapshot_id = nil
    def evaluated_at = nil
    def stored? = false

    # A Derived result's version names the rule's current version only where the evaluator would have (not_applicable);
    # a not_evaluated result names none.
    def cis_rule_version_id = cis_rule_version&.id
  end

  # Where each host stands for rules that cannot apply to it: { host_id => [os, reported, superseded] }, os from its inventory (nil
  # when it has none) and reported when it has sent a config report (HostConfig), its current machine's; superseded
  # when the one it has is its previous machine's (HostEvidence). One query.
  def platforms(host_ids)
    return {} if host_ids.empty?

    Host.where(id: host_ids).left_joins(:inventory, :host_config)
        .pluck(:id, Arel.sql("host_inventories.stable -> 'os'"), Arel.sql(CisPlatformCounts::REPORTED), Arel.sql(HostEvidence::CIS)).to_h { |id, *rest| [ id, rest ] }
  end

  # The result a rule has on a host with no stored row: the derived one when the rule cannot apply, else nil (not
  # evaluated yet).
  def derived(rule, os, reported, superseded: false)
    version = rule.current_version
    outcome = CisEvaluation.derived(version, enabled: rule.enabled, reported:, os:)
    reason = outcome&.reason == CisEvaluation::NO_REPORT ? CisEvaluation.no_report(superseded) : outcome&.reason
    outcome && Derived.new(result: outcome.result, reason:, cis_rule_version: (version if outcome.result == "not_applicable"))
  end

  def for_host(host_id) = for_hosts([ host_id ]).fetch(host_id)

  # The rows of a host's Configuration tab (HostConfigsController), which the operator API's compliance read counts too
  # (OP-COMPLIANCE #348), so the two always count the same rows: every rule that has a current version, by key, each with
  # the host's stored CisResult for it; a Derived result when the rule cannot apply to the host's os (UB-CIS-SKIP); or
  # nil when it has none yet (the tab shows that as not evaluated). Five queries (the rules, their current versions, the
  # host's results, their rule versions, and the host's os and report, unless the caller gives platform as [os,
  # reported, superseded]), bounded by the number of rules.
  def tab_rows(host_id, platform: nil)
    rules = CisRule.includes(:current_version).order(:key).to_a.select(&:current_version)
    results = CisResult.where(host_id:).includes(:cis_rule_version).index_by(&:cis_rule_id)
    os, reported, superseded = platform || platforms([ host_id ]).fetch(host_id, [ nil, false, false ])
    rules.map { |rule| [ rule, results[rule.id] || derived(rule, os, reported, superseded:) ] }
  end

  # { host_id => Summary } for each id, in three queries whatever the number of hosts: the rules, the hosts' stored
  # results (one row each, bounded by hosts times rules; called for one host), and their os and report (platforms).
  # Results are counted only for the rules read first, so a rule created between the queries is in neither (review of
  # #110). A rule with no stored row that cannot apply to the host counts as the evaluator would have stored it (Derived):
  # not_applicable, or not_evaluated when it is disabled or the host has sent no config report.
  def for_hosts(host_ids)
    rules = CisRule.joins(:current_version).pluck(:id, :enabled, "cis_rule_versions.applies_to")
    rule_ids = rules.map(&:first)
    stored = CisResult.where(host_id: host_ids, cis_rule_id: rule_ids).pluck(:host_id, :cis_rule_id, :result).group_by(&:first)
    platforms = platforms(host_ids)
    host_ids.index_with do |host_id|
      rows = stored.fetch(host_id, [])
      counts = rows.map(&:last).tally
      values = COLUMNS.to_h { |result, name| [ name, counts.fetch(result, 0) ] }
      os, reported = platforms.fetch(host_id, [ nil, false ])
      with_row = rows.to_set { |row| row[1] }
      values[:not_applicable] += rules.count do |id, enabled, applies_to|
        enabled && reported && !with_row.include?(id) && !CisEvaluation.stored?(applies_to, os)
      end
      values[:not_evaluated] += rule_ids.size - values.values.sum
      Summary.new(**values)
    end
  end
end
