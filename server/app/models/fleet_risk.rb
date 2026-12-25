# The fleet Risk page (VT-RISK-PAGE #263, VT-D07, FR-2.6; approved mockup docs/mockups/vuln-triage/risk-overview.html;
# epic decision 20): the bucket totals, the hosts per tier, the 90-day burn-down, the most exposed hosts and the most
# work, the quick wins, the hosts with no fixable critical and the longest run, and the decisions due; and the open
# findings by severity, moved here from the Compliance page (owner decision 2026-12-03, #335).
#
# A fixed number of statements a view, whatever the fleet size (the epic's VT-M6, ADR 0026): one sum over the active
# hosts' summaries, grouped by distribution (UB-DASH #392; with their package report's time and their evaluation's ecosystem, for the honesty rules); the last
# DAYS daily totals; the top TOP hosts by exposure and by work, each read in its summary index's order, with their
# details in two more; the quick wins (built once a day); the longest run, among the longest few in its index's order; and the decisions
# due in two (their counts, then the first DUE_LISTED with their hosts and advisories in two more). Nothing reads the
# findings except through a decision.
#
# Honesty (the epic's VT-M5, owner decisions 7 and 38):
# - Every count says how many hosts it covers; a host not evaluated now adds its kept findings to the bucket counts (as
#   the fleet list's panel counts them) and nothing to the scores, the work, or the runs.
# - "No fixable critical" counts only scored hosts whose package report is within the badge setting and whose advisory
#   data, and its own tracker's triage data where its profile has a tracker release (UB-TRACKERS), are current; the others are withheld and counted as such,
#   never as hosts with no fixable critical. The longest run is chosen among those only.
# - The kernels not running and the tidy-up are left out while a host's summary has not counted them yet.
#
# Decisions due (VT-OVERRIDES #261, VT-SCORES #262 item 20, spec vt-risk-page.md): the summaries' vuln_attention_undecided
# already counts each host's Needs attention advisories with no active decision (an ended, suspended one included).
# This adds only what the summaries leave out, as each host's tab does (HostDecisions): active decisions ending within
# FindingDecisions::EXPIRING_WITHIN days, active ones past their last day (the hourly job has not ended them yet), and
# the latest decision of a host and advisory when it is suspended, the host still has an open finding of the advisory,
# and none of them is in Needs attention (else the summary counts it already). An active decision always has an open
# finding (it ends, in the same transaction, when they all resolve), so those are not checked again. The decisions'
# reads grow with the decisions due, not with the hosts or the suspended history: the suspended ones are listed only
# when the summaries count any, from the hosts that have some (review of #331, R1).
class FleetRisk
  DAYS = 90
  TOP = 5
  DUE_LISTED = 10
  RUN_CANDIDATES = 500
  ACTIVE = "summaries.enrollment_state = 'active'".freeze
  SCORED = "summaries.exposure_tier IS NOT NULL".freeze

  # The summaries of active hosts, with their package report's time and their evaluation's ecosystem.
  FROM = <<~SQL.squish.freeze
    host_compliance_summaries summaries
    LEFT JOIN host_package_sets packages ON packages.host_id = summaries.host_id
    LEFT JOIN host_vulnerability_evaluations evaluations ON evaluations.host_id = summaries.host_id
  SQL
  # The hosts whose agent could not tell whether a reboot is required (#503), few, by their partial index.
  REBOOT_UNKNOWN = "LEFT JOIN host_applicability unknown ON unknown.host_id = summaries.host_id AND unknown.reboot_unknown_reason IS NOT NULL".freeze
  # A scored host whose run and badge can be shown (VT-M5 rule 2): a package report within the badge setting, and its
  # ecosystem's advisory and tracker data current.
  SHOWN = "packages.received_at >= :fresh_after AND NOT COALESCE(evaluations.ecosystem = ANY (ARRAY[:stale]::varchar[]), false)".freeze
  IN_GRACE = "summaries.vuln_fix_critical > 0 AND summaries.fixable_critical_since IS NOT NULL " \
             "AND summaries.no_fixable_critical_since <= summaries.fixable_critical_since AND summaries.fixable_critical_since > :grace_after".freeze

  BUCKETS = FleetCompliance::BUCKETS
  TOTALS = [
    [ :hosts, "count(*)" ], [ :evaluated, "count(*) FILTER (WHERE summaries.vuln_evaluated)" ], [ :scored, "count(*) FILTER (WHERE #{SCORED})" ],
    [ :open, "COALESCE(sum(summaries.vuln_open), 0)" ],
    # The severity line (#335, from the Compliance page): open findings per severity, as the buckets count them.
    *FleetCompliance::VULN_SEVERITIES.map { |severity| [ :"severity_#{severity}", "COALESCE(sum(summaries.vuln_#{severity}), 0)" ] },
    *BUCKETS.flat_map { |bucket, column| [ [ :"#{bucket}", "COALESCE(sum(summaries.#{column}), 0)" ], [ :"#{bucket}_hosts", "count(*) FILTER (WHERE summaries.#{column} > 0)" ] ] },
    [ :kev_hosts, "count(*) FILTER (WHERE summaries.vuln_kev_advisories > 0)" ],
    [ :undecided, "COALESCE(sum(summaries.vuln_attention_undecided), 0)" ],
    [ :suspended_due, "COALESCE(sum(summaries.vuln_decisions_suspended), 0)" ],
    [ :suspended_uncounted, "count(*) FILTER (WHERE summaries.vuln_decisions_suspended IS NULL)" ],
    [ :work_items, "COALESCE(sum(summaries.work_items), 0)" ], [ :work_hosts, "count(*) FILTER (WHERE summaries.work_items > 0)" ],
    [ :reboot_unknown_hosts, "count(unknown.host_id) FILTER (WHERE #{SCORED} AND NOT summaries.work_reboot)" ], # as FleetCompliance::Totals
    *VulnerabilityExposure::TIERS.keys.sort.map { |tier| [ :"tier#{tier}", "count(*) FILTER (WHERE summaries.exposure_tier = #{tier})" ] },
    [ :kernel_not_running, "COALESCE(sum(summaries.vuln_kernel_not_running), 0)" ],
    [ :kernel_hosts, "count(*) FILTER (WHERE summaries.vuln_kernel_not_running > 0)" ],
    # Hosts evaluated on a running kernel the server does not know (UB-KERNEL #384), for the tier line.
    [ :kernel_unknown, "count(*) FILTER (WHERE summaries.vuln_evaluated AND evaluations.kernel_not_matched)" ],
    [ :kernel_uncounted, "count(*) FILTER (WHERE summaries.vuln_kernel_not_running IS NULL)" ],
    [ :no_fixable_critical, "count(*) FILTER (WHERE #{SCORED} AND #{SHOWN} AND summaries.vuln_fix_critical = 0)" ],
    [ :in_grace, "count(*) FILTER (WHERE #{SCORED} AND #{SHOWN} AND #{IN_GRACE})" ],
    [ :withheld, "count(*) FILTER (WHERE #{SCORED} AND NOT COALESCE(#{SHOWN}, false))" ]
  ].freeze
  # The oldest and newest evaluation the kept findings of the group's hosts not evaluated now are from, the first and last
  # profile by name, and how many of those hosts have no stored time (#447), from the same statement. Not counts or sums,
  # so not in TOTALS: a group's own, nil for the fleet. min and max, not DISTINCT, so the scan still runs in parallel.
  KEPT_FROM = HostVulnerabilityEvaluation.kept_from_sql("evaluations")
  KEPT = "NOT summaries.vuln_evaluated AND summaries.vuln_open > 0".freeze
  KEPT_COLUMNS = [ *%i[at ecosystem].flat_map { |value| %w[min max].map { |edge| "#{edge}(#{KEPT_FROM[value]}) FILTER (WHERE #{KEPT})" } },
                   "count(*) FILTER (WHERE #{KEPT} AND (#{KEPT_FROM[:at]}) IS NULL)" ].freeze
  Kept = Data.define(:first_at, :last_at, :first_ecosystem, :last_ecosystem, :undated)

  Totals = Data.define(*TOTALS.map(&:first), :kept) do
    def not_evaluated = hosts - evaluated
    def bucket(name) = public_send(name.to_sym)
    def bucket_hosts(name) = public_send(:"#{name}_hosts")
    # Open findings in no bucket yet: on hosts the re-triage has not reached (VT-BUCKETS' upgrade).
    def untriaged = open - BUCKETS.keys.sum { |name| bucket(name) }
    def tier(tier) = public_send(:"tier#{tier}")
    def severity(name) = public_send(:"severity_#{name}")
  end

  # A decision due, as listed: why (suspended, lapsed, ending), and the decision with its host and advisory.
  Due = Data.define(:why, :decision)
  DueCounts = Data.define(:undecided, :suspended, :lapsed, :ending) do
    def total = undecided + suspended + lapsed + ending
  end

  # The latest decision of its host and advisory, the host still has an open finding of the advisory, and none of
  # them is in Needs attention: one probe of the newer decisions and one of the findings (their unique index) for each
  # suspended decision read. The count comes from the summaries (vuln_decisions_suspended, the same rule per host,
  # review of #331, S6). The list reads the decisions only when that count is not 0, and then only on the hosts the
  # summaries count any for (SUSPENDED_PER_HOST or SUSPENDED_WALK, review of #331, R1 and S1). Only while a host's summary has not counted them yet
  # (after the upgrade, until its recount) are they counted and listed from every suspended decision recorded.
  SUSPENDED_DUE = <<~SQL.squish.freeze
    d.ended_why = 'suspended'
    AND NOT EXISTS (SELECT 1 FROM finding_decisions n WHERE n.host_id = d.host_id AND n.advisory_id = d.advisory_id AND n.id > d.id)
    AND EXISTS (SELECT 1 FROM vulnerability_findings f WHERE f.host_id = d.host_id AND f.advisory_id = d.advisory_id AND f.state <> 'resolved'
                HAVING count(*) > 0 AND NOT COALESCE(bool_or(f.bucket = :attention), false))
  SQL
  ON_ACTIVE_HOST = "JOIN host_compliance_summaries s ON s.host_id = d.host_id AND s.enrollment_state = 'active'".freeze
  LAPSED = "d.ended_at IS NULL AND d.expires_on < :today".freeze
  ENDING = "d.ended_at IS NULL AND d.expires_on >= :today AND d.expires_on <= :soon".freeze
  DUE_COUNTS = <<~SQL.squish.freeze
    SELECT (SELECT count(*) FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{LAPSED}),
           (SELECT count(*) FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{ENDING})
  SQL
  # While some host's summary has not counted its suspended decisions (after the upgrade, until the recount).
  DUE_COUNTS_UNCOUNTED = <<~SQL.squish.freeze
    SELECT (SELECT count(*) FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{LAPSED}),
           (SELECT count(*) FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{ENDING}),
           (SELECT count(*) FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{SUSPENDED_DUE})
  SQL
  # The suspended decisions due, latest first, in one of two ways chosen by how many the summaries count (review of
  # #331, R1 and the third re-check's S1):
  # - SUSPENDED_PER_HOST, at most PER_HOST_MAX due: from the active hosts whose summaries count any (the partial index
  #   host_compliance_summaries_decisions_due, since #329), each host's suspended decisions newest first (index_finding_decisions_
  #   suspended, by host) until as many are found as its summary counts, or :limit. It reads only the hosts with one
  #   due, so it grows with them (about 5 microseconds a host), never with the fleet's suspended history.
  # - SUSPENDED_WALK, more due than that: every suspended decision newest first (index_finding_decisions_suspended_
  #   recent), on hosts whose summaries count one due, until :limit are found. With that many due, the first few read
  #   are due (a KEV listing that suspends an accepted risk on every host has just written them).
  # Both stop at :suspended found, the summed count, so a fleet with fewer due than :limit reads no further than its
  # oldest due one.
  PER_HOST_MAX = 1_000
  SUSPENDED_PER_HOST = <<~SQL.squish.freeze
    SELECT 'suspended' AS due, 0 AS rank, d.* FROM host_compliance_summaries s
      CROSS JOIN LATERAL (SELECT d.* FROM finding_decisions d WHERE d.host_id = s.host_id AND #{SUSPENDED_DUE}
                           ORDER BY d.ended_at DESC, d.id DESC LIMIT LEAST(:limit, s.vuln_decisions_suspended)) d
     WHERE s.enrollment_state = 'active' AND s.vuln_decisions_suspended > 0
     ORDER BY d.ended_at DESC, d.id DESC LIMIT LEAST(:limit, :suspended)
  SQL
  SUSPENDED_WALK = <<~SQL.squish.freeze
    SELECT 'suspended' AS due, 0 AS rank, d.* FROM finding_decisions d
      JOIN host_compliance_summaries s ON s.host_id = d.host_id AND s.enrollment_state = 'active' AND s.vuln_decisions_suspended > 0
     WHERE #{SUSPENDED_DUE} ORDER BY d.ended_at DESC, d.id DESC LIMIT LEAST(:limit, :suspended)
  SQL
  # While a host's summary has not counted them yet (after the upgrade, until its recount): the same walk on every
  # active host, until :limit are found or as many as were counted live, so no further than the oldest due one.
  SUSPENDED_WALK_UNCOUNTED = <<~SQL.squish.freeze
    SELECT 'suspended' AS due, 0 AS rank, d.* FROM finding_decisions d #{ON_ACTIVE_HOST}
     WHERE #{SUSPENDED_DUE} ORDER BY d.ended_at DESC, d.id DESC LIMIT LEAST(:limit, :suspended)
  SQL
  LAPSED_LIST = "SELECT 'lapsed' AS due, 1 AS rank, d.* FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{LAPSED} ORDER BY d.expires_on, d.id LIMIT :limit".freeze
  ENDING_LIST = "SELECT 'ending' AS due, 2 AS rank, d.* FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{ENDING} ORDER BY d.expires_on, d.id LIMIT :limit".freeze
  # The list's order: the kind, then each kind's own (suspended latest first, the others by last day), so it is a
  # total order (the third re-check of #331, N4).
  LISTED_ORDER = "rank, CASE WHEN rank = 0 THEN ended_at END DESC, CASE WHEN rank = 0 THEN id END DESC, expires_on, id".freeze

  attr_reader :now, :today, :badges, :stale_ecosystems

  # stale_ecosystems: the profiles whose advisory data, or whose own tracker's triage data (UB-TRACKERS), is stale, was
  # never imported or is not available (the controller reads them once with the freshness line).
  def initialize(now: Time.current, today: Date.current, badges: Setting.vulnerability_badges, stale_ecosystems: [])
    @now = now
    @today = today
    @badges = badges
    @stale_ecosystems = stale_ecosystems.to_a
  end

  def binds = { fresh_after: now - badges[:report_max_age], grace_after: now - badges[:run_grace], stale: stale_ecosystems.presence || [ "" ] }

  def totals = grouped_totals.fetch(:all)

  # { summary distribution => Totals } for every distribution with an active host ("Debian:13", "other", nil for not
  # reported), in the fleet views' order (FleetCompliance.distribution_rank): the "By distribution" table (UB-DASH #392,
  # approved mockup ubuntu/risk.html). From the same statement as totals.
  def by_distribution = grouped_totals.except(:all)

  # One statement over the active hosts' summaries, grouped by distribution; the fleet's totals are the groups' sums
  # (every total is a count or a sum), so the per-distribution rows add up to the strip above them. A plain GROUP BY,
  # not ROLLUP, so the scan can run in parallel as the ungrouped sum did.
  def grouped_totals
    @grouped_totals ||= begin
      sql = ApplicationRecord.sanitize_sql_array([ "SELECT summaries.distribution, #{[ *TOTALS.map(&:last), *KEPT_COLUMNS ].join(', ')} " \
                                                   "FROM #{FROM} #{REBOOT_UNKNOWN} WHERE #{ACTIVE} GROUP BY summaries.distribution", binds ])
      rows = ApplicationRecord.connection.select_all(sql).cast_values.to_h { |distribution, *values| [ distribution, values ] }
      groups = rows.transform_values { |values| values.first(TOTALS.size).map(&:to_i) }
      kept = rows.transform_values { |values| Kept.new(*values.drop(TOTALS.size)) }
      all = groups.values.transpose.map(&:sum).presence || Array.new(TOTALS.size, 0)
      { all:, **groups.sort_by { |key, _| FleetCompliance.distribution_rank(key) }.to_h }
        .to_h { |key, values| [ key, Totals.new(**TOTALS.map(&:first).zip(values).to_h, kept: kept[key]) ] }
    end
  end

  # The last DAYS daily totals, oldest first.
  def days = @days ||= VulnerabilityDailyTotal.where(day: (today - DAYS)..).order(:day).to_a

  # The TOP active scored hosts with points, by tier then points (the summaries' exposure index), and with work items
  # (the work index), with their summary counts; rows: their FleetCompliance rows.
  def exposed = @exposed ||= ranked("exposure", "summaries.exposure_points > 0")
  def most_work = @most_work ||= ranked("work", "summaries.work_items > 0")
  def rows = @rows ||= FleetCompliance.rows_for((exposed + most_work).uniq(&:id))

  def quick_wins = @quick_wins ||= VulnerabilityQuickWin.order(:kind, :position).to_a
  def upgrades = quick_wins.select { |win| win.kind == "upgrade" }
  def quick_win(kind) = quick_wins.find { |win| win.kind == kind }
  # When they were built: their rows' time, or the last build's when it wrote none (review of #331, nit a).
  def quick_wins_built_at = @quick_wins_built_at ||= quick_wins.map(&:built_at).max || VulnerabilityQuickWins.built_at

  # Whether the quick wins' index is built; read only while none has been built (review of #331, R3: an upgrade on a
  # large database leaves it for bin/rails vulnerabilities:index_quick_wins).
  def quick_wins_index_ready? = defined?(@quick_wins_index_ready) ? @quick_wins_index_ready : (@quick_wins_index_ready = VulnerabilityQuickWins.index_ready?)

  # The host with the longest run that can be shown, with its summary counts and package report's time, or nil. Read
  # among the RUN_CANDIDATES longest runs only (the run index, in order), so a fleet whose runs are all withheld (an
  # outage of the package reports, stale advisory data) costs no more than they.
  def longest_run
    return @longest_run if defined?(@longest_run)

    candidates = HostComplianceSummary.from("host_compliance_summaries summaries").where(ACTIVE).where(SCORED).where("summaries.no_fixable_critical_since IS NOT NULL")
                                      .where("summaries.vuln_fix_critical = 0 OR (#{IN_GRACE})", binds)
                                      .order("summaries.no_fixable_critical_since", "summaries.host_id").limit(RUN_CANDIDATES)
    @longest_run = FleetCompliance.with_counts(Host.all).joins("JOIN host_package_sets packages ON packages.host_id = hosts.id")
                                  .joins("LEFT JOIN host_vulnerability_evaluations evaluations ON evaluations.host_id = hosts.id")
                                  .select("packages.received_at AS packages_received_at")
                                  .where(hosts: { id: candidates.select("summaries.host_id") }).where(SHOWN, binds)
                                  .order("summaries.no_fixable_critical_since", "summaries.host_id").first
  end

  def due_counts
    @due_counts ||= self.class.due_counts(undecided: totals.undecided, suspended_due: totals.suspended_due, uncounted: suspended_uncounted?, today:)
  end

  # The decisions due by kind, given the summaries' sums: their undecided advisories and suspended decisions due, and
  # whether some active host's summary has not counted its suspended ones yet (then they are counted from the
  # decisions). One statement. Shared with the fleet-wide list (FleetDecisionsDue, #329).
  def self.due_counts(undecided:, suspended_due:, uncounted:, today:)
    sql = uncounted ? DUE_COUNTS_UNCOUNTED : DUE_COUNTS
    lapsed, ending, suspended = ApplicationRecord.connection.select_rows(ApplicationRecord.sanitize_sql_array([ sql, due_binds(today) ])).first.map(&:to_i)
    DueCounts.new(undecided:, suspended: suspended || suspended_due, lapsed:, ending:)
  end

  def self.due_binds(today) = { today:, soon: today + FindingDecisions::EXPIRING_WITHIN, attention: VulnerabilityTriage::BUCKETS.fetch("attention") }

  # The first DUE_LISTED decisions due: suspended (latest first), then past their last day, then ending soonest. In one
  # statement; each kind is read only when its count is not 0.
  def due
    @due ||= begin
      binds = due_binds.merge(limit: DUE_LISTED, suspended: due_counts.suspended)
      decisions = due_list.empty? ? [] : FindingDecision.find_by_sql([ due_list, binds ]).first(DUE_LISTED)
      ActiveRecord::Associations::Preloader.new(records: decisions, associations: %i[host advisory]).call
      decisions.map { |decision| Due.new(why: decision.due, decision:) }
    end
  end

  private

  # Whether some active host's summary has not counted its suspended decisions yet (hosts there at the upgrade, until
  # their recount; a host enrolled since starts at 0).
  def suspended_uncounted? = totals.suspended_uncounted.positive?

  # The decisions due list's statement: a part for each kind whose count is not 0 (none: an empty string).
  def due_list
    counts = due_counts
    parts = [ (suspended_list if counts.suspended.positive?), (LAPSED_LIST if counts.lapsed.positive?), (ENDING_LIST if counts.ending.positive?) ].compact
    parts.empty? ? "" : "SELECT * FROM (#{parts.map { |part| "(#{part})" }.join(' UNION ALL ')}) listed ORDER BY #{LISTED_ORDER}"
  end

  def suspended_list
    return SUSPENDED_WALK_UNCOUNTED if suspended_uncounted?

    due_counts.suspended <= PER_HOST_MAX ? SUSPENDED_PER_HOST : SUSPENDED_WALK
  end

  def due_binds = self.class.due_binds(today)

  def ranked(sort, condition)
    keys = FleetList::RANKED.fetch(sort).map { |key| "#{key} DESC NULLS LAST" }
    FleetCompliance.with_counts(Host.all).where("summaries.enrollment_state <> 'retired'").where(ACTIVE).where(SCORED).where(condition)
                   .order(Arel.sql([ *keys, "summaries.name_key", "summaries.host_id" ].join(", "))).limit(TOP).to_a
  end
end
