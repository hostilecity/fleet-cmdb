# The fleet Risk page (VT-RISK-PAGE #263, VT-D07, FR-2.6; approved mockup docs/mockups/vuln-triage/risk-overview.html;
# epic decision 20): the bucket totals, the hosts per tier, the 90-day burn-down, the most exposed hosts and the most
# work, the quick wins, the hosts with no fixable critical and the longest run, and the decisions due.
#
# A fixed number of statements a view, whatever the fleet size (the epic's VT-M6, ADR 0026): one sum over the active
# hosts' summaries (with their package report's time and their evaluation's ecosystem, for the honesty rules); the last
# DAYS daily totals; the top TOP hosts by exposure and by work, each read in its summary index's order, with their
# details in two more; the quick wins (built once a day); the longest run, among the longest few in its index's order; and the decisions
# due in two (their counts, then the first DUE_LISTED with their hosts and advisories in two more). Nothing reads the
# findings except through a decision.
#
# Honesty (the epic's VT-M5, owner decisions 7 and 38):
# - Every count says how many hosts it covers; a host not evaluated now adds its kept findings to the bucket counts (as
#   the Compliance page counts them) and nothing to the scores, the work, or the runs.
# - "No fixable critical" counts only scored hosts whose package report is within the badge setting and whose advisory
#   data, and Debian tracker data where its release has any, are current; the others are withheld and counted as such,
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
# reads grow with the decisions due and the suspended history, not with the hosts.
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
  # A scored host whose run and badge can be shown (VT-M5 rule 2): a package report within the badge setting, and its
  # ecosystem's advisory and tracker data current.
  SHOWN = "packages.received_at >= :fresh_after AND NOT COALESCE(evaluations.ecosystem = ANY (ARRAY[:stale]::varchar[]), false)".freeze
  IN_GRACE = "summaries.vuln_fix_critical > 0 AND summaries.fixable_critical_since IS NOT NULL " \
             "AND summaries.no_fixable_critical_since <= summaries.fixable_critical_since AND summaries.fixable_critical_since > :grace_after".freeze

  BUCKETS = FleetCompliance::BUCKETS
  TOTALS = [
    [ :hosts, "count(*)" ], [ :evaluated, "count(*) FILTER (WHERE summaries.vuln_evaluated)" ], [ :scored, "count(*) FILTER (WHERE #{SCORED})" ],
    [ :open, "COALESCE(sum(summaries.vuln_open), 0)" ],
    *BUCKETS.flat_map { |bucket, column| [ [ :"#{bucket}", "COALESCE(sum(summaries.#{column}), 0)" ], [ :"#{bucket}_hosts", "count(*) FILTER (WHERE summaries.#{column} > 0)" ] ] },
    [ :kev_hosts, "count(*) FILTER (WHERE summaries.vuln_kev_advisories > 0)" ],
    [ :undecided, "COALESCE(sum(summaries.vuln_attention_undecided), 0)" ],
    [ :suspended_due, "COALESCE(sum(summaries.vuln_decisions_suspended), 0)" ],
    [ :suspended_uncounted, "count(*) FILTER (WHERE summaries.vuln_decisions_suspended IS NULL)" ],
    [ :work_items, "COALESCE(sum(summaries.work_items), 0)" ], [ :work_hosts, "count(*) FILTER (WHERE summaries.work_items > 0)" ],
    *VulnerabilityExposure::TIERS.keys.sort.map { |tier| [ :"tier#{tier}", "count(*) FILTER (WHERE summaries.exposure_tier = #{tier})" ] },
    [ :kernel_not_running, "COALESCE(sum(summaries.vuln_kernel_not_running), 0)" ],
    [ :kernel_hosts, "count(*) FILTER (WHERE summaries.vuln_kernel_not_running > 0)" ],
    [ :kernel_uncounted, "count(*) FILTER (WHERE summaries.vuln_kernel_not_running IS NULL)" ],
    [ :no_fixable_critical, "count(*) FILTER (WHERE #{SCORED} AND #{SHOWN} AND summaries.vuln_fix_critical = 0)" ],
    [ :in_grace, "count(*) FILTER (WHERE #{SCORED} AND #{SHOWN} AND #{IN_GRACE})" ],
    [ :withheld, "count(*) FILTER (WHERE #{SCORED} AND NOT COALESCE(#{SHOWN}, false))" ]
  ].freeze
  Totals = Data.define(*TOTALS.map(&:first)) do
    def not_evaluated = hosts - evaluated
    def bucket(name) = public_send(name.to_sym)
    def bucket_hosts(name) = public_send(:"#{name}_hosts")
    # Open findings in no bucket yet: on hosts the re-triage has not reached (VT-BUCKETS' upgrade).
    def untriaged = open - BUCKETS.keys.sum { |name| bucket(name) }
    def tier(tier) = public_send(:"tier#{tier}")
  end

  # A decision due, as listed: why (suspended, lapsed, ending), and the decision with its host and advisory.
  Due = Data.define(:why, :decision)
  DueCounts = Data.define(:undecided, :suspended, :lapsed, :ending) do
    def total = undecided + suspended + lapsed + ending
  end

  # The latest decision of its host and advisory, the host still has an open finding of the advisory, and none of
  # them is in Needs attention: one probe of the newer decisions and one of the findings (their unique index) for each
  # suspended decision read. The count comes from the summaries (vuln_decisions_suspended, the same rule per host);
  # this reads the decisions only for the first DUE_LISTED, newest first, and for the count while a host's summary
  # has not counted them yet after the upgrade, which grows with the suspended history (review of #331, S6).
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
  DUE_LIST = <<~SQL.squish.freeze
    (SELECT 'suspended' AS due, 0 AS rank, d.* FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{SUSPENDED_DUE} ORDER BY d.ended_at DESC, d.id DESC LIMIT :limit)
    UNION ALL
    (SELECT 'lapsed', 1, d.* FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{LAPSED} ORDER BY d.expires_on, d.id LIMIT :limit)
    UNION ALL
    (SELECT 'ending', 2, d.* FROM finding_decisions d #{ON_ACTIVE_HOST} WHERE #{ENDING} ORDER BY d.expires_on, d.id LIMIT :limit)
    ORDER BY rank
  SQL

  attr_reader :now, :today, :badges, :stale_ecosystems

  # stale_ecosystems: the ecosystems whose advisory data, or whose release's Debian tracker data, is stale or was never
  # imported (the controller reads them once with the freshness line).
  def initialize(now: Time.current, today: Date.current, badges: Setting.vulnerability_badges, stale_ecosystems: [])
    @now = now
    @today = today
    @badges = badges
    @stale_ecosystems = stale_ecosystems.to_a
  end

  def binds = { fresh_after: now - badges[:report_max_age], grace_after: now - badges[:run_grace], stale: stale_ecosystems.presence || [ "" ] }

  def totals
    @totals ||= begin
      sql = ApplicationRecord.sanitize_sql_array([ "SELECT #{TOTALS.map(&:last).join(', ')} FROM #{FROM} WHERE #{ACTIVE}", binds ])
      Totals.new(**TOTALS.map(&:first).zip(ApplicationRecord.connection.select_rows(sql).first.map(&:to_i)).to_h)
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
  def quick_wins_built_at = quick_wins.map(&:built_at).max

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
    @due_counts ||= begin
      sql = totals.suspended_uncounted.zero? ? DUE_COUNTS : DUE_COUNTS_UNCOUNTED
      lapsed, ending, suspended = ApplicationRecord.connection.select_rows(ApplicationRecord.sanitize_sql_array([ sql, due_binds ])).first.map(&:to_i)
      DueCounts.new(undecided: totals.undecided, suspended: suspended || totals.suspended_due, lapsed:, ending:)
    end
  end

  # The first DUE_LISTED decisions due: suspended (latest first), then past their last day, then ending soonest.
  def due
    @due ||= begin
      decisions = FindingDecision.find_by_sql([ DUE_LIST, due_binds.merge(limit: DUE_LISTED) ]).first(DUE_LISTED)
      ActiveRecord::Associations::Preloader.new(records: decisions, associations: %i[host advisory]).call
      decisions.map { |decision| Due.new(why: decision.due, decision:) }
    end
  end

  private

  def due_binds = { today:, soon: today + FindingDecisions::EXPIRING_WITHIN, attention: VulnerabilityTriage::BUCKETS.fetch("attention") }

  def ranked(sort, condition)
    keys = FleetList::RANKED.fetch(sort).map { |key| "#{key} DESC NULLS LAST" }
    FleetCompliance.with_counts(Host.all).where("summaries.enrollment_state <> 'retired'").where(ACTIVE).where(SCORED).where(condition)
                   .order(Arel.sql([ *keys, "summaries.name_key", "summaries.host_id" ].join(", "))).limit(TOP).to_a
  end
end
