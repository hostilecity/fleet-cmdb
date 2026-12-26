# The fleet compliance view (P2-D05, FR-2.5; approved mockup compliance.html): every active host with its CIS-aligned pass
# rate and its open CIS-aligned check failures by severity, and the same counts for the whole fleet. CIS-aligned checks
# only, since the owner's decision of 2026-12-03 (#335): the open vulnerability findings, their triage buckets, and their
# filters are on the Risk page and the fleet list. Built from query parameters so every view is linkable, as FleetList
# is: q (name or hostname), tag, distribution (FleetDistributions, UB-DASH #392: a fleet profile release such as
# debian-13, not_in_profile or not_reported, read from the summary's indexed copy), status, cis (a severity, from the
# fleet-wide counts), sort, and a keyset cursor, after or before (#193).
#
# The counts are each host's HostComplianceSummary, which the database keeps from the rows the host pages show: CIS
# results with the severity of the rule version that produced them (the current version when a result names none), as
# the Configuration tab does. The pass rate is the host page's, passed / (passed + failed + not readable) (CisCompliance,
# owner decision Q3). The page reads only the summary's CIS columns (CIS_COLUMNS) and the times of the host's last
# reports. A page reads its 100 rows in index order for each sort, after the cursor host (KeysetPage), so it costs the
# same whatever the fleet size and however deep the page; the fleet-wide counts are one sum over the summaries. A page
# is a fixed number of queries: the rows, their last reports, the count of a filtered list, the totals, and the tags.
#
# The fleet list and the Risk page read the same summaries through the class methods below (with_counts, rows_for,
# totals): every count, the vulnerability ones too, for the fleet list's columns and panel. Findings kept from an
# earlier evaluation are still open there, and still counted, as on the host's tab.
#
# Not evaluated is never zero. CIS-aligned checks are not evaluated on a host with no pass, fail, or not readable result
# (no rules, no config report).
class FleetCompliance
  CIS_SEVERITIES = %w[critical high medium low].freeze
  VULN_SEVERITIES = Advisory::SEVERITIES

  # CIS-aligned checks only (#335).
  STATUSES = {
    "attention" => "Has open failures",
    "critical_high" => "Has critical or high failures",
    "clean" => "No open failures",
    "not_evaluated" => "Not evaluated"
  }.freeze

  # The summary's finding count per triage bucket (VT-SCORES #262), the four adding up to the open count: the fleet
  # list's panel and filters, the Risk page, and the daily totals.
  BUCKETS = { "fix" => "vuln_fix", "attention" => "vuln_attention", "low_risk" => "vuln_low_risk", "ignorable" => "vuln_ignorable" }.freeze

  SORTS = { "worst" => "Worst first", "pass_rate" => "Lowest CIS pass rate", "name" => "Name" }.freeze

  PER_PAGE = 100
  QUERY_MAX = 100

  # Each host's summary row, named summaries in every query that reads it.
  SUMMARIES = "JOIN host_compliance_summaries summaries ON summaries.host_id = hosts.id".freeze
  # Every count, for the fleet list and the Risk page.
  COUNTS = %w[cis_passed cis_failed cis_not_readable cis_critical cis_high cis_medium cis_low
              vuln_critical vuln_high vuln_medium vuln_low vuln_unknown vuln_evaluated vuln_low_risk vuln_ignorable
              exposure_tier exposure_points vuln_kev_advisories vuln_fix_critical vuln_attention_undecided vuln_attention vuln_fix
              work_upgrades work_kernel_install work_reboot work_items fixable_critical_since no_fixable_critical_since].uniq.freeze
  # Whether some of the host's results are from a config report older than its latest (#529; the operator API's
  # config_report_pending), read in the statement that reads the counts.
  PENDING_CONFIG = "pending_config_snapshot_id(summaries.host_id) AS pending_config_snapshot_id".freeze
  COLUMNS = [ *COUNTS.map { |column| "summaries.#{column}" }, PENDING_CONFIG ].freeze
  # The host's distribution and its release as reported (UB-DASH #392), for the distribution line and the reasons of a
  # host outside the fleet profile.
  DISTRIBUTION_COLUMNS = %w[distribution distribution_name os_id os_version_id].map { |column| "summaries.#{column}" }.freeze
  # The Compliance page's: the CIS counts only, and the distribution.
  CIS_COLUMNS = [ *%w[cis_passed cis_counted cis_critical cis_high cis_medium cis_low].map { |column| "summaries.#{column}" }, *DISTRIBUTION_COLUMNS, PENDING_CONFIG ].freeze
  # Both, so the planner can use the fleet list's index for lowest pass rate (partial on hosts in the fleet).
  ACTIVE = "summaries.enrollment_state = 'active' AND summaries.enrollment_state <> 'retired'".freeze

  STATUS_FILTERS = {
    "attention" => "summaries.cis_failed > 0",
    "critical_high" => "summaries.cis_critical + summaries.cis_high > 0",
    # Not a host whose checks wait to be run on its latest report: its failures are not known yet (#529).
    "clean" => "summaries.cis_counted > 0 AND summaries.cis_failed = 0 AND NOT EXISTS (SELECT 1 FROM host_job_requests q WHERE q.host_id = summaries.host_id AND q.kind = 'cis')",
    "not_evaluated" => "summaries.cis_counted = 0"
  }.freeze
  CIS_FILTERS = CIS_SEVERITIES.to_h { |s| [ s, "summaries.cis_#{s} > 0" ] }.freeze

  NAME = KeysetPage::Key.new(sql: "summaries.name_key")
  ID = KeysetPage::Key.new(sql: "summaries.host_id")
  # Each sort's keys, every one backed by an index on host_compliance_summaries. Worst first (Q9, CIS-aligned checks
  # only since #335): most critical, high, medium, and low failures, then lowest pass rate, so a host with nothing
  # evaluated (no pass rate, read as 2) sits below every host evaluated; every key ascending (counts negated), so it is
  # the index host_compliance_summaries_cis_worst. Lowest pass rate is the fleet list's CIS column, NULL (last) for
  # hosts not evaluated. Ties go by name, as every sort's do (review of #128).
  KEYS = {
    "worst" => [ *CIS_SEVERITIES.map { |s| "(- summaries.cis_#{s})" }, "COALESCE(summaries.pass_rate, 2::numeric)" ].map { |sql| KeysetPage::Key.new(sql:) },
    "pass_rate" => [ KeysetPage::Key.new(sql: "summaries.fleet_cis_key", nullable: true) ],
    "name" => []
  }.transform_values { |keys| (keys + [ NAME, ID ]).freeze }.freeze

  # One host's compliance, as the fleet list and the Risk page show it. cis and vulns are { severity => open count };
  # buckets { bucket => open count }; scores its VulnerabilityExposure::Scores. reboot_unknown: whether its agent could not
  # tell if a reboot is required (#503).
  Row = Data.define(:host, :cis_passed, :cis_counted, :cis, :vulns, :vulns_evaluated, :vuln_reason, :vuln_ecosystem,
                    :config_received_at, :packages_received_at, :kept_from_at, :kernel_not_matched, :buckets, :scores, :reboot_unknown, :reenrolled) do
    def cis_evaluated? = cis_counted.positive?
    def pass_rate = cis_evaluated? ? cis_passed.fdiv(cis_counted) : nil
    def cis_failed = cis.values.sum
    def vulns_evaluated? = vulns_evaluated
    def vulns_open = vulns.values.sum
    def config_report? = !config_received_at.nil?
    def config_report_pending? = !host.pending_config_snapshot_id.nil?
  end

  # One host's row on the Compliance page: its CIS counts and the times of its last reports.
  CisRow = Data.define(:host, :cis_passed, :cis_counted, :cis, :config_received_at, :packages_received_at, :reenrolled) do
    def cis_evaluated? = cis_counted.positive?
    def pass_rate = cis_evaluated? ? cis_passed.fdiv(cis_counted) : nil
    def cis_failed = cis.values.sum
    def config_report? = !config_received_at.nil?
    def config_report_pending? = !host.pending_config_snapshot_id.nil?
  end

  # Fleet-wide open counts over every active host, whatever the filters, so they equal the sum of the unfiltered table.
  # buckets: open findings per bucket (kept findings of hosts not evaluated now included, as the severity counts);
  # work_items: the work items of the hosts_scored hosts (evaluated, every open finding triaged). The fleet list's panel.
  # reboot_unknown_hosts: the scored hosts whose agent could not tell whether a reboot is required, with none among their
  # work items: they may have one more than is counted (#503).
  # off_profile_hosts and off_profile_kept: the active hosts outside the fleet profile that have open findings, and those
  # findings, which are kept from their last evaluation and not re-checked (UB-DASH; approved mockup ubuntu/fleet.html).
  # cis_pending: the evaluated hosts whose latest config report waits (#529), at least that many when cis_pending_more.
  Totals = Data.define(:hosts, :cis_evaluated, :cis_passed, :cis_counted, :cis, :cis_pending, :cis_pending_more, :vulns_evaluated, :vulns, :buckets, :work_items, :hosts_scored,
                       :reboot_unknown_hosts, :off_profile_hosts, :off_profile_kept) do
    def cis_failed = cis.values.sum
    def vulns_open = vulns.values.sum
    def pass_rate = cis_counted.positive? ? cis_passed.fdiv(cis_counted) : nil
    def vulns_not_evaluated = hosts - vulns_evaluated
  end

  # The Compliance page's: the CIS part of Totals, and by_distribution: { summary distribution => [active hosts, CIS
  # evaluated] } for the distributions with an active host (UB-DASH), from the same statement.
  CisTotals = Data.define(:hosts, :cis_evaluated, :cis_passed, :cis_counted, :cis, :cis_pending, :cis_pending_more, :by_distribution) do
    def pass_rate = cis_counted.positive? ? cis_passed.fdiv(cis_counted) : nil

    # [[distribution, hosts, evaluated]] in the fleet views' order: the profile's distributions, other, not reported.
    def distributions = by_distribution.sort_by { |distribution, _| FleetCompliance.distribution_rank(distribution) }.map(&:flatten)
  end

  attr_reader :q, :tag, :distribution, :status, :cis, :sort

  def initialize(params = {})
    @q = params[:q].to_s.strip.first(QUERY_MAX).presence
    @tag = params[:tag].present? ? Host.normalize_tag(params[:tag]) : nil
    @status = STATUSES.key?(params[:status]) ? params[:status] : nil
    @cis = CIS_FILTERS.key?(params[:cis]) ? params[:cis] : nil
    @distribution = FleetDistributions.parse(params[:distribution])
    @sort = SORTS.key?(params[:sort]) ? params[:sort] : "worst"
    @cursor = KeysetPage.cursor(params)
  end

  # Hosts with their summary's counts as extra attributes; scope narrows the hosts (FleetList passes its own).
  def self.with_counts(scope) = scope.joins(SUMMARIES).select("hosts.*", *COLUMNS, *DISTRIBUTION_COLUMNS)

  # { host_id => Row } for hosts loaded through with_counts: one more query for their vulnerability evaluations and
  # last reports, and HostContext for the ones matching has not run on.
  def self.rows_for(hosts)
    return {} if hosts.empty?

    ActiveRecord::Associations::Preloader.new(records: hosts, associations: :liveness).call # the status lamps
    details = Host.where(id: hosts.map(&:id)).joins(DETAILS)
                  .pluck(:id, "hve.state", "hve.reason", "hve.ecosystem", "hc.received_at", "hps.received_at", KEPT_FROM_AT, "hve.kernel_not_matched", REBOOT_UNKNOWN, Arel.sql(HostEvidence::FLEET_LIST)).to_h { |id, *rest| [ id, rest ] }
    unmatched = hosts.reject { |host| details.dig(host.id, 0) }.map(&:id)
    contexts = unmatched.empty? ? {} : HostContext.load(unmatched).index_by(&:host_id)
    hosts.to_h { |host| [ host.id, row(host, details.fetch(host.id), contexts[host.id]) ] }
  end

  REPORTS = <<~SQL.squish.freeze
    LEFT JOIN host_configs hc ON hc.host_id = hosts.id
    LEFT JOIN host_package_sets hps ON hps.host_id = hosts.id
  SQL
  KEPT_FROM_AT = Arel.sql(HostVulnerabilityEvaluation.kept_from_sql("hve").fetch(:at)).freeze # #447: when the findings of a host not evaluated now were last checked
  REBOOT_UNKNOWN = Arel.sql("EXISTS (SELECT 1 FROM host_applicability a WHERE a.host_id = hosts.id AND a.reboot_unknown_reason IS NOT NULL)").freeze
  # The fleet list's and the Risk page's rows, and the Compliance page's: with the last value read, whether the host was
  # re-enrolled and waits for its new machine's reports (HostEvidence, #430), which is why its checks are not evaluated.
  DETAILS = "LEFT JOIN host_vulnerability_evaluations hve ON hve.host_id = hosts.id #{REPORTS}".freeze
  CIS_DETAILS = "LEFT JOIN host_inventories inv ON inv.host_id = hosts.id #{REPORTS}".freeze

  def self.row(host, details, context)
    vuln_state, vuln_reason, vuln_ecosystem, config_received_at, packages_received_at, kept_from_at, kernel_not_matched, reboot_unknown, reenrolled = details
    cis = CIS_SEVERITIES.index_with { |s| host.public_send(:"cis_#{s}") }
    vulns = VULN_SEVERITIES.index_with { |s| host.public_send(:"vuln_#{s}") }
    Row.new(host:, cis_passed: host.cis_passed, cis_counted: host.cis_passed + host.cis_failed + host.cis_not_readable, cis:, vulns:,
            vulns_evaluated: host.vuln_evaluated, vuln_reason: vuln_state ? vuln_reason : context&.reason,
            vuln_ecosystem: vuln_ecosystem || context&.ecosystem, config_received_at:, packages_received_at:, kept_from_at:, kernel_not_matched:,
            buckets: BUCKETS.transform_values { |column| host.public_send(column) },
            scores: VulnerabilityExposure::Scores.from(host, packages_received_at:), reboot_unknown:, reenrolled:)
  end

  CIS_SUMS = [ "count(*)", "count(*) FILTER (WHERE cis_counted > 0)", "sum(cis_passed)", "sum(cis_counted)", *CIS_SEVERITIES.map { |s| "sum(cis_#{s})" } ].freeze

  # The evaluated active hosts with a config report that waits (#529), read from the CIS evaluations asked for and not done
  # (HostJobRequest), a few rows, never from every host. The test costs about 0.1 ms a host, so at most PENDING_LIMIT of
  # them are looked at, and PENDING_MORE says when there are others: a fleet whose every config changed does not slow its pages.
  PENDING_LIMIT = 1_000
  PENDING_HOSTS = "SELECT q.host_id FROM host_job_requests q JOIN host_compliance_summaries s ON s.host_id = q.host_id WHERE q.kind = 'cis' " \
                  "AND s.enrollment_state = 'active' AND s.cis_counted > 0".freeze
  PENDING_SUMS = [ "(SELECT count(*) FILTER (WHERE pending_config_snapshot_id(w.host_id) IS NOT NULL) FROM (#{PENDING_HOSTS} LIMIT #{PENDING_LIMIT}) w)",
                   "(SELECT count(*) FROM (#{PENDING_HOSTS} OFFSET #{PENDING_LIMIT} LIMIT 1) w)" ].freeze

  # Read from the partial index of the hosts whose reboot state is not known, not from every summary.
  REBOOT_UNKNOWN_HOSTS = "(SELECT count(*) FROM host_applicability a JOIN host_compliance_summaries s ON s.host_id = a.host_id WHERE a.reboot_unknown_reason IS NOT NULL " \
                         "AND s.enrollment_state = 'active' AND s.exposure_tier IS NOT NULL AND NOT s.work_reboot)".freeze

  # One sum over the active hosts' summaries, every count: the fleet list's panel.
  def self.totals
    sums = [ *CIS_SUMS, "count(*) FILTER (WHERE vuln_evaluated)", *VULN_SEVERITIES.map { |s| "sum(vuln_#{s})" },
             *BUCKETS.values.map { |column| "sum(#{column})" }, "sum(work_items)", "count(*) FILTER (WHERE exposure_tier IS NOT NULL)", REBOOT_UNKNOWN_HOSTS,
             "count(*) FILTER (WHERE #{OFF_PROFILE} AND vuln_open > 0)", "sum(vuln_open) FILTER (WHERE #{OFF_PROFILE})" ]
    pending, more, *values = active_sums([ *PENDING_SUMS, *sums ])
    cis = cis_totals_from(values, pending:, more:)
    vulns_evaluated = values.shift
    vulns = VULN_SEVERITIES.zip(values.shift(VULN_SEVERITIES.size)).to_h
    buckets = BUCKETS.keys.zip(values.shift(BUCKETS.size)).to_h
    work_items, hosts_scored, reboot_unknown_hosts, off_profile_hosts, off_profile_kept = values
    Totals.new(**cis.to_h.except(:by_distribution), vulns_evaluated:, vulns:, buckets:, work_items:, hosts_scored:, reboot_unknown_hosts:, off_profile_hosts:, off_profile_kept:)
  end

  OFF_PROFILE = "distribution = '#{Ecosystems::DISTRIBUTION_OTHER}'".freeze

  # One sum over the active hosts' summaries, CIS counts only: the Compliance page's. Grouped by distribution in the
  # same statement, so the totals line says how many hosts of each it counts (UB-DASH); the fleet's totals are the
  # groups' sums (a plain GROUP BY, which can scan in parallel as the ungrouped sum did).
  def self.cis_totals
    groups = HostComplianceSummary.where(enrollment_state: "active").group(:distribution)
                                  .pluck(:distribution, *[ *PENDING_SUMS, *CIS_SUMS ].map { |sql| Arel.sql("COALESCE(#{sql}, 0)") })
                                  .to_h { |distribution, *values| [ distribution, values.map(&:to_i) ] }
    pending, more = groups.values.map { |values| values.shift(PENDING_SUMS.size) }.first # the fleet's, the same in each group
    totals = groups.values.transpose.map(&:sum).presence || Array.new(CIS_SUMS.size, 0)
    cis_totals_from(totals, pending: pending.to_i, more: more.to_i, by_distribution: groups.transform_values { |hosts, evaluated| [ hosts, evaluated ] })
  end

  # The order of the fleet views' distributions: the profile's (Ecosystems.supported), then other, then not reported.
  # Rows not copied yet (FleetDistributions::UNSYNCED) come last.
  def self.distribution_rank(distribution)
    after = { Ecosystems::DISTRIBUTION_OTHER => 0, nil => 1, FleetDistributions::UNSYNCED => 2 }
    Ecosystems.supported.index(distribution) || (Ecosystems.supported.size + after.fetch(distribution, 3))
  end

  def self.active_sums(sums)
    HostComplianceSummary.where(enrollment_state: "active").pick(*sums.map { |sql| Arel.sql("COALESCE(#{sql}, 0)") }).map(&:to_i)
  end

  def self.cis_totals_from(values, pending:, more:, by_distribution: {})
    hosts, cis_evaluated, cis_passed, cis_counted = values.shift(4)
    CisTotals.new(hosts:, cis_evaluated:, cis_passed:, cis_counted:, cis: CIS_SEVERITIES.zip(values.shift(CIS_SEVERITIES.size)).to_h,
                  cis_pending: pending, cis_pending_more: more.positive?, by_distribution:)
  end
  private_class_method :active_sums, :cis_totals_from

  def self.tags = FleetList.tags_of(HostComplianceSummary.where(enrollment_state: "active"))

  # Active hosts in the filters, with their CIS counts, unordered.
  def scope
    hosts = Host.active
    hosts = hosts.where("hosts.name ILIKE :p OR hosts.hostname ILIKE :p", p: "%#{Host.sanitize_sql_like(q)}%") if q
    hosts = hosts.tagged(tag) if tag
    summary_filters(hosts.joins(SUMMARIES).select("hosts.*", *CIS_COLUMNS))
  end

  # The filters on the summaries alone (distribution, status, cis), active hosts only.
  def summary_filters(relation)
    relation = relation.where(ACTIVE)
    relation = relation.where(FleetDistributions.condition(distribution)) if distribution
    relation = relation.where(STATUS_FILTERS.fetch(status)) if status
    relation = relation.where(CIS_FILTERS.fetch(cis)) if cis
    relation
  end

  # Hosts matching the filters: the page's "of N".
  # totals: the page's cis_totals, already read. With the distribution the only filter, its grouped sum has the answer
  # (no statement); with no filter on hosts' own columns (search, tag), a count over the summaries alone, without the
  # join to hosts (review of #437: two thirds of the count at 1,000,000 hosts); otherwise the page's scope.
  def total(totals = nil)
    @total ||= if totals && distribution && [ q, tag, status, cis ].none?
                 totals.by_distribution.fetch(FleetDistributions.values.fetch(distribution), [ 0 ]).first
    elsif q.nil? && tag.nil?
                 summary_filters(HostComplianceSummary.from("host_compliance_summaries summaries")).count(:all)
    else
                 scope.count(:all)
    end
  end

  def page
    @page ||= KeysetPage.new(scope:, keys: KEYS.fetch(sort), lookup: Host.joins(SUMMARIES), per_page: PER_PAGE, **@cursor)
  end

  # This page's rows: one more query for their last reports, and one for the status lamps.
  def rows
    @rows ||= begin
      hosts = page.rows
      ActiveRecord::Associations::Preloader.new(records: hosts, associations: :liveness).call
      reports = hosts.empty? ? {} : Host.where(id: hosts.map(&:id)).joins(CIS_DETAILS)
                                        .pluck(:id, "hc.received_at", "hps.received_at", Arel.sql(HostEvidence::COMPLIANCE_PAGE)).to_h { |id, *rest| [ id, rest ] }
      hosts.map do |host|
        config_received_at, packages_received_at, reenrolled = reports.fetch(host.id)
        CisRow.new(host:, cis_passed: host.cis_passed, cis_counted: host.cis_counted, cis: CIS_SEVERITIES.index_with { |s| host.public_send(:"cis_#{s}") },
                   config_received_at:, packages_received_at:, reenrolled:)
      end
    end
  end

  def filtered? = [ q, tag, distribution, status, cis ].any?

  # Whether the page was asked for by a cursor (Previous or Next), so an empty page may only mean its hosts moved on.
  def cursor? = @cursor.any?

  # Query parameters for a link, keeping the filters and the sort unless changed (nil removes one). Defaults are left out,
  # and so is the cursor: a changed filter or sort starts at the first page.
  def params_with(**changes)
    { q:, tag:, distribution:, status:, cis:, sort: (sort unless sort == "worst") }.merge(changes).compact
  end

  def aria_sort(column) = sort == column ? "ascending" : "none"
end
