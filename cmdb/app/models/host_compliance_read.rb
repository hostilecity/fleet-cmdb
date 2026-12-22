# A host's CIS-aligned summary and vulnerability bucket counts, as the operator API reads them (OP-COMPLIANCE #348,
# ADR 0033, FR-S.6, FR-2.2, FR-2.6; docs/api/operator/README.md, "Compliance"). Any host, retired included. Never the
# machine identifier, rule text (ADR 0010's wording stays inside the app), or anything about a credential.
#
# Each field names its source (docs/backlog/specs/op-compliance.md):
# - distribution: the host's inventory os (HostDistribution, UB-API #405), read in the statement of the host's rows. When
#   it is null or not in the fleet profile, both parts carry the host caveat distribution_not_in_profile (ADR 0036
#   once-over default 1, decided by the owner 2026-12-07; served here for UB-DEVIATIONS #388, review of #427): an
#   off-profile host's CIS part otherwise reads as evaluated with every rule not applicable and no failures.
# - cis: the rows of the host's Configuration tab (CisCompliance.tab_rows), so the counts are the tab's own, with the
#   pass rate's formula (CisCompliance::Summary#pass_rate: not applicable and not evaluated left out, nil when nothing
#   counts) and the keys of the failing rules. Bounded by the number of rules: no paging.
# - vulnerabilities: the host's summary row only (ADR 0026, as the fleet list and the Risk page read it): never a scan
#   of its findings.
#
# - A re-enrolled host is not evaluated on both parts until its new machine's own reports are evaluated (HostEvidence, #430).
#
# The numbers never make a host look safer than the evidence (the dashboard's honesty rules, VT-M5):
# - A part never evaluated is evaluated: false with no counts (null), never zeros.
# - Open findings with no bucket yet are counted apart (not_triaged), from the same row, so the four buckets are never
#   read as every finding.
# - caveats lists, as fixed codes each with its scope (CIS_CAVEATS, VULNERABILITY_CAVEATS: "host" when it is about this
#   host, "fleet" when it is a fleet-wide state that may or may not reach it), each listed state in which the counts may
#   be behind the evidence or read lower than it would make them. Nothing is withheld: the counts match their source,
#   with the reasons beside them, as the dashboard's tiles keep the count and qualify it. Some states are not detected
#   and so never listed (the README's "Not covered"): gaps in backport data, and the CIS re-evaluation queued after an
#   operating system change, which nothing records (#355; the owner decided on 2026-12-06 that it gets no marker). A
#   host's re-triage after a kernel or listener evidence change is retriage_queued (#364).
#
# Every fleet-wide reason (the signals, runs, recount tables, data freshness and settings) is read before the host's rows
# (as HostVulnerabilitiesController reads the signals before the summary), so a run or import that commits between the
# statements can only leave a newer count beside an older reason, never an older count beside "nothing pending".
class HostComplianceRead
  RESULT_FIELDS = { "pass" => "passed", "fail" => "failed", "not_readable" => "not_readable", "not_applicable" => "not_applicable",
                    "not_evaluated" => "not_evaluated" }.freeze
  BUCKETS = %w[fix attention low_risk ignorable].freeze

  # Each caveat and its scope, in the order they are listed. The contract's enums are these keys (a spec checks it), and
  # docs/api/operator/README.md describes each.
  CIS_CAVEATS = { "not_evaluated" => "host", "distribution_not_in_profile" => "host", "config_report_overdue" => "host", "config_report_pending" => "host",
                  "rule_evaluation_pending" => "fleet", "rule_evaluation_failed" => "fleet" }.freeze
  # BaselineEvaluation::CODES are about the packages and the host the counts are of, so they are listed in this part,
  # evaluated or not (UB-DEVIATIONS #388).
  VULNERABILITY_CAVEATS = { "not_evaluated" => "host", "distribution_not_in_profile" => "host", **BaselineEvaluation::CODES.index_with("host"), "not_triaged" => "host", "packages_not_checked" => "host", "control_lapsed" => "host",
                            "listener_evidence_unknown" => "host", "package_report_old" => "host", "package_report_pending" => "host",
                            "retriage_queued" => "host", "summary_recount_pending" => "host", "upgrade_recount_pending" => "host",
                            "advisory_data_stale" => "fleet", "tracker_data_stale" => "fleet", "kev_data_stale" => "fleet", "epss_data_stale" => "fleet",
                            "retriage_pending" => "fleet", "retriage_failed" => "fleet" }.freeze

  # The upgrade recounts (ComplianceFixRecount progress tables) whose recount changes a summary column this read returns
  # (vuln_evaluated, the four buckets, vuln_open). None today: compliance_fix_recounts recounted VT-FIXABLE's fix counts
  # (dropped since), compliance_score_recounts the exposure, compliance_kernel_recounts vuln_kernel_not_running (review
  # of #360, N5). An upgrade whose recount changes one of those columns adds its table here.
  RECOUNTS = [].freeze

  # The fleet-wide reasons, in one statement: each EXISTS an index probe (the partial indexes on triage_signal_changes and
  # evaluation_runs), and which of RECOUNTS' progress tables exist (each only until its recount has finished).
  # EPSS changes are not in Signals::Freshness's KEV re-triage, since no KEV finding depends on them, but they move
  # findings between buckets (rules N2 and I5), so here they count as a re-triage waiting (owner, 2026-12-05).
  FLEET_SQL = <<~SQL.squish.freeze
    SELECT EXISTS (SELECT 1 FROM triage_signal_changes t WHERE t.kind = 'epss' AND t.cve_id IS NOT NULL),
           EXISTS (SELECT 1 FROM evaluation_runs r WHERE r.kind = 'cis_rules' AND r.state IN ('queued', 'running')),
           EXISTS (SELECT 1 FROM evaluation_runs r WHERE r.kind = 'cis_rules' AND r.state = 'failed'),
           ARRAY(SELECT to_regclass(t)::text FROM unnest(ARRAY[:tables]::text[]) t)
  SQL

  # The host's rows the vulnerability part reads, in one statement of primary-key and unique-index probes: its summary
  # (the counts), its last matching run (with the package and advisory pairs it could not check, and its re-check marker,
  # #364), its package report, its config report, its os (UB-CIS-SKIP: the rules that cannot apply to it have no stored row,
  # so the CIS part derives them), whether it waits in the recount queue, and whether a control on it is past its last day (one probe of
  # index_finding_decisions_active: its findings stay in Low risk by rule O1 until FindingDecisionExpiryJob ends it), and
  # its distribution from its inventory (HostDistribution, UB-API #405: a probe of its unique host_id index), so the os
  # and the distribution are read in the statement that reads the counts.
  # The kernel check and the baseline's facts are read there too (BaselineEvaluation, UB-DEVIATIONS).
  HOST_SQL = <<~SQL.squish.freeze
    SELECT s.host_id IS NOT NULL, s.vuln_evaluated, s.vuln_fix, s.vuln_attention, s.vuln_low_risk, s.vuln_ignorable, s.vuln_open,
           e.evaluated_at, e.ecosystem, e.package_set_id, COALESCE(e.not_evaluated_count, 0), e.retriage_requested_at IS NOT NULL, p.package_set_id,
           p.received_at, c.received_at, #{HostEvidence.superseded_sql(host_id: "h.id", state: "h.state", times: %w[i.received_at c.received_at])}, i.stable -> 'os',
           #{BaselineEvaluation.kernel_sql("i")}, #{BaselineEvaluation.columns("c").join(", ")},
           EXISTS (SELECT 1 FROM host_compliance_recounts q WHERE q.host_id = :id),
           EXISTS (SELECT 1 FROM finding_decisions d WHERE d.host_id = :id AND d.ended_at IS NULL AND d.kind = 'control' AND d.expires_on < :today),
           #{HostDistribution::COMPLIANCE_SQL}
      FROM (SELECT :id::bigint AS id, :state::text AS state) h
      LEFT JOIN host_compliance_summaries s ON s.host_id = h.id
      LEFT JOIN host_vulnerability_evaluations e ON e.host_id = h.id
      LEFT JOIN host_package_sets p ON p.host_id = h.id
      LEFT JOIN host_configs c ON c.host_id = h.id
      LEFT JOIN host_inventories i ON i.host_id = h.id
  SQL

  def initialize(host, now: Time.current)
    @host = host
    @now = now
  end

  def as_json(*)
    load_fleet
    load_host
    { "host_id" => @host.id, "distribution" => @distribution, "cis" => cis, "vulnerabilities" => vulnerabilities }
  end

  private

  def connection = ApplicationRecord.connection

  # Every fleet-wide reason, before any of the host's rows.
  def load_fleet
    @signals = Signals::Freshness.statuses(now: @now).index_by(&:signal)
    sql = ApplicationRecord.sanitize_sql_array([ FLEET_SQL, { tables: RECOUNTS } ])
    @epss_pending, @rules_pending, @rules_failed, recount_tables = connection.select_all(sql).cast_values.first
    @recount_tables = recount_tables.compact
    @advisories = Advisories::Freshness.statuses(now: @now, refused: false) # rule 9's qualifier is the dashboard tier's, not a caveat
    @trackers = DebianTriage::Freshness.statuses(now: @now)
    @report_max_age = Setting.vulnerability_badges[:report_max_age]
    @config_interval = ReportSchedule.intervals.fetch("config")
  end

  def load_host
    sql = ApplicationRecord.sanitize_sql_array([ HOST_SQL, { id: @host.id, state: @host.enrollment_state, today: @now.in_time_zone.to_date } ])
    @summary, @vuln_evaluated, fix, attention, low_risk, ignorable, @open, @evaluated_at, @ecosystem, @evaluated_set, @not_checked, @retriage_queued,
      @package_set, @packages_received_at, @config_received_at, superseded, os, kernel_not_matched, facts, current, dated_at, @queued, @control_lapsed, *distribution = connection.select_all(sql).cast_values.first
    @distribution = HostDistribution.build(*distribution, enrollment_state: @host.enrollment_state)
    @outside_profile = HostDistribution.outside_profile?(@distribution)
    os = JSON.parse(os) if os.is_a?(String)
    facts = JSON.parse(facts) if facts.is_a?(String)
    baseline = BaselineEvaluation.new(os:, facts: (facts || {} if current && @config_received_at), dated_at:, kernel_not_matched:, now: @now)
    @baseline = @outside_profile ? {} : baseline.codes.index_with(true)
    @buckets = [ fix, attention, low_risk, ignorable ]
    @rows = CisCompliance.tab_rows(@host.id, platform: [ os, !@config_received_at.nil? && !superseded ])
    # As the Vulnerabilities tab reads it (HostFacts.listener_coverage): one primary-key read of host_applicability.
    @listeners = VulnerabilityTriage::HostFacts.listener_coverage(@host.id, now: @now)
  end

  # The caveats that apply, as the contract gives them: { code, scope }, in the constant's order.
  def listed(table, applies)
    table.filter_map { |code, scope| { "code" => code, "scope" => scope } if applies[code] }
  end

  # The CIS-aligned part, from the Configuration tab's rows.
  def cis
    results = @rows.map { |_, result| result }
    counts = RESULT_FIELDS.values.index_with(0)
    results.each { |result| counts[RESULT_FIELDS.fetch(result&.result || "not_evaluated")] += 1 }
    # Evaluated only from the stored rows (review of #412): a derived result (a rule that cannot apply to the host's
    # os, UB-CIS-SKIP) says nothing about whether the evaluator has run. So a host that reported but was never evaluated
    # stays evaluated: false with null counts, as before. Only where every rule that can apply is disabled (or there is
    # none, as on an Ubuntu 26.10 host) and some rule is derived not applicable is there nothing left to evaluate: the host
    # reads as evaluated, as the stored not_applicable rows made it before, with its config report's time as evaluated_at.
    # A stored not_evaluated row of an enabled rule does not count: it was written before the host's first config report,
    # and the evaluation that replaces it has not run (re-review of #412).
    stored = results.grep(CisResult).reject { |result| result.result == "not_evaluated" }
    nothing_applies = @rows.all? { |rule, result| result.is_a?(CisCompliance::Derived) || !rule.enabled } &&
                      results.any? { |result| result.is_a?(CisCompliance::Derived) && result.result == "not_applicable" }
    base = { "config_report_received_at" => iso(@config_received_at) }
    if stored.empty? && !nothing_applies
      return { "evaluated" => false, **counts.transform_values { nil }, "score" => nil, "failing_rules" => nil, "evaluated_at" => nil, **base,
               "caveats" => listed(CIS_CAVEATS, "not_evaluated" => true, "distribution_not_in_profile" => @outside_profile) }
    end

    counted = counts.values_at("passed", "failed", "not_readable").sum
    { "evaluated" => true, **counts, "score" => counted.zero? ? nil : counts["passed"].fdiv(counted),
      "failing_rules" => @rows.filter_map { |rule, result| rule.key if result&.result == "fail" }.sort,
      "evaluated_at" => iso(stored.map(&:evaluated_at).max || @config_received_at), **base, "caveats" => listed(CIS_CAVEATS, cis_caveats(stored)) }
  end

  def cis_caveats(evaluated)
    {
      "distribution_not_in_profile" => @outside_profile,
      "config_report_overdue" => ReportSchedule.state(received_at: @config_received_at, interval: @config_interval, first_seen_at: @host.first_seen_at,
                                                      now: @now) == :overdue,
      "config_report_pending" => config_report_pending?(evaluated),
      "rule_evaluation_pending" => @rules_pending,
      "rule_evaluation_failed" => @rules_failed
    }
  end

  # Whether any evaluated result comes from a snapshot older than the host's newest config snapshot (review of #360, N2):
  # a changed config waits for CisEvaluationJob, or a rule change's run has re-evaluated only some rules on it. A host
  # evaluation names the newest snapshot on every evaluated row, so a host evaluated in full is never pending, and a
  # snapshot is written only when the config changed, so a report that changed nothing never reads as pending. Read as
  # CisEvaluation reads snapshots, with rows set aside for a partition move (Partitions.with_set_aside).
  def config_report_pending?(evaluated)
    latest = Partitions.with_set_aside(ConfigSnapshot).where(host_id: @host.id).order(CisEvaluation::LATEST_SNAPSHOT).pick(:id)
    latest.present? && evaluated.any? { |result| result.config_snapshot_id.nil? || result.config_snapshot_id < latest }
  end

  # The vulnerability part, from the summary row.
  def vulnerabilities
    base = { "package_report_received_at" => iso(@packages_received_at) }
    unless @summary && @vuln_evaluated
      return { "evaluated" => false, **BUCKETS.index_with { nil }, "not_triaged" => nil, "evaluated_at" => nil, **base,
               "caveats" => listed(VULNERABILITY_CAVEATS, "not_evaluated" => true, "distribution_not_in_profile" => @outside_profile, **@baseline) }
    end

    not_triaged = @open - @buckets.sum
    { "evaluated" => true, **BUCKETS.zip(@buckets).to_h, "not_triaged" => not_triaged, "evaluated_at" => iso(@evaluated_at), **base,
      "caveats" => listed(VULNERABILITY_CAVEATS, vulnerability_caveats(not_triaged)) }
  end

  def vulnerability_caveats(not_triaged)
    kev, epss = @signals.values_at(Signals::KEV, Signals::EPSS)
    {
      "distribution_not_in_profile" => @outside_profile,
      **@baseline,
      "not_triaged" => not_triaged.positive?,
      # The tab's "N package and advisory pairs could not be checked": findings can be missing.
      "packages_not_checked" => @not_checked.positive?,
      "control_lapsed" => @control_lapsed,
      # Rule N5 cannot move a finding into Needs attention without current listener evidence (the tab's listeners note).
      "listener_evidence_unknown" => @listeners != :known,
      "package_report_old" => @packages_received_at.nil? || @packages_received_at < @now - @report_max_age,
      # As HostSummary#report_pending?: the latest package set is not the one the last matching run evaluated.
      "package_report_pending" => @package_set != @evaluated_set,
      # The host's re-triage after a report changed its running kernel or listener evidence has not run (#364, owner
      # decision 2026-12-06: the evaluation row's marker, cleared only by the host's transitions).
      "retriage_queued" => @retriage_queued,
      "summary_recount_pending" => @queued,
      "upgrade_recount_pending" => upgrade_recount_pending?,
      "advisory_data_stale" => Advisories::Freshness.stale_for?(@advisories, @ecosystem),
      "tracker_data_stale" => tracker_stale?,
      "kev_data_stale" => kev.stale,
      "epss_data_stale" => epss.stale,
      "retriage_pending" => kev.retriage == "pending" || @epss_pending,
      "retriage_failed" => kev.retriage == "failed"
    }
  end

  # The triage data of the host's own tracker and release, for the profile it was evaluated on, as
  # HostSummary#tracker_status reads it (UB-TRACKERS): stale, never imported, or not available. A profile with no tracker
  # release to read is no caveat.
  def tracker_stale? = DebianTriage::Freshness.for_profile(@trackers, @ecosystem)&.stale || false

  # Whether one of RECOUNTS has not reached this host yet: its progress table holds the last host id recounted.
  def upgrade_recount_pending?
    @recount_tables.any? { |table| @host.id > ComplianceFixRecount.new(table:).last_host_id }
  end

  def iso(time) = time&.utc&.iso8601
end
