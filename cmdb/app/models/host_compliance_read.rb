# A host's CIS-aligned summary and vulnerability bucket counts, as the operator API reads them (OP-COMPLIANCE #348,
# ADR 0033, FR-S.6, FR-2.2, FR-2.6; docs/api/operator/README.md, "Compliance"). Any host, retired included. Never the
# machine identifier, rule text (ADR 0010's wording stays inside the app), or anything about a credential.
#
# Each field names its source (docs/backlog/specs/op-compliance.md):
# - cis: the rows of the host's Configuration tab (CisCompliance.tab_rows), so the counts are the tab's own, with the
#   pass rate's formula (CisCompliance::Summary#pass_rate: not applicable and not evaluated left out, nil when nothing
#   counts) and the keys of the failing rules. Bounded by the number of rules: no paging.
# - vulnerabilities: the host's summary row only (ADR 0026, as the fleet list and the Risk page read it): never a scan
#   of its findings.
#
# The numbers never make a host look safer than the evidence (the dashboard's honesty rules, VT-M5):
# - A part never evaluated is evaluated: false with no counts (null), never zeros.
# - Open findings with no bucket yet are counted apart (not_triaged), from the same row, so the four buckets are never
#   read as every finding.
# - caveats lists, as fixed codes, every reason the counts may be behind the evidence or read lower than it would make
#   them: the report they come from is old or newer than the evaluation, the advisory, Debian tracker, KEV or EPSS data
#   is stale or was never imported, a re-triage, re-evaluation or recount has not reached the host, or one failed. An
#   empty list means nothing the server knows of qualifies the counts. Nothing is withheld: the counts match their
#   source, with the reasons beside them, as the dashboard's tiles keep the count and qualify it.
#
# The fleet-wide reasons are read before the host's rows (as HostVulnerabilitiesController reads the signals before the
# summary), so a run that commits between the two statements can only leave a newer count beside an older reason, never
# an older count beside "nothing pending".
class HostComplianceRead
  RESULT_FIELDS = { "pass" => "passed", "fail" => "failed", "not_readable" => "not_readable", "not_applicable" => "not_applicable",
                    "not_evaluated" => "not_evaluated" }.freeze
  BUCKETS = %w[fix attention low_risk ignorable].freeze

  # The caveats, in the order they are listed (docs/api/operator/README.md describes each).
  CIS_CAVEATS = %w[not_evaluated config_report_overdue config_report_pending rule_evaluation_pending rule_evaluation_failed].freeze
  VULNERABILITY_CAVEATS = %w[not_evaluated not_triaged package_report_old package_report_pending advisory_data_stale tracker_data_stale
                             kev_data_stale epss_data_stale retriage_pending retriage_failed summary_recount_pending upgrade_recount_pending].freeze

  # The fleet-wide reasons, in one statement: each EXISTS an index probe (the partial indexes on triage_signal_changes and
  # evaluation_runs), and the upgrade recounts' progress tables, which exist only until each recount has finished.
  # EPSS changes are not in Signals::Freshness's KEV re-triage, since no KEV finding depends on them, but they move
  # findings between buckets (rules N2 and I5), so here they count as a re-triage waiting.
  FLEET_SQL = <<~SQL.squish.freeze
    SELECT EXISTS (SELECT 1 FROM triage_signal_changes t WHERE t.kind = 'epss' AND t.cve_id IS NOT NULL),
           EXISTS (SELECT 1 FROM evaluation_runs r WHERE r.kind = 'cis_rules' AND r.state IN ('queued', 'running')),
           EXISTS (SELECT 1 FROM evaluation_runs r WHERE r.kind = 'cis_rules' AND r.state = 'failed'),
           ARRAY(SELECT to_regclass(t)::text FROM unnest(ARRAY[:tables]::text[]) t)
  SQL

  # The host's rows the vulnerability part reads, in one statement of primary-key and unique-index probes: its summary
  # (the counts), its last matching run, its package report, its config report, and whether it waits in the recount queue.
  HOST_SQL = <<~SQL.squish.freeze
    SELECT s.host_id IS NOT NULL, s.vuln_evaluated, s.vuln_fix, s.vuln_attention, s.vuln_low_risk, s.vuln_ignorable, s.vuln_open,
           e.evaluated_at, e.ecosystem, e.package_set_id, p.package_set_id, p.received_at, c.received_at,
           EXISTS (SELECT 1 FROM host_compliance_recounts q WHERE q.host_id = :id)
      FROM (SELECT :id::bigint AS id) h
      LEFT JOIN host_compliance_summaries s ON s.host_id = h.id
      LEFT JOIN host_vulnerability_evaluations e ON e.host_id = h.id
      LEFT JOIN host_package_sets p ON p.host_id = h.id
      LEFT JOIN host_configs c ON c.host_id = h.id
  SQL

  def initialize(host, now: Time.current)
    @host = host
    @now = now
  end

  def as_json(*)
    load_fleet
    load_host
    { "host_id" => @host.id, "cis" => cis, "vulnerabilities" => vulnerabilities }
  end

  private

  def connection = ApplicationRecord.connection

  def load_fleet
    @signals = Signals::Freshness.statuses(now: @now).index_by(&:signal)
    @epss_pending, @rules_pending, @rules_failed, recount_tables = connection.select_all(ApplicationRecord.sanitize_sql_array([ FLEET_SQL, { tables: ComplianceFixRecount::TABLES } ])).cast_values.first
    @recount_tables = recount_tables.compact
  end

  def load_host
    row = connection.select_all(ApplicationRecord.sanitize_sql_array([ HOST_SQL, { id: @host.id } ])).cast_values.first
    @summary, @vuln_evaluated, fix, attention, low_risk, ignorable, @open, @evaluated_at, @ecosystem, @evaluated_set, @package_set,
      @packages_received_at, @config_received_at, @queued = row
    @buckets = [ fix, attention, low_risk, ignorable ]
    @rows = CisCompliance.tab_rows(@host.id)
  end

  # The CIS-aligned part, from the Configuration tab's rows.
  def cis
    results = @rows.map { |_, result| result }
    counts = RESULT_FIELDS.values.index_with(0)
    results.each { |result| counts[RESULT_FIELDS.fetch(result&.result || "not_evaluated")] += 1 }
    evaluated = results.compact.reject { |result| result.result == "not_evaluated" }
    base = { "config_report_received_at" => iso(@config_received_at) }
    return { "evaluated" => false, **counts.transform_values { nil }, "score" => nil, "failing_rules" => nil, "evaluated_at" => nil, **base, "caveats" => [ "not_evaluated" ] } if evaluated.empty?

    counted = counts.values_at("passed", "failed", "not_readable").sum
    { "evaluated" => true, **counts, "score" => counted.zero? ? nil : counts["passed"].fdiv(counted),
      "failing_rules" => @rows.filter_map { |rule, result| rule.key if result&.result == "fail" }.sort,
      "evaluated_at" => iso(evaluated.map(&:evaluated_at).max), **base, "caveats" => cis_caveats(evaluated) }
  end

  def cis_caveats(evaluated)
    caveats = []
    interval = ReportSchedule.intervals.fetch("config")
    caveats << "config_report_overdue" if ReportSchedule.state(received_at: @config_received_at, interval:, first_seen_at: @host.first_seen_at, now: @now) == :overdue
    caveats << "config_report_pending" if config_report_pending?(evaluated)
    caveats << "rule_evaluation_pending" if @rules_pending
    caveats << "rule_evaluation_failed" if @rules_failed
    caveats
  end

  # Whether the host's newest config snapshot is newer than every one its results were evaluated from: its new report
  # waits for CisEvaluationJob, so the results are the previous report's. A snapshot is written only when the config
  # changed, so a report that changed nothing never reads as pending.
  def config_report_pending?(evaluated)
    latest = ConfigSnapshot.where(host_id: @host.id).order(CisEvaluation::LATEST_SNAPSHOT).pick(:id)
    latest.present? && evaluated.filter_map(&:config_snapshot_id).none? { |id| id >= latest }
  end

  # The vulnerability part, from the summary row.
  def vulnerabilities
    base = { "package_report_received_at" => iso(@packages_received_at) }
    unless @summary && @vuln_evaluated
      return { "evaluated" => false, **BUCKETS.index_with { nil }, "not_triaged" => nil, "evaluated_at" => nil, **base, "caveats" => [ "not_evaluated" ] }
    end

    not_triaged = @open - @buckets.sum
    { "evaluated" => true, **BUCKETS.zip(@buckets).to_h, "not_triaged" => not_triaged, "evaluated_at" => iso(@evaluated_at), **base,
      "caveats" => vulnerability_caveats(not_triaged) }
  end

  def vulnerability_caveats(not_triaged)
    kev, epss = @signals.values_at(Signals::KEV, Signals::EPSS)
    max_age = Setting.vulnerability_badges[:report_max_age]
    {
      "not_triaged" => not_triaged.positive?,
      "package_report_old" => @packages_received_at.nil? || @packages_received_at < @now - max_age,
      # As HostSummary#report_pending?: the latest package set is not the one the last matching run evaluated.
      "package_report_pending" => @package_set != @evaluated_set,
      "advisory_data_stale" => Advisories::Freshness.statuses(now: @now).find { |status| status.ecosystem == @ecosystem }&.stale != false,
      "tracker_data_stale" => tracker_stale?,
      "kev_data_stale" => kev.stale,
      "epss_data_stale" => epss.stale,
      "retriage_pending" => kev.retriage == "pending" || @epss_pending,
      "retriage_failed" => kev.retriage == "failed",
      "summary_recount_pending" => @queued,
      "upgrade_recount_pending" => upgrade_recount_pending?
    }.select { |_, applies| applies }.keys
  end

  # The Debian tracker data of the release the host was evaluated for, as HostSummary#tracker_status reads it: stale or
  # never imported. A release with no tracker data to read (not in the release table) is no caveat.
  def tracker_stale?
    release = DebianTriage::Releases.for_ecosystem(@ecosystem)
    return false unless release

    DebianTriage::Freshness.statuses(now: @now).find { |status| status.release == release }&.stale != false
  end

  # Whether an upgrade's recount of every summary (ComplianceFixRecount) has not reached this host yet: its progress
  # table exists until the recount has finished, and holds the last host id recounted.
  def upgrade_recount_pending?
    @recount_tables.any? { |table| @host.id > ComplianceFixRecount.new(table:).last_host_id }
  end

  def iso(time) = time&.utc&.iso8601
end
