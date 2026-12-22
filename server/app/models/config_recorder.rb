# Stores a config report for an agent's host (P2-S02, FR-2.1, DEC-07). Runs inside the request transaction,
# under the host row lock (AgentHostLock), like PackageRecorder, so concurrent reports for one host are
# serialised and a revocation that lands mid-request is still refused.
#
# - A report id already processed for the host is a duplicate: nothing changes.
# - When the content hash differs from the current facts', a snapshot is written. Otherwise only the report
#   details (times, manifest version, ignored keys) are updated.
#
# A new report, changed or not, satisfies the host's pending config report request (ReportRequests, P2-S03).
#
# Rule evaluation (P2-S06) runs after a new snapshot, or a re-enrolled host's first report (HostEvidence), for that host,
# once the transaction commits. Vulnerability matching runs after any report, changed or not, whose Ubuntu Pro evidence
# gives the host another profile (ProEvidence, UB-PRO).
module ConfigRecorder
  Result = Data.define(:report_id, :duplicate, :snapshot)

  module_function

  def record!(host_id:, credential_id:, report:)
    host = AgentHostLock.lock!(host_id:, credential_id:)
    now = Time.current
    unless ReportReceipts.record!(ConfigReportReceipt, host_id:, report_id: report.report_id, now:) # under the host lock (ADR 0027)
      return Result.new(report_id: report.report_id, duplicate: true, snapshot: false)
    end

    ReportRequests.satisfy!(host:, report_type: "config", report:, now:) # an operator's request (P2-S03)
    current = HostConfig.find_or_initialize_by(host_id:)
    first = HostEvidence.first_report?(host, current.received_at) # a re-enrolled host's new machine (#430)
    hash = report.content_hash
    snapshot = current.content_hash != hash
    details = { facts: report.facts, content_hash: hash, state_counts: report.counts, manifest_version: report.manifest_version,
                report_id: report.report_id, collected_at: report.collected_at, received_at: now }
    os = HostInventory.where(host_id:).pick(Arel.sql("stable -> 'os'"))
    baseline_state = BaselineEvaluation.stored_state(os:, facts: report.facts, dated_at: [ report.collected_at, now ].min, now:) # on every report, changed or not (UB-DEVIATIONS)
    if snapshot
      ConfigSnapshot.create!(host_id:, **details)
    end
    CisEvaluationJob.after_snapshot(host_id) if snapshot || first
    current.update!(**details, baseline_state:, ignored_keys: report.ignored_keys.first(AgentApi::ConfigReport::MAX_IGNORED), schema_version: report.schema_version)
    HostEvidence.sync_rule_counts!(host_id) if first
    ProEvidence.reconsider!(host_id)
    Result.new(report_id: report.report_id, duplicate: false, snapshot:)
  end
end
