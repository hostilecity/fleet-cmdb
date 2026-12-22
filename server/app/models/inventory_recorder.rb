# Stores an inventory report for an agent's host (P1-INVENTORY, FR-1.3, DEC-07, FR-S.1). Runs inside the
# request transaction, under the host row lock (AgentHostLock), so concurrent reports for one host are
# serialised and a revocation or re-enrollment that lands mid-request is still refused.
#
# - A report id already processed for the host is a duplicate: nothing changes (idempotency, layer 1).
# - The current inventory is replaced on every report; a snapshot is written only when the stable-field
#   hash changes (layer 2), which includes boot id changes, so reboots are visible.
# - A machine id different from the one the credential was enrolled with sets a visible warning on the host
#   and is audited once; the first inventory is audited too. Ordinary reports write no audit entries.
# - A new report, changed or not, satisfies the host's pending inventory report request (ReportRequests, P2-S03).
# - The reboot flag and the kernel build (FR-2.6) go to HostApplicability, written only when they change.
module InventoryRecorder
  Result = Data.define(:report_id, :duplicate, :snapshot)

  module_function

  def record!(host_id:, credential_id:, report:)
    host = AgentHostLock.lock!(host_id:, credential_id:)
    now = Time.current
    unless ReportReceipts.record!(InventoryReportReceipt, host_id:, report_id: report.report_id, now:) # under the host lock (ADR 0027)
      return Result.new(report_id: report.report_id, duplicate: true, snapshot: false)
    end

    ReportRequests.satisfy!(host:, report_type: "inventory", report:, now:) # an operator's request (P2-S03)
    inventory = HostInventory.find_or_initialize_by(host_id:)
    first = inventory.new_record?
    rebuilt = HostEvidence.first_report?(host, inventory.received_at) # a re-enrolled host's new machine (#430)
    os_before = inventory.stable&.dig("os")
    kernel_before = inventory.stable&.dig("kernel_version")
    hash = report.stable_hash
    snapshot = inventory.stable_hash != hash
    if snapshot
      InventorySnapshot.create!(host_id:, stable: report.stable, warnings: report.warnings, stable_hash: hash,
                                report_id: report.report_id, collected_at: report.collected_at, received_at: now)
    end
    inventory.update!(stable: report.stable, volatile: report.volatile, warnings: report.warnings, stable_hash: hash,
                      report_id: report.report_id, schema_version: report.schema_version,
                      collected_at: report.collected_at, received_at: now)

    if first
      Audit.record(actor: host, action: Audit::Actions::HOST_FIRST_INVENTORY, target: host,
                   changes: { "stable_hash" => [ nil, hash ] })
    end
    check_machine_id(host, credential_id, report.machine_id, now)
    HostApplicability.record_inventory!(host_id:, report:, now:) # the reboot flag (FR-2.6, #258), only when it changes
    HostEvidence.sync_rule_counts!(host_id) if rebuilt
    # A rule's applies_to depends on the operating system, so a host whose os changes (or is first known) is
    # evaluated again (P2-S06).
    CisEvaluationJob.after_snapshot(host_id) if rebuilt || os_before != report.stable["os"]
    BaselineEvaluation.refresh!(host_id, report.stable["os"]) if os_before != report.stable["os"] # another baseline, or the first known (UB-DEVIATIONS)
    # The kernel triage rules (I1, K1, K2) read the running kernel, so a new one re-classifies the host (a first inventory
    # comes before the first package report, which matches the host anyway; VT-BUCKETS #259).
    VulnerabilityTriage::HostFacts.changed!(host_id) if !first && kernel_before != report.stable["kernel_version"]
    # Its packages may have arrived first, and both must be the new machine's to match it (HostEvidence).
    VulnerabilityMatchJob.after_snapshot(host_id) if rebuilt && kernel_before == report.stable["kernel_version"]
    FleetBroadcast.hosts_changed([ host_id ]) if first # the fleet row gains its operating system
    Result.new(report_id: report.report_id, duplicate: false, snapshot:)
  end

  # FR-S.1 clone detection. The credential records the machine id seen at enrollment (or, when it was
  # unreadable then, the first one reported). A different one sets the host warning, audited only when it
  # changes, so a cloned VM is visible without an entry per report.
  def check_machine_id(host, credential_id, reported, now)
    return if reported.nil?

    credential = AgentCredential.find(credential_id)
    if credential.machine_id.nil?
      credential.update_column(:machine_id, reported)
    elsif credential.machine_id != reported && host.reported_machine_id != reported
      Host.where(id: host.id).update_all(machine_id_mismatch_at: now, reported_machine_id: reported)
      Audit.record(actor: host, action: Audit::Actions::HOST_MACHINE_ID_MISMATCH, target: host,
                   changes: { "machine_id" => [ credential.machine_id, reported ] })
    end
  end
  private_class_method :check_machine_id
end
