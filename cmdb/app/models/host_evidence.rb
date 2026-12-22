# Which of a host's stored reports are its current machine's (#430, FR-1.1, FR-S.6). A re-enrollment hands the host's
# identity to a rebuilt or another machine, but its reports, findings and CIS results are the previous machine's until the
# new one reports. So from the re-enrollment until then the host is not evaluated, on every page and in the operator API:
# - begin! (Host#transition!, the one way a re-enrollment starts) marks it so in the same transaction;
# - superseded keeps it so: vulnerability matching (HostContext) and CIS evaluation refuse reports received before the
#   newest credential of a host enrolled more than once, or while it is pending with one (its token not redeemed), so an
#   advisory import or a rule change in between does not evaluate the previous machine again;
# - first_report? has the new machine's first report of each type evaluated even when its content is what the previous
#   machine last reported, which otherwise queues nothing.
# Nothing is resolved or deleted: the findings are kept as any host's not evaluated now, and the next evaluation, of the
# new machine's own reports, resolves those that no longer apply.
module HostEvidence
  REASON = "reenrolled"
  DETAIL = "The host was re-enrolled, and its new machine has not sent the reports this needs yet."

  module_function

  # SQL: whether the oldest of times (columns of the outer query; NULLs, reports never sent, are left out) is a previous
  # machine's, for the host whose id and enrollment state are given: the host is pending with a credential, or a
  # credential that is not its first is newer. A host enrolled once has no previous machine. Probes of agent_credentials'
  # host_id index (one credential per enrollment).
  def superseded_sql(host_id:, state:, times:)
    "EXISTS (SELECT 1 FROM agent_credentials evidence_credentials WHERE evidence_credentials.host_id = #{host_id} " \
      "AND (#{state} = 'pending' OR (evidence_credentials.created_at > LEAST(#{times.join(', ')}) " \
      "AND EXISTS (SELECT 1 FROM agent_credentials earlier WHERE earlier.host_id = evidence_credentials.host_id AND earlier.id < evidence_credentials.id))))"
  end

  VULNERABILITIES = superseded_sql(host_id: "hosts.id", state: "hosts.enrollment_state", times: %w[host_inventories.received_at host_package_sets.received_at]).freeze
  CIS = superseded_sql(host_id: "hosts.id", state: "hosts.enrollment_state", times: %w[host_inventories.received_at host_configs.received_at]).freeze

  # As CIS, for a page's details query: hc is the config report. The Compliance page reads no vulnerability evaluation
  # (#335), so it reads the inventory (inv). The fleet list reads no inventory (UB-DASH), so there the vulnerability
  # evaluation (hve), which waits for the same inventory, says it is still a previous machine's.
  COMPLIANCE_PAGE = superseded_sql(host_id: "hosts.id", state: "hosts.enrollment_state", times: %w[inv.received_at hc.received_at]).freeze
  FLEET_LIST = "(hve.reason = '#{REASON}' OR #{superseded_sql(host_id: 'hosts.id', state: 'hosts.enrollment_state', times: %w[hc.received_at])})".freeze

  # The hosts of ids whose inventory or package report is a previous machine's. One query.
  def superseded_packages(ids) = Host.where(id: ids).left_joins(:inventory)
                                              .joins("LEFT JOIN host_package_sets ON host_package_sets.host_id = hosts.id").where(VULNERABILITIES).pluck(:id).to_set

  # The hosts of ids whose inventory or config report is a previous machine's. One query.
  def superseded_configs(ids) = Host.where(id: ids).left_joins(:inventory, :host_config).where(CIS).pluck(:id).to_set

  # Brings the host's key in the kept per-rule counts in line (cis_rule_counts_sync v02 counts a config report only when it
  # is the current machine's), for the rules list and the rule pages. Called where the answer changes: here, and by the
  # recorders at the new machine's first inventory and config report. An ordinary report calls nothing.
  def sync_rule_counts!(host_ids) = ApplicationRecord.connection.execute(ApplicationRecord.sanitize_sql_array([ "SELECT cis_rule_counts_sync(ARRAY[?]::bigint[])", Array(host_ids) ]))

  # Whether a report from host (as AgentHostLock.lock! loads it, with its credential's time) is its machine's first of a
  # type the host already has, last received at received_at (nil: the host has none, and its first is evaluated anyway).
  # Both times are the server's, but with several web nodes they can be two nodes' clocks. Should the one taking the first
  # reports be behind the one that redeemed the token by more than the time between, those reports count as the previous
  # machine's, and the host stays not evaluated until its next report of each type.
  def first_report?(host, received_at) = !received_at.nil? && received_at < host.credential_created_at

  # Marks a host not evaluated as its re-enrollment starts, under its row lock. A host never matched has no evaluation row
  # and reads as not evaluated already. The evaluation keeps the ecosystem and set its findings were last moved from, by
  # which they are still re-triaged while kept, and the matcher leaves both as they are for this reason. Its CIS results
  # become not evaluated through the evaluator, which records none of it in the history and keeps each one's last recorded
  # result for the new machine's to be compared with.
  # When the host was last evaluated, and as which profile, is kept with its findings (#447): the row's old values are read on
  # the right-hand side, so an evaluated row gives its own and one already not evaluated keeps what it has.
  def begin!(host)
    kept = HostVulnerabilityEvaluation.kept_from_sql("host_vulnerability_evaluations").transform_values { |sql| Arel.sql(sql) }
    HostVulnerabilityEvaluation.where(host_id: host.id)
                               .update_all(state: "not_evaluated", reason: REASON, detail: DETAIL, not_evaluated: [], not_evaluated_count: 0,
                                           kernel_not_matched: nil, kernel_release: nil, kept_from_at: kept[:at], kept_from_ecosystem: kept[:ecosystem],
                                           updated_at: Time.current)
    CisEvaluation.evaluate!([ host.id ])
    sync_rule_counts!(host.id)
  end
end
