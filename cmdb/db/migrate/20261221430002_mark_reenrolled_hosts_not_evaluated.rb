# Since #430 a re-enrolled host is not evaluated until its new machine reports (HostEvidence), marked as the
# re-enrollment starts. This does the same for hosts whose re-enrollment is under way as the server is upgraded: they are
# matched and their CIS rules evaluated once, in the background, and both now find their reports to be the previous
# machine's; and their keys in the kept rule counts are brought in line. The candidates, the hosts with more than one agent
# credential or pending, are read once, then checked BATCH at a time through indexes.
class MarkReenrolledHostsNotEvaluated < ActiveRecord::Migration[8.1]
  BATCH = 500

  def up
    (AgentCredential.group(:host_id).having("count(*) > 1").pluck(:host_id) | Host.where(enrollment_state: "pending").ids).sort.each_slice(BATCH) do |ids|
      in_fleet = Host.in_fleet.where(id: ids).ids
      configs = HostEvidence.superseded_configs(in_fleet).sort
      HostEvidence.sync_rule_counts!(configs) if configs.any?
      { VulnerabilityMatchJob => HostEvidence.superseded_packages(in_fleet).sort, CisEvaluationJob => configs }.each do |job, hosts|
        ActiveRecord.after_all_transactions_commit { job.perform_later(host_ids: hosts) } if hosts.any?
      end
    end
  end

  def down
    # Nothing to undo: the older code evaluates each host again at its next report, import or rule change.
  end
end
