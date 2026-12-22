# Since #430 a re-enrolled host is not evaluated until its new machine reports (HostEvidence), marked as the
# re-enrollment starts. This queues the same for hosts whose re-enrollment is under way as the server is upgraded: they are
# matched and their CIS rules evaluated once, in the background, and both now find their reports to be the previous
# machine's. It changes no row itself. The read is one pass over the hosts that have more than one agent credential or
# are pending, normally few.
class MarkReenrolledHostsNotEvaluated < ActiveRecord::Migration[8.1]
  BATCH = 500

  def up
    enrolled_again = AgentCredential.group(:host_id).having("count(*) > 1").select(:host_id)
    hosts = Host.in_fleet.where(id: enrolled_again).or(Host.where(enrollment_state: "pending"))
    { VulnerabilityMatchJob => HostEvidence.superseded_packages(hosts.select(:id)), CisEvaluationJob => HostEvidence.superseded_configs(hosts.select(:id)) }.each do |job, ids|
      ids.sort.each_slice(BATCH) { |slice| ActiveRecord.after_all_transactions_commit { job.perform_later(host_ids: slice) } }
    end
  end

  def down
    # Nothing to undo: the older code evaluates each host again at its next report, import or rule change.
  end
end
