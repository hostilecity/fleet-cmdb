# Matches again the hosts on a Ubuntu Pro profile whose evidence no longer gives it (UB-PRO #389, ADR 0036 Amendment 1): the
# contract's date passed, or the last config report is older than ProEvidence::FRESH. A host that reports is moved by its
# report (ProEvidence.reconsider!); this is for one that does not, whose Pro fixes would otherwise stay Fix available for
# ever. Hourly (config/recurring.yml).
#
# One scan of the evaluations for the hosts on a Pro profile, then one read of their evidence a BATCH, and one job a host to
# move, as its report would queue: a move writes every active finding of the host (about 0.7 s for 4,480, holding its row), so
# a job of many hosts would hold them all for as long. A run repeated before those jobs ran queues them again, and the
# second match of a host changes nothing.
class ProEvidenceExpiryJob < ApplicationJob
  queue_as :default

  BATCH = 1_000

  def perform(now: Time.current)
    profiles = Ecosystems.supported.flat_map { |standard| Ecosystems.pro_profiles(standard).keys }
    on_pro = HostVulnerabilityEvaluation.where(state: "evaluated", ecosystem: profiles).order(:host_id).pluck(:host_id, :ecosystem)
    on_pro.each_slice(BATCH).flat_map do |slice|
      ids = ProEvidence.moved(slice, now:)
      ActiveJob.perform_all_later(ids.map { |id| VulnerabilityMatchJob.new(host_ids: [ id ]) })
      ids
    end
  end
end
