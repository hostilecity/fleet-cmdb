# Moves the hosts on a Ubuntu Pro profile whose evidence no longer gives it (UB-PRO #389, ADR 0036 Amendment 1): the
# contract's date passed, or the last config report is older than ProEvidence::FRESH. A host that reports is moved by its
# report (ProEvidence.reconsider!); this is for one that does not, or that found no room then, whose Pro fixes would
# otherwise stay Fix available. Hourly (config/recurring.yml). Retired hosts are never matched, so they are left out.
#
# One scan of the evaluations for the hosts on a Pro profile, then one read of their evidence a BATCH until
# ProProfileMoveJob has no more room for a move of either kind. A host that detached, found no room and reports no more is
# found here too, and queued as the change it is, so the scan goes on when only the lapses' places are full. A mass lapse
# then costs what an hour with none does. Repeating it changes nothing: a waiting host is not queued twice.
class ProEvidenceExpiryJob < ApplicationJob
  queue_as :default

  BATCH = 1_000

  # Returns the hosts queued.
  def perform(now: Time.current)
    profiles = Ecosystems.supported.flat_map { |standard| Ecosystems.pro_profiles(standard).keys }
    rooms = [ ProProfileMoveJob::CHANGED_PRIORITY, ProProfileMoveJob::LAPSED_PRIORITY ].index_with { |priority| ProProfileMoveJob.room(priority) }
    waiting = ProProfileMoveJob.waiting_host_ids
    moves = Hash.new { |hash, priority| hash[priority] = [] }
    HostVulnerabilityEvaluation.where(state: "evaluated", ecosystem: profiles).where(host_id: Host.in_fleet.select(:id)).order(:host_id)
                               .pluck(:host_id, :ecosystem).each_slice(BATCH) do |slice|
      break if rooms.all? { |priority, room| moves[priority].size >= room }

      ProEvidence.moves(slice.reject { |host_id, _| waiting.include?(host_id) }, now:).each { |host_id, priority| moves[priority] << host_id }
    end
    moves.flat_map { |priority, host_ids| ProProfileMoveJob.queue!(host_ids, priority:) }
  end
end
