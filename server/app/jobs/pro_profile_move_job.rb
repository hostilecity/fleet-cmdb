# Matches one host again after its Ubuntu Pro evidence came to give it another profile (UB-PRO #389, ProEvidence): queued by
# the config report that shows it, or by ProEvidenceExpiryJob for a lapse no report shows.
#
# One contract usually covers many hosts, so they lapse at the same midnight, and a move writes every active finding of
# its host (about 0.7 s for 4,480). So these jobs are kept from piling up or holding back other work:
# - they run on the evaluation queue, after the batches of every fleet-wide run, so nothing else waits for more than the
#   moves already running: not package reports and imports (the default queue), nor a run (a new CVE);
# - a move for what a report says (Pro attached or detached, a service enabled) goes before one for a lapse
#   (ProEvidence.moves says which it is);
# - at most LIMIT of each kind wait at once, so lapses never take the place of a change. A host left out is tried again by
#   its next report, and every hour while it is on a Pro profile. One on the standard profile that waits is only shown
#   fewer fixes than it has;
# - a host already waiting is not queued again, except for a change while it waits for a lapse: its second job then finds
#   nothing to do;
# - one host a job, so a move holds one host's row.
class ProProfileMoveJob < VulnerabilityMatchJob
  queue_as :evaluation

  LIMIT = 5_000 # of each priority
  CHANGED_PRIORITY = 5 # a run's batches have 0, which goes first
  LAPSED_PRIORITY = 10

  # Queues those of the hosts that are not waiting, in order, while there is room; returns them. With none, only a count.
  def self.queue!(host_ids, priority:)
    return [] if host_ids.empty? || (free = room(priority)) <= 0

    ids = (host_ids - waiting_host_ids(..priority).to_a).first(free)
    ActiveJob.perform_all_later(ids.map { |id| new(host_ids: [ id ]).set(priority:) })
    ids
  end

  # How many more of a priority may be queued.
  def self.room(priority) = LIMIT - waiting(priority).count

  # The jobs of a priority, or a range of them, that have not started: ready, scheduled (a retry), or blocked. A running one
  # may have read its host's evidence before it changed, so it does not count; nor does a failed one. About LIMIT rows of
  # each at most.
  def self.waiting(priority = nil..)
    SolidQueue::Job.where(class_name: name, finished_at: nil, priority:).where.missing(:claimed_execution, :failed_execution)
  end

  def self.waiting_host_ids(priority = nil..)
    waiting(priority).pluck(:arguments).flat_map { |job| Array(job["arguments"]).first.to_h["host_ids"].to_a }.to_set
  end

  # Nothing to do when the host was matched on its profile while this waited (its package report, a run).
  def perform(host_ids:)
    on = HostVulnerabilityEvaluation.where(host_id: host_ids, state: "evaluated").pluck(:host_id, :ecosystem)
    ids = ProEvidence.moves(on).keys
    super(host_ids: ids) if ids.any?
  end
end
