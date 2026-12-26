# A host's CIS evaluation or vulnerability matching that was asked for and has not run yet (#529). Both are queued once,
# by the report that changed something, and a later report with the same content queues nothing. So a job lost with its
# worker, or never queued because the process died after its commit, left the host on old results for good.
#
# - One row per host and kind, written in the transaction that asks for the job (request!) and deleted in the transaction
#   that does its work (done!), both holding the host's row lock. So the row is there exactly while the work is not done,
#   whatever becomes of the job.
# - HostJobSweepJob looks at the rows that are due (check_at) and queues a lost job again.
# - attempts counts how often it did. After ATTEMPTS it gives up: check_at is NULL, and the row stays, so the host still
#   counts as waiting. A newer report starts afresh.
class HostJobRequest < ApplicationRecord
  self.primary_key = %i[host_id kind]

  CIS = "cis".freeze
  MATCHING = "matching".freeze

  # How long a job may take to run before its request is looked at.
  GRACE = 10.minutes
  # How long after each time a job was queued again its request is looked at next. Growing, so a job that always fails is
  # tried a few times over a day, not all the time.
  WAITS = [ 1.hour, 6.hours, 1.day ].freeze
  ATTEMPTS = WAITS.size

  # Records that the host needs the job, and queues it once every transaction has committed.
  def self.request!(kind, host_id, job)
    now = Time.current
    job.requested = true
    upsert({ host_id:, kind:, job_id: job.job_id, attempts: 0, requested_at: now, check_at: now + GRACE }, unique_by: %i[host_id kind], record_timestamps: false)
    ActiveRecord.after_all_transactions_commit { job.class.perform_later(job) }
  end

  # The work of kind was done for these hosts, whose rows the caller has locked.
  def self.done!(kind, host_ids) = where(kind:, host_id: host_ids).delete_all
end
