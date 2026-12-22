# The recount of each host's findings on kernels that are not running (vuln_kernel_not_running, VT-RISK-PAGE #263)
# after the upgrade that added them, online (review of #331, S3): hourly (config/recurring.yml), it carries on from the
# last batch committed (ComplianceFixRecount on compliance_kernel_recounts) for at most RUN_FOR, then stops until the
# next hour, and drops the progress table once every host is recounted; after that it does nothing. Each batch locks
# its 100 summary rows in host order in one statement, as a summary flush does, so it runs beside the server. Until a
# host is recounted, the Risk page says its kernels not running are "not counted yet".
#
# The job and bin/rails compliance_summaries:recount_kernels hold one session advisory lock (SessionLock, LOCK_KEY)
# while they recount, so they never run at once: whichever comes second finds the lock held and does nothing (review
# of #331, nit b). limits_concurrency keeps two jobs apart; the lock keeps the task and a job apart. Each batch, and
# the drop of the progress table, first checks the lock is still held (SessionLock::Lost otherwise; the next run carries
# on from the last batch committed).
class ComplianceKernelRecountJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "compliance_kernel_recount", duration: 2.hours, on_conflict: :discard

  TABLE = "compliance_kernel_recounts".freeze
  RUN_FOR = 50.minutes
  LOCK_KEY = "263, 1".freeze
  # What recount! returns when another recount holds the lock.
  BUSY = :busy

  # The hosts recounted, nil when there was nothing to do, or BUSY.
  def perform = self.class.recount!(stop_at: Process.clock_gettime(Process::CLOCK_MONOTONIC) + RUN_FOR, log: ->(message) { Rails.logger.info("[kernel_recount] #{message}") })

  # Recounts under the lock until stop_at (a monotonic clock time; nil: every host), and drops the progress table when
  # it reached the last host. Returns the hosts recounted, nil when the recount is finished already, or BUSY when the
  # job or the task holds the lock.
  def self.recount!(stop_at:, log:)
    recount = ComplianceFixRecount.new(table: TABLE, log:)
    return nil unless recount.needed?

    ran = SessionLock.hold(LOCK_KEY) do |still_held|
      next [ nil ] unless recount.needed? # the other one finished it after this one looked

      done = recount.run!(stop_at:, still_held:)
      still_held.call
      ApplicationRecord.connection.drop_table(TABLE, if_exists: true) if recount.finished?
      [ done ]
    end
    ran.nil? ? BUSY : ran.first
  end
end
