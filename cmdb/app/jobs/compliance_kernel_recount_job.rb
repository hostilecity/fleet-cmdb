# The recount of each host's findings on kernels that are not running (vuln_kernel_not_running, VT-RISK-PAGE #263)
# after the upgrade that added them, online (review of #331, S3): hourly (config/recurring.yml), it carries on from the
# last batch committed (ComplianceFixRecount on compliance_kernel_recounts) for at most RUN_FOR, then stops until the
# next hour, and drops the progress table once every host is recounted; after that it does nothing. Each batch locks
# its 100 summary rows in host order in one statement, as a summary flush does, so it runs beside the server. Until a
# host is recounted, the Risk page says its kernels not running are "not counted yet".
class ComplianceKernelRecountJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "compliance_kernel_recount", duration: 2.hours, on_conflict: :discard

  TABLE = "compliance_kernel_recounts".freeze
  RUN_FOR = 50.minutes

  def perform
    recount = ComplianceFixRecount.new(table: TABLE, log: ->(message) { Rails.logger.info("[kernel_recount] #{message}") })
    return nil unless recount.needed?

    done = recount.run!(stop_at: Process.clock_gettime(Process::CLOCK_MONOTONIC) + RUN_FOR)
    ApplicationRecord.connection.drop_table(TABLE, if_exists: true) if recount.finished?
    done
  end
end
