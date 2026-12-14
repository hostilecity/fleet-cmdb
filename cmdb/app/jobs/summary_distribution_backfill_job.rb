# Copies the distribution into the summary rows migration 20261212392002 left after its few seconds at container start
# (UB-DASH #392, the bounded boot of #412): SummaryDistributionBackfill for at most TIME_LIMIT, then enqueues itself again
# after the last host it reached, until every row is copied, and refreshes open fleet pages once at the end. A row not
# copied yet reads "Not known yet", never "Not reported". Retried or duplicated runs are safe: a run copies only rows
# still 'unsynced', and one runs at a time. If a run is lost, bin/rails compliance_summaries:rebuild copies the rest.
class SummaryDistributionBackfillJob < ApplicationJob
  queue_as :default

  TIME_LIMIT = 10.minutes

  limits_concurrency to: 1, key: "summary_distribution_backfill", duration: TIME_LIMIT + 5.minutes

  def perform(after: 0)
    result = SummaryDistributionBackfill.run!(after:, deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + TIME_LIMIT.to_f)
    Rails.logger.info("[summaries] copied the distribution of #{result.synced} hosts up to host #{result.last_host_id}")
    result.done ? FleetBroadcast.refresh : self.class.perform_later(after: result.last_host_id)
    result
  end
end
