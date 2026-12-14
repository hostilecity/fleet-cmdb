# Copies the distribution into the summary rows migration 20261212392002 left after its few seconds at container start
# (UB-DASH #392, the bounded boot of #412): each run first recounts the rows left whose host is outside the fleet profile
# (SummaryDistributionBackfill.recount_off_profile!), then copies in host id order for at most TIME_LIMIT in all, and
# enqueues itself again after the last host it reached, until every row is copied, then refreshes open fleet pages once.
# A row not copied yet reads "Not known yet", never "Not reported". Retried or duplicated runs are safe: a run copies
# only rows still 'unsynced', and one runs at a time. The daily task (config/recurring.yml) runs it with no cursor, so a
# lost run is started again within a day (review of #437); with no row left it ends after one index probe.
class SummaryDistributionBackfillJob < ApplicationJob
  queue_as :default

  TIME_LIMIT = 10.minutes

  limits_concurrency to: 1, key: "summary_distribution_backfill", duration: TIME_LIMIT + 5.minutes

  def perform(after: 0)
    return nil unless after.positive? || SummaryDistributionBackfill.pending?

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + TIME_LIMIT.to_f
    SummaryDistributionBackfill.recount_off_profile!(deadline:)
    result = SummaryDistributionBackfill.run!(after:, deadline:)
    Rails.logger.info("[summaries] copied the distribution of #{result.synced} hosts up to host #{result.last_host_id}")
    result.done ? FleetBroadcast.refresh : self.class.perform_later(after: result.last_host_id)
    result
  end
end
