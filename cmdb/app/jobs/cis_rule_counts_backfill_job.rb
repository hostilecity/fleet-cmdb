# Counts the hosts migration 20261208415001 did not reach in its few seconds at container start (UB-CIS-COUNTS #415):
# CisRuleCounts.backfill! for at most TIME_LIMIT, then enqueues itself again, until every host is counted. Until then
# the rules list and version pages count from cis_results as before, so nothing waits for it to be right. The cursor is
# in the database (cis_rule_count_backfills), so a retried, duplicated or restarted run resumes where the last batch
# committed. One runs at a time. A batch whose hosts stay busy past the lock timeout is tried again after WAIT. A worker
# killed mid-run leaves the job failed, not retried: bin/rails rules:rebuild_counts, or rules:backfill_counts, finishes
# it (docs/operations/upgrades.md).
class CisRuleCountsBackfillJob < ApplicationJob
  queue_as :evaluation

  TIME_LIMIT = 10.minutes
  WAIT = 30.seconds

  limits_concurrency to: 1, key: "cis_rule_counts_backfill", duration: TIME_LIMIT + 5.minutes

  # after: where the migration stopped, for the log only; the cursor is read from the database.
  def perform(after: nil)
    result = CisRuleCounts.backfill!(deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + TIME_LIMIT.to_f)
    Rails.logger.info("[cis] counted the CIS results of #{result.hosts} hosts in #{result.batches} batches up to host #{result.last_host_id}#{' (done)' if result.done}")
    self.class.set(wait: result.hosts.zero? ? WAIT : 0).perform_later(after: result.last_host_id) unless result.done
    result
  end
end
