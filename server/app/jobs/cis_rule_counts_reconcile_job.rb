# Reconciles the per-rule fleet counts with the CIS results once a day (UB-CIS-COUNTS #415, ADR 0037; review of #424):
# CisRuleCounts.reconcile!, which syncs any host key that is out of date, then in one snapshot appends what the counts
# lack or have too much of, and reports any correction. A missed or doubled change so lasts at most a day. It reads
# every result once (measured in docs/backlog/specs/ub-cis-counts.md), so it runs on the evaluation queue. One runs at a
# time. Out-of-date hosts that stay locked are left for the next run, slice by slice (CisRuleCounts.reconcile!); a run
# whose snapshot waits past the lock timeout for the backfill's cursor table (a rebuild, or a backfill batch, holds it)
# leaves the correction to the next day, and says so (review of #424).
class CisRuleCountsReconcileJob < ApplicationJob
  queue_as :evaluation

  limits_concurrency to: 1, key: "cis_rule_counts_reconcile", duration: 1.hour

  def perform
    result = CisRuleCounts.reconcile!
    Rails.logger.info("[cis] fleet counts reconciled: #{result.synced} host keys synced, #{result.busy} busy, #{result.corrected.size} counts corrected") unless result.skipped
    result
  rescue ActiveRecord::LockWaitTimeout
    Rails.logger.warn("[cis] fleet counts not corrected: cis_rule_count_backfills stayed locked past #{CisRuleCounts::LOCK_TIMEOUT} (a rebuild, or a backfill batch, held it); the next run does it")
    nil
  end
end
