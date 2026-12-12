# Reconciles the per-rule fleet counts with the CIS results once a day (UB-CIS-COUNTS #415, ADR 0037; review of #424):
# CisRuleCounts.reconcile!, which syncs any host key that is out of date, then in one snapshot appends what the counts
# lack or have too much of, and reports any correction. A missed or doubled change so lasts at most a day. It reads
# every result once (measured in docs/backlog/specs/ub-cis-counts.md), so it runs on the evaluation queue. One runs at a
# time; one that waits past the lock timeout (a rebuild) leaves the work to the next day, and says so.
class CisRuleCountsReconcileJob < ApplicationJob
  queue_as :evaluation

  limits_concurrency to: 1, key: "cis_rule_counts_reconcile", duration: 1.hour

  def perform
    result = CisRuleCounts.reconcile!
    Rails.logger.info("[cis] fleet counts reconciled: #{result.skipped ? 'skipped, a backfill is pending' : "#{result.synced} host keys synced, #{result.corrected.size} counts corrected"}")
    result
  rescue ActiveRecord::LockWaitTimeout
    Rails.logger.warn("[cis] fleet counts not reconciled: a rebuild held the counts; the next run does it")
    nil
  end
end
