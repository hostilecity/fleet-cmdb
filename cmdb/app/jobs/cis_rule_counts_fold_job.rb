# Folds the per-rule fleet counts' deltas every minute (UB-CIS-COUNTS #415, ADR 0037): CisRuleCounts.fold!, for at most
# TIME_LIMIT, the rest next minute. Readers add the deltas not folded yet, so a late or failed fold makes a read a little
# slower, never wrong. On the realtime queue with the other every-minute jobs; a fold is a few small statements a
# batch, and it never waits for an evaluation (they only append). Two folds at once run one after the other (a table
# lock only folds and rebuilds take); one that waits past the lock timeout leaves the work to the next minute.
class CisRuleCountsFoldJob < ApplicationJob
  queue_as :realtime

  TIME_LIMIT = 10.seconds

  def perform
    CisRuleCounts.fold!(deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + TIME_LIMIT.to_f)
  rescue ActiveRecord::LockWaitTimeout
    0
  end
end
