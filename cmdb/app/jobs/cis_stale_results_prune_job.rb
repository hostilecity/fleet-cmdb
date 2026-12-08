# Deletes the CIS results the evaluator no longer keeps (UB-CIS-SKIP, #406): what migration 20261208406001 left after
# its few seconds at container start. Runs CisEvaluation::StaleRows for at most TIME_LIMIT, then enqueues itself again
# after the last host it reached, until every host is done. A row left behind reads exactly as the derived result, so
# nothing waits for it. Retried or duplicated runs are safe: a run deletes only rows that are still stale. One runs at a
# time (limits_concurrency), so a duplicate waits rather than skipping the hosts the other holds. A worker killed
# mid-run (a deploy that stops the jobs container past its shutdown timeout) leaves the job failed (Solid Queue's
# ProcessExitError), not retried, and nothing enqueues it again at the next boot: the rows it left read the same, and
# bin/rails rules:prune_stale_results finishes them (docs/operations/upgrades.md). A deploy that stops the worker within
# its shutdown timeout releases the job, which resumes from its `after` once the new worker starts.
class CisStaleResultsPruneJob < ApplicationJob
  queue_as :evaluation

  TIME_LIMIT = 10.minutes

  # The semaphore outlasts a run, so a successor never starts beside it.
  limits_concurrency to: 1, key: "cis_stale_results_prune", duration: TIME_LIMIT + 5.minutes

  def perform(after: 0)
    result = CisEvaluation::StaleRows.run!(after:, deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + TIME_LIMIT.to_f)
    busy = result.skipped.positive? ? ", #{result.skipped} busy hosts left for rules:prune_stale_results" : ""
    Rails.logger.info("[cis] deleted #{result.deleted} stale CIS results in #{result.batches} batches up to host #{result.last_host_id}#{busy}")
    self.class.perform_later(after: result.last_host_id) unless result.done
    result
  end
end
