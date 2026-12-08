# Deletes the CIS results the evaluator no longer keeps (UB-CIS-SKIP, #406): what migration 20261208406001 left after
# its few seconds at container start. Runs CisEvaluation::StaleRows for at most TIME_LIMIT, then enqueues itself again
# after the last host it reached, until every host is done. A row left behind reads exactly as the derived result, so
# nothing waits for it. Retried or duplicated runs are safe: a run deletes only rows that are still stale.
class CisStaleResultsPruneJob < ApplicationJob
  queue_as :evaluation

  TIME_LIMIT = 10.minutes

  def perform(after: 0)
    result = CisEvaluation::StaleRows.run!(after:, deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + TIME_LIMIT.to_f)
    Rails.logger.info("[cis] deleted #{result.deleted} stale CIS results in #{result.batches} batches up to host #{result.last_host_id}" \
                      "#{", #{result.skipped} busy hosts left for rules:prune_stale_results" if result.skipped.positive?}")
    self.class.perform_later(after: result.last_host_id) unless result.done
    result
  end
end
