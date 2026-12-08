# UB-CIS-SKIP (#406, ADR 0036 section 7): the evaluator now stores no result for a rule that cannot apply to the host's
# os, and readers derive it. This deletes the rows it stored before: the not_applicable and not_evaluated results of
# rules whose current applies_to cannot match the host's os (CisEvaluation::StaleRows, which says how it batches and
# locks).
#
# Outside a transaction, so agents keep reporting, for at most INLINE_SECONDS. A row left behind reads exactly as the
# derived result would, so nothing waits for the rest: the migration says how many hosts it reached, and
# bin/rails rules:prune_stale_results deletes what remains (docs/operations/upgrades.md). Nothing to undo: the
# evaluator writes no such row again.
class DeleteCisResultsThatCannotApply < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INLINE_SECONDS = 120

  def up
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = CisEvaluation::StaleRows.run!(deadline: started + INLINE_SECONDS)
    seconds = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(1)
    say "deleted #{result.deleted} CIS results of rules that cannot apply to their host, in #{result.batches} batches, #{seconds} s", true
    return if result.done && result.skipped.zero?

    say "not finished (#{result.skipped} busy hosts skipped#{", stopped after host #{result.last_host_id}" unless result.done}): " \
        "the rest read as before; run bin/rails rules:prune_stale_results to delete them (docs/operations/upgrades.md)", true
  end

  def down; end
end
