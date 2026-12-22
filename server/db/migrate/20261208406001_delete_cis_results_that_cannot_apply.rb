# UB-CIS-SKIP (#406, ADR 0036 section 7): the evaluator now stores no result for a rule that cannot apply to the host's
# os, and readers derive it. This deletes the rows it stored before: the not_applicable and not_evaluated results of
# rules whose current applies_to cannot match the host's os. A real result (pass, fail, not_readable) is never deleted
# here; the evaluator removes it, with its change to not_applicable, when it next evaluates the host.
#
# It runs inside db:prepare, before the server starts, after the deploy has stopped the old container, so it is
# downtime: it deletes for at most INLINE_SECONDS, then enqueues CisStaleResultsPruneJob for the rest (review of #412).
# A row left behind reads exactly as the derived result would, so the rest can wait. If the job cannot be enqueued, it
# says so, and bin/rails rules:prune_stale_results deletes the rest (docs/operations/upgrades.md).
#
# The SQL is this migration's own copy of CisEvaluation::StaleRows' (so a later change to that class does not change
# what this migration did): batches of BATCH_HOSTS hosts in id order, each one short transaction that takes its hosts'
# rows FOR UPDATE SKIP LOCKED, as the evaluator locks them, then deletes with lock_timeout LOCK_TIMEOUT. No counted
# result is deleted, so the summaries' trigger marks no host. Nothing to undo: the evaluator writes no such row again.
class DeleteCisResultsThatCannotApply < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INLINE_SECONDS = 5
  BATCH_HOSTS = 50
  LOCK_TIMEOUT = "2s".freeze
  STALE = <<~SQL.squish.freeze
    r.result IN ('not_applicable', 'not_evaluated')
    AND jsonb_typeof(i.stable -> 'os' -> 'id') = 'string' AND (i.stable -> 'os' ->> 'id') ~ '[^\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]'
    AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(v.applies_to) p
                     WHERE p ->> 'distribution' = i.stable -> 'os' ->> 'id'
                       AND (p -> 'versions' IS NULL OR p -> 'versions' @> jsonb_build_array(i.stable -> 'os' -> 'version_id')))
  SQL

  def up
    deadline = clock + INLINE_SECONDS
    deleted = 0
    last = 0
    loop do
      return say("deleted #{deleted} CIS results of rules that cannot apply to their host", true) if (ids = next_hosts(last)).empty?

      deleted += delete_batch(ids)
      last = ids.last
      break if clock > deadline
    end
    say "deleted #{deleted} CIS results of rules that cannot apply to their host in #{INLINE_SECONDS} s; the rest is deleted in the background", true
    enqueue(last)
  end

  def down; end

  private

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def next_hosts(after) = select_values("SELECT id FROM hosts WHERE id > #{Integer(after)} ORDER BY id LIMIT #{BATCH_HOSTS}").map(&:to_i)

  def delete_batch(ids)
    transaction do
      execute "SET LOCAL lock_timeout = #{quote(LOCK_TIMEOUT)}"
      got = select_values("SELECT id FROM hosts WHERE id IN (#{ids.join(',')}) ORDER BY id FOR UPDATE SKIP LOCKED").map(&:to_i)
      got.empty? ? 0 : exec_delete("DELETE FROM cis_results r USING host_inventories i, cis_rules c, cis_rule_versions v " \
                                   "WHERE r.host_id IN (#{got.join(',')}) AND i.host_id = r.host_id AND c.id = r.cis_rule_id " \
                                   "AND v.id = c.current_version_id AND #{STALE}")
    end
  rescue ActiveRecord::LockWaitTimeout
    0 # left for the job
  end

  def enqueue(after)
    CisStaleResultsPruneJob.perform_later(after:)
  rescue StandardError => e
    say "could not enqueue CisStaleResultsPruneJob (#{e.class}); run bin/rails rules:prune_stale_results to delete the rest", true
  end
end
