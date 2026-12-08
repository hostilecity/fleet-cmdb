module CisEvaluation
  # Deletes the stored results the evaluator no longer keeps (UB-CIS-SKIP, ADR 0036 section 7): the not_applicable and
  # not_evaluated rows of rules whose current applies_to cannot match the host's os. Readers derive exactly those
  # results from the host's os (CisEvaluation.derived), so a row left behind shows the same as none: deleting them only
  # saves the space. A real result (pass, fail, not_readable) is never deleted here; the evaluator removes it, with its
  # change to not_applicable in the history, when it next evaluates the host.
  #
  # Run once by 20261208406001 after the upgrade, within its time limit, and by bin/rails rules:prune_stale_results for
  # what that left. Batches of BATCH_HOSTS hosts in id order, after `after`, each one short transaction:
  # - its hosts' rows taken FOR UPDATE SKIP LOCKED, in id order, as CisEvaluation locks them: an evaluation of one of
  #   them in progress is never waited for, and that host is skipped (its rows are rewritten by the evaluation anyway);
  # - one DELETE of the rows of the hosts it got, with lock_timeout LOCK_TIMEOUT (ScopedLockTimeout). It fires
  #   host_compliance_summaries_cis_delete once; no counted result is in it, so it marks no host.
  # Then a PAUSE, so agents' writes and evaluations go on between batches.
  module StaleRows
    # About 3,600 rows a batch with both starter files on a mixed fleet, so a batch holds its hosts for about 0.2 s, as
    # CisEvaluation's LOCK_TARGET: measured at 100,000 hosts, 500 hosts a batch held them for 1.6 s.
    BATCH_HOSTS = 50
    PAUSE = 0.02
    LOCK_TIMEOUT = "2s".freeze

    # deleted rows, batches run, hosts skipped (busy, or their batch timed out), the last host id reached, and whether
    # every host was reached.
    Result = Data.define(:deleted, :batches, :skipped, :last_host_id, :done)

    # The row's rule, as its current version says, cannot apply to the host's os: the os is known (an id that is a
    # non-empty string, as CisRules::Evaluator.os_known? says) and no applies_to entry names its id with its version_id
    # (or with no versions), as CisRules::Evaluator.applies? matches.
    STALE = <<~SQL.squish.freeze
      r.result IN ('not_applicable', 'not_evaluated')
      AND jsonb_typeof(i.stable -> 'os' -> 'id') = 'string' AND i.stable -> 'os' ->> 'id' <> ''
      AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(v.applies_to) p
                       WHERE p ->> 'distribution' = i.stable -> 'os' ->> 'id'
                         AND (p -> 'versions' IS NULL OR p -> 'versions' @> jsonb_build_array(i.stable -> 'os' -> 'version_id')))
    SQL

    module_function

    # Deletes the stale rows of hosts after `after`, until every host is reached or `deadline` (a monotonic clock
    # reading) passes. Returns a Result.
    def run!(after: 0, deadline: nil, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }, pause: PAUSE)
      deleted = batches = skipped = 0
      last = after
      loop do
        return Result.new(deleted:, batches:, skipped:, last_host_id: last, done: false) if deadline && clock.call > deadline

        ids = Host.where("id > ?", last).order(:id).limit(BATCH_HOSTS).pluck(:id)
        return Result.new(deleted:, batches:, skipped:, last_host_id: last, done: true) if ids.empty?

        gone, busy = delete_batch(ids)
        deleted += gone
        skipped += busy
        batches += 1
        last = ids.last
        sleep(pause) if pause.positive?
      end
    end

    # Counts the stale rows, deleting nothing.
    def count = connection.select_value("SELECT count(*) FROM cis_results r #{JOINS} WHERE #{STALE}").to_i

    JOINS = "JOIN host_inventories i ON i.host_id = r.host_id JOIN cis_rules c ON c.id = r.cis_rule_id JOIN cis_rule_versions v ON v.id = c.current_version_id".freeze

    # [rows deleted, hosts skipped] for one batch.
    def delete_batch(ids)
      ScopedLockTimeout.within(connection, LOCK_TIMEOUT) do |c|
        got = c.select_values("SELECT id FROM hosts WHERE id IN (#{ids.join(',')}) ORDER BY id FOR UPDATE SKIP LOCKED").map(&:to_i)
        gone = got.empty? ? 0 : c.exec_delete("DELETE FROM cis_results r USING host_inventories i, cis_rules c, cis_rule_versions v " \
                                              "WHERE r.host_id IN (#{got.join(',')}) AND i.host_id = r.host_id AND c.id = r.cis_rule_id " \
                                              "AND v.id = c.current_version_id AND #{STALE}")
        [ gone, ids.size - got.size ]
      end
    rescue ActiveRecord::LockWaitTimeout
      Rails.logger.warn("[cis] a batch of stale CIS results waited over #{LOCK_TIMEOUT} for a lock; rules:prune_stale_results deletes them later")
      [ 0, ids.size ]
    end

    def connection = ApplicationRecord.connection

    private_class_method :delete_batch, :connection
  end
end
