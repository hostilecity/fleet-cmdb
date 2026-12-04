# Drops host_compliance_summaries.nothing_evaluated (#337), the stored generated column "no CIS check counted and no
# vulnerability count shown". Its only reader was the old worst-first index, host_compliance_summaries_worst, which
# 20261203335001 dropped when the Compliance page became CIS-aligned checks only (#335). Every summary write still
# computed it.
#
# DROP COLUMN changes only the catalogue: no row is read or rewritten (the old rows keep the value on disk, unread,
# until each is next updated or the table is rewritten), so at a million hosts it is as quick as at ten. It needs a
# moment of ACCESS EXCLUSIVE lock on the summaries, though, and while it waits for that lock every summary flush (every
# CIS, matching, heartbeat-status, or inventory commit) and every fleet page queues behind it. So it runs outside the
# migration's transaction, in a short one of its own with lock_timeout (LOCK_TIMEOUT), and tries again after a pause
# (PAUSE) when the lock is not granted, TRIES times in all, as Partitions#with_lock_timeout does. After the last try it
# raises, having changed nothing, and names the query that finds the holder (HOLDERS). The server container then exits
# and its restart tries again; a one-off migration container (step 3 of PgBouncer in docs/operations/scaling.md) does not
# restart, so it is run again (docs/operations/upgrades.md).
#
# down adds the column back with the same expression. Adding a stored generated column computes it for every row, so
# that rewrites the whole table under ACCESS EXCLUSIVE: fleet pages and summary flushes wait for the rewrite (4.5 s
# measured at 200,000 rows, so half a minute or more at a million). The lock is still taken with the same timeout and
# retries.
class DropNothingEvaluatedFromComplianceSummaries < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  TABLE = "host_compliance_summaries".freeze
  COLUMN = "nothing_evaluated".freeze
  # As 20261110193000 defined it: no CIS check counted and no vulnerability count shown.
  EXPRESSION = "(cis_passed + cis_failed + cis_not_readable) = 0 " \
               "AND NOT (vuln_evaluated OR (vuln_critical + vuln_high + vuln_medium + vuln_low + vuln_unknown) > 0)".freeze
  LOCK_TIMEOUT = "3s".freeze
  TRIES = 5
  PAUSE = 5 # seconds between tries
  # The sessions holding a lock on the summaries, oldest transaction first: works at any time, after the migration has
  # given up too (docs/operations/upgrades.md).
  HOLDERS = "SELECT a.pid, a.state, now() - a.xact_start AS open_for, a.query FROM pg_locks l JOIN pg_stat_activity a USING (pid) " \
            "WHERE l.relation = '#{TABLE}'::regclass AND a.pid <> pg_backend_pid() ORDER BY a.xact_start;".freeze

  def up
    with_lock_retries { |c| c.execute "ALTER TABLE #{TABLE} DROP COLUMN IF EXISTS #{COLUMN}" }
  end

  def down
    with_lock_retries { |c| c.execute "ALTER TABLE #{TABLE} ADD COLUMN IF NOT EXISTS #{COLUMN} boolean GENERATED ALWAYS AS (#{EXPRESSION}) STORED" }
  end

  private

  # Runs the block in a transaction of its own (a savepoint in a spec) with lock_timeout set, TRIES times when the lock
  # is not granted. Re-raises the last LockWaitTimeout with what to do.
  def with_lock_retries(&)
    attempt = 0
    begin
      attempt += 1
      ScopedLockTimeout.within(connection, LOCK_TIMEOUT, &)
    rescue ActiveRecord::LockWaitTimeout => e
      if attempt >= TRIES
        raise e.class, "#{TABLE}: lock not granted in #{TRIES} tries of #{LOCK_TIMEOUT}; nothing changed. A long transaction holds the summaries: " \
                       "find it with #{HOLDERS} The migration runs again when the server container restarts; run a one-off " \
                       "migration container again (docs/operations/upgrades.md). #{e.message}"
      end

      say "#{TABLE}: lock not granted in #{LOCK_TIMEOUT} (try #{attempt} of #{TRIES}); trying again in #{PAUSE} s"
      sleep PAUSE
      retry
    end
  end
end
