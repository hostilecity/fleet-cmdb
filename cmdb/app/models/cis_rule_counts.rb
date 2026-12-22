# Per-rule fleet counts kept by the database (UB-CIS-COUNTS #415, ADR 0037), for the rules list and a version page
# (CisPlatformCounts). Triggers append plus-or-minus counts to cis_rule_count_deltas whenever a CIS result is written or
# deleted, or a host enters or leaves the fleet, changes operating system, or sends its first config report
# (db/functions/cis_rule_counts_*). fold! adds them into cis_rule_fleet_counts every minute (CisRuleCountsFoldJob).
#
# - read sums the folded counts and the deltas not folded yet in one statement, so it is never behind the results and
#   two readers at once never see a delta twice or not at all: a fold deletes the deltas and adds them up in one
#   transaction.
# - It gives nil while the backfill has not reached every host (a row in cis_rule_count_backfills: after the upgrade,
#   or during a rebuild), or if a count is below zero (drift: a write the triggers did not see). The caller then counts
#   from cis_results, as before (CisPlatformCounts.scan), so a partial or drifted count is never shown.
# - Folds take cis_rule_fleet_counts SHARE ROW EXCLUSIVE, which only folds and rebuilds conflict with: two folds run
#   one after the other, and nothing else waits for one. Evaluations only append deltas, so they never wait for a fold.
module CisRuleCounts
  COLUMNS = "cis_rule_id, cis_rule_version_id, os_id, os_version, reported, result".freeze
  FOLD_BATCH = 10_000 # small enough that the fold job's 2 s limit bites between batches (review of #424)
  BACKFILL_HOSTS = 200
  LOCK_TIMEOUT = "2s".freeze
  RECOUNT_WORK_MEM = "64MB".freeze
  REBUILD_TRIES = 5
  REBUILD_PAUSE = 1
  DRIFT_REPORT_SECONDS = 900 # a count below zero is reported at most this often per process, not once a page view

  Backfill = Data.define(:hosts, :batches, :last_host_id, :done)
  # synced: host keys brought up to date; busy: out-of-date hosts whose rows stayed locked, left for the next run.
  Reconcile = Data.define(:synced, :busy, :corrected, :skipped)

  module_function

  def connection = ApplicationRecord.connection

  def sql(*statement) = ApplicationRecord.sanitize_sql_array(statement)

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # [[rule id, version id, result, os id, os version, reported, hosts]] for these rules, and rows with no rule, version
  # or result counting the fleet's hosts per platform; nil while the counts cannot be read (above). One statement.
  def read(rule_ids)
    rows = rows(rule_ids)
    return if rows.nil?

    if (negative = rows.find { |row| row.last.negative? })
      report_drift("count below zero: #{negative.inspect}")
      return
    end
    rows
  end

  # A count below zero: something wrote results or hosts with the triggers off. The daily reconcile heals it, or
  # bin/rails rules:reconcile_counts now.
  class Drift < StandardError; end

  # Reports drift found on read at most once every DRIFT_REPORT_SECONDS in this process (review of #424): until it is
  # healed every view of either page finds it again. ErrorReportLimit caps what reaches Sentry on top of this.
  def report_drift(message)
    now = clock
    return if @drift_reported_at && now - @drift_reported_at < DRIFT_REPORT_SECONDS

    @drift_reported_at = now
    Rails.error.report(Drift.new(message), handled: true, source: "cis_rule_counts")
  end

  # read's rows, below zero included; nil while the backfill is pending.
  def rows(rule_ids)
    ids = rule_ids.map { |id| Integer(id) }.presence || [ nil ]
    rows = connection.select_rows(sql(<<~SQL.squish, ids, ids))
      SELECT cis_rule_id, cis_rule_version_id, result, os_id, os_version, reported, sum(hosts)::bigint, false
        FROM (SELECT #{COLUMNS}, hosts FROM cis_rule_fleet_counts WHERE cis_rule_id IS NULL OR cis_rule_id IN (?)
              UNION ALL SELECT #{COLUMNS}, hosts FROM cis_rule_count_deltas WHERE cis_rule_id IS NULL OR cis_rule_id IN (?)) c
       GROUP BY #{COLUMNS}
      HAVING sum(hosts) <> 0
      UNION ALL
      SELECT NULL, NULL, NULL, NULL, NULL, NULL, NULL, true WHERE EXISTS (SELECT 1 FROM cis_rule_count_backfills)
    SQL
    rows.any?(&:last) ? nil : rows.map { |row| row.first(7) }
  end

  # Adds the deltas into cis_rule_fleet_counts, FOLD_BATCH at a time (oldest first), each batch one transaction, until
  # none are left or the deadline passes. Returns how many deltas it folded. Idempotent: a delta is deleted in the
  # transaction that adds it, so a fold that fails or is run twice adds nothing twice.
  def fold!(deadline: nil, batch: FOLD_BATCH)
    folded = 0
    loop do
      taken = fold_batch(batch)
      folded += taken
      break if taken < batch || (deadline && clock > deadline)
    end
    folded
  end

  def fold_batch(batch)
    ScopedLockTimeout.within(connection, LOCK_TIMEOUT) do |c|
      c.execute("LOCK TABLE cis_rule_fleet_counts IN SHARE ROW EXCLUSIVE MODE")
      taken = c.select_value(sql(<<~SQL.squish, Integer(batch))).to_i
        WITH taken AS (
          DELETE FROM cis_rule_count_deltas
           WHERE id IN (SELECT id FROM cis_rule_count_deltas ORDER BY id LIMIT ?)
          RETURNING #{COLUMNS}, hosts
        ), added AS (
          INSERT INTO cis_rule_fleet_counts AS c (#{COLUMNS}, hosts)
          SELECT #{COLUMNS}, sum(hosts) FROM taken GROUP BY #{COLUMNS} HAVING sum(hosts) <> 0 ORDER BY #{COLUMNS}
          ON CONFLICT (#{COLUMNS}) DO UPDATE SET hosts = c.hosts + EXCLUDED.hosts
        )
        SELECT count(*) FROM taken
      SQL
      c.execute("DELETE FROM cis_rule_fleet_counts WHERE hosts = 0") if taken.positive?
      taken
    end
  end

  # Whether the backfill has not reached every host yet (readers count from cis_results meanwhile).
  def pending? = connection.select_value("SELECT EXISTS (SELECT 1 FROM cis_rule_count_backfills)")

  # Counts the hosts after the backfill's cursor, BACKFILL_HOSTS at a time in id order, until every host is done or the
  # deadline passes; the last batch ends the backfill, and then it folds. The cursor row is the one source of truth
  # (review of #424): each batch takes it FOR UPDATE, reads where it is, syncs the hosts after it while holding their
  # rows FOR UPDATE (as the evaluator does), and moves it on; only a batch that holds it and finds no host after it
  # deletes it. So two backfills at once share one cursor, and a rebuild, which resets the cursor under the same lock,
  # restarts a running backfill rather than letting it end early. A batch whose rows stay busy past LOCK_TIMEOUT stops
  # the run; it is done next time. Safe to run twice: a host already counted is only compared.
  def backfill!(deadline: nil)
    hosts = batches = 0
    last = nil
    loop do
      ids = backfill_batch
      if ids == :done
        fold!
        return Backfill.new(hosts:, batches:, last_host_id: last, done: true)
      end
      break if ids.nil?

      hosts += ids.size
      batches += 1
      last = ids.last
      break if deadline && clock > deadline
    end
    Backfill.new(hosts:, batches:, last_host_id: last, done: false)
  end

  # One batch: the host ids it counted, :done when no cursor is left or none is after it, nil when busy.
  def backfill_batch
    ScopedLockTimeout.within(connection, LOCK_TIMEOUT) do |c|
      # A rebuild locks this table before it replaces the row, so a batch that waits for it plans and reads after the
      # rebuild commits, and finds its new cursor (spec/services/cis_rule_counts_concurrency_spec.rb).
      id, after = c.select_rows("SELECT id, after_host_id FROM cis_rule_count_backfills ORDER BY id LIMIT 1 FOR UPDATE").first
      next :done if id.nil?

      ids = c.select_values(sql("SELECT id FROM hosts WHERE id > ? ORDER BY id LIMIT ?", after, BACKFILL_HOSTS)).map(&:to_i)
      if ids.empty?
        c.execute(sql("DELETE FROM cis_rule_count_backfills WHERE id = ?", id))
        next :done
      end
      c.execute(sql("SELECT 1 FROM hosts WHERE id IN (?) ORDER BY id FOR UPDATE", ids))
      c.execute(sql("SELECT cis_rule_counts_sync(ARRAY[?]::bigint[])", ids))
      c.execute(sql("UPDATE cis_rule_count_backfills SET after_host_id = ? WHERE id = ?", ids.last, id))
      ids
    end
  rescue ActiveRecord::LockWaitTimeout
    nil
  end

  # The count tables are busy past every try (a rebuild).
  class Busy < StandardError; end

  # Forgets every count and counts again from cis_results (bin/rails rules:rebuild_counts): after a restore with
  # triggers off, a bulk load with session_replication_role = replica, or drift. The tables are emptied in one
  # transaction, locked in the order every other user takes them (the backfill's cursor, cis_rule_fleet_counts, the key
  # rows, the deltas). Each try waits at most LOCK_TIMEOUT for them, so evaluations and agent reports queue behind it
  # for no longer (review of #424); after REBUILD_TRIES it raises Busy. Then readers count from cis_results until the
  # backfill is done.
  def rebuild!(deadline: nil)
    tries = 0
    begin
      ScopedLockTimeout.within(connection, LOCK_TIMEOUT) do |c|
        c.execute("LOCK TABLE cis_rule_count_backfills, cis_rule_fleet_counts, cis_rule_count_hosts, cis_rule_count_deltas IN EXCLUSIVE MODE")
        %w[cis_rule_fleet_counts cis_rule_count_hosts cis_rule_count_deltas cis_rule_count_backfills].each { |table| c.execute("DELETE FROM #{table}") }
        c.execute("INSERT INTO cis_rule_count_backfills (after_host_id, started_at) VALUES (0, now())")
      end
    rescue ActiveRecord::LockWaitTimeout
      tries += 1
      raise Busy, "the count tables stayed busy for #{tries} tries of #{LOCK_TIMEOUT} (the daily reconcile, CisRuleCountsReconcileJob at 5:23, a long evaluation, or a session idle in transaction); nothing changed, try again" if tries >= REBUILD_TRIES

      sleep(REBUILD_PAUSE)
      retry
    end
    backfill!(deadline:)
  end

  # The counts that differ between the tables and a count from cis_results (bin/rails rules:check_counts), as
  # { [rule id, version id, result, os id, os version, reported] => [kept, recounted] }; empty when they agree. nil while
  # the backfill is pending. Both reads are in one REPEATABLE READ snapshot (review of #424): a result committed between
  # them would otherwise read as drift. Reads every result, so it is for an operator or the reconcile, never a page.
  def differences = snapshot(read_only: true) { compare(CisRule.ids) }

  # except: hosts left out of both sides (the reconcile's busy hosts, whose key rows are still out of date): what they add
  # to the kept counts under their key rows, and to the recount under their real keys. Correcting them now would count
  # them twice once their key is synced and their rows move.
  def compare(rule_ids, except: [])
    kept = rows(rule_ids)
    return if kept.nil?

    tally = ->(rows) { rows.to_h { |*key, hosts| [ key, hosts ] } }
    kept = tally.(kept)
    recounted = tally.(CisPlatformCounts.scan(rule_ids))
    if except.any?
      tally.(hosts_kept(rule_ids, except)).each { |key, hosts| kept[key] = kept[key].to_i - hosts }
      tally.(hosts_recounted(rule_ids, except)).each { |key, hosts| recounted[key] = recounted[key].to_i - hosts }
      [ kept, recounted ].each { |counts| counts.delete_if { |_, hosts| hosts.zero? } }
    end
    (kept.keys | recounted.keys).filter_map { |key| [ key, [ kept[key], recounted[key] ] ] unless kept[key] == recounted[key] }.to_h
  end

  # What these hosts add to the kept counts: under their key rows, where those count them.
  def hosts_kept(rule_ids, host_ids)
    connection.select_rows(sql(<<~SQL.squish, host_ids, rule_ids, host_ids))
      SELECT NULL::bigint, NULL::bigint, NULL::varchar, k.os_id, k.os_version, k.reported, count(*)
        FROM cis_rule_count_hosts k WHERE k.host_id IN (?) AND k.counted GROUP BY k.os_id, k.os_version, k.reported
      UNION ALL
      SELECT r.cis_rule_id, r.cis_rule_version_id, r.result, k.os_id, k.os_version, k.reported, count(*)
        FROM cis_results r JOIN cis_rule_count_hosts k ON k.host_id = r.host_id AND k.counted
       WHERE r.cis_rule_id IN (?) AND r.host_id IN (?)
       GROUP BY r.cis_rule_id, r.cis_rule_version_id, r.result, k.os_id, k.os_version, k.reported
    SQL
  end

  # What these hosts add to a count from cis_results: under their real keys (as CisPlatformCounts.scan reads them).
  def hosts_recounted(rule_ids, host_ids)
    platform = Host.in_fleet.where(id: host_ids).joins(CisPlatformCounts::JOINS)
                   .select("hosts.id AS host_id", "#{CisPlatformCounts::OS_ID} AS os_id", "#{CisPlatformCounts::OS_VERSION} AS os_version", "#{CisPlatformCounts::REPORTED} AS reported")
    connection.select_rows(sql(<<~SQL.squish, rule_ids))
      WITH p AS (#{platform.to_sql})
      SELECT NULL::bigint, NULL::bigint, NULL::varchar, os_id, os_version, reported, count(*) FROM p GROUP BY os_id, os_version, reported
      UNION ALL
      SELECT r.cis_rule_id, r.cis_rule_version_id, r.result, p.os_id, p.os_version, p.reported, count(*)
        FROM cis_results r JOIN p ON p.host_id = r.host_id
       WHERE r.cis_rule_id IN (?)
       GROUP BY r.cis_rule_id, r.cis_rule_version_id, r.result, p.os_id, p.os_version, p.reported
    SQL
  end

  # Runs the block in one REPEATABLE READ transaction, as CisDryRun does; inside a transaction already (a spec), in it.
  # The recount groups 7.2 million rows into about 150 at 100,000 hosts, but the planner estimates tens of millions of
  # groups and sorts them all on disk (13 to 23 s); a hash aggregate in RECOUNT_WORK_MEM takes several times less (#424's
  # benchmarks). lock_timeout, when given, bounds every lock the block waits for (the reconcile's SHARE lock; review of
  # #424). These settings take no snapshot and last only for this transaction.
  def snapshot(read_only:, lock_timeout: nil)
    return yield if connection.transaction_open?

    ApplicationRecord.transaction(isolation: :repeatable_read) do
      connection.execute("SET TRANSACTION READ ONLY") if read_only
      connection.execute("SET LOCAL lock_timeout = #{connection.quote(lock_timeout)}") if lock_timeout
      connection.execute("SET LOCAL enable_sort = off")
      connection.execute("SET LOCAL work_mem = #{connection.quote(RECOUNT_WORK_MEM)}")
      yield
    end
  end

  # The daily reconcile (CisRuleCountsReconcileJob, bin/rails rules:reconcile_counts; ADR 0037): heals drift in both
  # directions, so a missed or doubled change lasts at most a day, and is reported.
  #
  # 1. Every host whose key row is missing or no longer matches the host is synced, in the backfill's batches under its
  #    hosts' row locks (found in one read of the fleet).
  # 2. In one REPEATABLE READ snapshot, the kept counts (with the deltas not folded yet) are compared with a count from
  #    cis_results, and the difference, recount minus kept, is appended as correction deltas. Deltas add up in any
  #    order, and those other transactions commit after the snapshot describe only their own changes, so the counts are
  #    then exact. The snapshot is taken after a SHARE lock on the backfill's cursor table, which a rebuild takes
  #    EXCLUSIVE: a rebuild never interleaves with it.
  # 3. Any correction goes to the log and Sentry (source: cis_rule_counts).
  #
  # Skipped while a backfill or rebuild is pending (the readers count from cis_results then).
  def reconcile!
    return backfill_pending if pending?

    synced, busy = sync_out_of_date!
    corrected = snapshot(read_only: false, lock_timeout: LOCK_TIMEOUT) do
      connection.execute("LOCK TABLE cis_rule_count_backfills IN SHARE MODE")
      differences = compare(CisRule.ids, except: busy)
      append_corrections(differences) if differences
      differences
    end
    return backfill_pending(synced:) if corrected.nil?

    if corrected.any? || synced.positive?
      Rails.logger.error("[cis] reconciled the rules list's fleet counts: #{synced} host keys synced, #{corrected.size} counts corrected #{corrected.first(20).inspect}")
      Rails.error.report(Drift.new("reconciled #{corrected.size} counts, #{synced} host keys"), handled: true, source: "cis_rule_counts")
    end
    Rails.logger.warn("[cis] #{busy.size} out-of-date host keys stayed locked past #{LOCK_TIMEOUT}; left, with their counts, for the next reconcile") if busy.any?
    Reconcile.new(synced:, busy: busy.size, corrected:, skipped: false)
  end

  # A backfill is pending: the pages count from cis_results until it ends. Its job may have died (a worker killed during a
  # deploy), so it is enqueued again (one runs at a time, so a duplicate waits) and the skip is a warning (review of #424).
  def backfill_pending(synced: 0)
    Rails.logger.warn("[cis] fleet counts not reconciled: a backfill is pending; CisRuleCountsBackfillJob enqueued to finish it")
    CisRuleCountsBackfillJob.perform_later
    Reconcile.new(synced:, busy: 0, corrected: {}, skipped: true)
  end


  # Hosts whose key row is missing or out of date, synced BACKFILL_HOSTS at a time under their row locks. A slice whose
  # hosts stay locked past LOCK_TIMEOUT (a long evaluation chunk) is skipped, not the whole run (review of #424):
  # returns [synced, busy host ids].
  def sync_out_of_date!
    ids = connection.select_values(<<~SQL.squish).map(&:to_i)
      SELECT h.id FROM hosts h LEFT JOIN host_inventories i ON i.host_id = h.id LEFT JOIN cis_rule_count_hosts k ON k.host_id = h.id
                         LEFT JOIN host_configs c ON c.host_id = h.id
       WHERE k.host_id IS NULL
          OR (k.counted, k.os_id, k.os_version, k.reported) IS DISTINCT FROM
             (h.enrollment_state <> 'retired', cis_rule_counts_os_id(i.stable), cis_rule_counts_os_version(i.stable),
              c.host_id IS NOT NULL AND NOT #{HostEvidence.superseded_sql(host_id: 'h.id', state: 'h.enrollment_state', times: %w[i.received_at c.received_at])})
       ORDER BY h.id
    SQL
    busy = []
    ids.each_slice(BACKFILL_HOSTS) do |slice|
      ScopedLockTimeout.within(connection, LOCK_TIMEOUT) do |c|
        c.execute(sql("SELECT 1 FROM hosts WHERE id IN (?) ORDER BY id FOR UPDATE", slice))
        c.execute(sql("SELECT cis_rule_counts_sync(ARRAY[?]::bigint[])", slice))
      end
    rescue ActiveRecord::LockWaitTimeout
      busy.concat(slice)
    end
    [ ids.size - busy.size, busy ]
  end

  # One statement: the corrections as a bound JSON array.
  def append_corrections(differences)
    rows = differences.map do |(rule_id, version_id, result, os_id, os_version, reported), (kept, recounted)|
      { cis_rule_id: rule_id, cis_rule_version_id: version_id, os_id:, os_version:, reported:, result:, hosts: recounted.to_i - kept.to_i }
    end
    connection.execute(sql(<<~SQL.squish, rows.to_json))
      INSERT INTO cis_rule_count_deltas (#{COLUMNS}, hosts)
      SELECT #{COLUMNS}, hosts FROM jsonb_to_recordset(?::jsonb)
          AS d(cis_rule_id bigint, cis_rule_version_id bigint, os_id text, os_version text, reported boolean, result varchar, hosts integer)
    SQL
  end

  private_class_method :sql, :rows, :fold_batch, :backfill_batch, :compare, :hosts_kept, :hosts_recounted, :backfill_pending, :snapshot, :sync_out_of_date!, :append_corrections, :report_drift
end
