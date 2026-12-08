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
  FOLD_BATCH = 50_000
  BACKFILL_HOSTS = 200
  LOCK_TIMEOUT = "2s".freeze

  Backfill = Data.define(:hosts, :batches, :last_host_id, :done)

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
      Rails.error.report(Drift.new("count below zero: #{negative.inspect}"), handled: true, source: "cis_rule_counts")
      return
    end
    rows
  end

  # A count below zero: something wrote results or hosts with the triggers off. bin/rails rules:rebuild_counts.
  class Drift < StandardError; end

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
    connection.transaction do
      connection.execute("SET LOCAL lock_timeout = #{connection.quote(LOCK_TIMEOUT)}")
      connection.execute("LOCK TABLE cis_rule_fleet_counts IN SHARE ROW EXCLUSIVE MODE")
      taken = connection.select_value(sql(<<~SQL.squish, Integer(batch))).to_i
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
      connection.execute("DELETE FROM cis_rule_fleet_counts WHERE hosts = 0") if taken.positive?
      taken
    end
  end

  # Whether the backfill has not reached every host yet (readers count from cis_results meanwhile).
  def pending? = connection.select_value("SELECT EXISTS (SELECT 1 FROM cis_rule_count_backfills)")

  # Counts the hosts after the backfill's cursor that have no key row yet, BACKFILL_HOSTS at a time in id order, each
  # batch one short transaction holding its hosts' rows FOR UPDATE (as the evaluator does), until every host is done or
  # the deadline passes. The last batch ends the backfill and folds. A batch whose hosts are busy past LOCK_TIMEOUT
  # stops the run; it is done next time. Safe to run twice: a host already counted is only compared.
  def backfill!(deadline: nil)
    after = connection.select_value("SELECT min(after_host_id) FROM cis_rule_count_backfills")
    return Backfill.new(hosts: 0, batches: 0, last_host_id: nil, done: true) if after.nil?

    hosts = batches = 0
    loop do
      ids = Host.where("id > ?", after).order(:id).limit(BACKFILL_HOSTS).pluck(:id)
      if ids.empty?
        connection.execute("DELETE FROM cis_rule_count_backfills")
        fold!
        return Backfill.new(hosts:, batches:, last_host_id: after, done: true)
      end
      break unless backfill_batch(ids)

      hosts += ids.size
      batches += 1
      after = ids.last
      break if deadline && clock > deadline
    end
    Backfill.new(hosts:, batches:, last_host_id: after, done: false)
  end

  def backfill_batch(ids)
    ids = ids.map { |id| Integer(id) }
    connection.transaction do
      connection.execute("SET LOCAL lock_timeout = #{connection.quote(LOCK_TIMEOUT)}")
      connection.execute(sql("SELECT 1 FROM hosts WHERE id IN (?) ORDER BY id FOR UPDATE", ids))
      connection.execute(sql("SELECT cis_rule_counts_sync(ARRAY[?]::bigint[])", ids))
      connection.execute(sql("UPDATE cis_rule_count_backfills SET after_host_id = ?", ids.last))
    end
    true
  rescue ActiveRecord::LockWaitTimeout
    false
  end

  # Forgets every count and counts again from cis_results (bin/rails rules:rebuild_counts): after a restore with
  # triggers off, a bulk load with session_replication_role = replica, or drift. The tables are emptied in one
  # transaction (cis_rule_fleet_counts, then the key rows, then the deltas, the order folds and triggers lock them in);
  # evaluations and agent reports wait for it, then readers count from cis_results until the backfill is done.
  def rebuild!(deadline: nil)
    connection.transaction do
      connection.execute("LOCK TABLE cis_rule_fleet_counts, cis_rule_count_hosts, cis_rule_count_deltas IN EXCLUSIVE MODE")
      %w[cis_rule_fleet_counts cis_rule_count_hosts cis_rule_count_deltas cis_rule_count_backfills].each { |table| connection.execute("DELETE FROM #{table}") }
      connection.execute("INSERT INTO cis_rule_count_backfills (after_host_id, started_at) VALUES (0, now())")
    end
    backfill!(deadline:)
  end

  # The counts that differ between the tables and a count from cis_results (bin/rails rules:check_counts), as
  # { [rule id, version id, result, os id, os version, reported] => [kept, recounted] }; empty when they agree. nil while
  # the backfill is pending. Reads every result, so it is for an operator, never a page.
  def differences
    rule_ids = CisRule.ids
    kept = rows(rule_ids)
    return if kept.nil?

    tally = ->(rows) { rows.to_h { |*key, hosts| [ key, hosts ] } }
    kept = tally.(kept)
    recounted = tally.(CisPlatformCounts.scan(rule_ids))
    (kept.keys | recounted.keys).filter_map { |key| [ key, [ kept[key], recounted[key] ] ] unless kept[key] == recounted[key] }.to_h
  end

  private_class_method :sql, :rows, :fold_batch, :backfill_batch
end
