# UB-CIS-COUNTS (#415): per-rule fleet counts kept by the database, so the rules list and a version page stop scanning
# cis_results on every view (ADR 0036 section 7, ADR 0037).
#
# - cis_rule_count_hosts: each host's key (in the fleet, platform, config report sent), as last counted.
# - cis_rule_count_deltas: append-only plus-or-minus counts, written by the triggers.
# - cis_rule_fleet_counts: the folded counts, about rules x versions x platforms x results rows; a row with no rule
#   counts the fleet's hosts on that platform.
# - cis_rule_count_backfills: one row while the backfill below has not reached every host. Readers then count from
#   cis_results as before (CisPlatformCounts), so nothing reads a partial count.
#
# Tables, functions and triggers are made in one short transaction, so from its commit every change is counted for
# the hosts already backfilled. Then, outside a transaction, as #412's migration does: hosts are backfilled in batches
# of BATCH_HOSTS in id order for about INLINE_SECONDS at container start (it is downtime), each batch one short
# transaction that takes its hosts' rows FOR UPDATE, as every writer of their results does, and the rest is left to
# CisRuleCountsBackfillJob. The batch's SQL is this migration's own, so a later change to CisRuleCounts does not change
# what it did. If the job cannot be enqueued, it says so, and bin/rails rules:backfill_counts finishes by hand.
class CreateCisRuleCounts < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INLINE_SECONDS = 5
  BATCH_HOSTS = 200
  LOCK_TIMEOUT = "2s".freeze
  KEY = %i[cis_rule_id cis_rule_version_id os_id os_version reported result].freeze
  FUNCTIONS = %i[cis_rule_counts_os_id cis_rule_counts_os_version cis_rule_counts_sync cis_rule_counts_results cis_rule_counts_host cis_rule_counts_truncate_guard].freeze
  TRIGGERS = {
    cis_rule_counts_results_insert: :cis_results, cis_rule_counts_results_update: :cis_results, cis_rule_counts_results_delete: :cis_results,
    cis_rule_counts_hosts_insert: :hosts, cis_rule_counts_hosts_update: :hosts,
    cis_rule_counts_inventory_insert_delete: :host_inventories, cis_rule_counts_inventory_update: :host_inventories,
    cis_rule_counts_configs_insert_delete: :host_configs, cis_rule_counts_configs_update: :host_configs,
    host_configs_no_truncate: :host_configs, cis_rule_count_hosts_no_truncate: :cis_rule_count_hosts,
    cis_rule_count_deltas_no_truncate: :cis_rule_count_deltas, cis_rule_fleet_counts_no_truncate: :cis_rule_fleet_counts
  }.freeze

  def up
    transaction do
      execute "SET LOCAL lock_timeout = '10s'"
      create_tables
      FUNCTIONS.each { |name| create_function name }
      TRIGGERS.each { |name, table| create_trigger name, on: table }
      execute "INSERT INTO cis_rule_count_backfills (after_host_id, started_at) SELECT 0, now() WHERE EXISTS (SELECT 1 FROM hosts)"
    end
    backfill
  end

  def down
    TRIGGERS.each { |name, table| drop_trigger name, on: table }
    FUNCTIONS.reverse_each { |name| drop_function name }
    %i[cis_rule_count_backfills cis_rule_fleet_counts cis_rule_count_deltas cis_rule_count_hosts].each { |table| drop_table table }
  end

  private

  def create_tables
    create_table :cis_rule_count_hosts, primary_key: :host_id, id: :bigint, default: nil do |t|
      t.boolean :counted, null: false
      t.text :os_id
      t.text :os_version
      t.boolean :reported, null: false
    end
    add_foreign_key :cis_rule_count_hosts, :hosts
    create_table :cis_rule_count_deltas do |t|
      key_columns(t)
    end
    create_table :cis_rule_fleet_counts, id: false do |t|
      key_columns(t)
      t.index KEY, unique: true, nulls_not_distinct: true, name: "index_cis_rule_fleet_counts_on_key"
    end
    create_table :cis_rule_count_backfills do |t|
      t.bigint :after_host_id, null: false, default: 0
      t.datetime :started_at, null: false
    end
  end

  def key_columns(t)
    t.bigint :cis_rule_id
    t.bigint :cis_rule_version_id
    t.text :os_id
    t.text :os_version
    t.boolean :reported, null: false
    t.string :result, limit: 16
    t.integer :hosts, null: false
  end

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # The cursor row is the one source of truth, read and advanced under its own lock in every batch, as
  # CisRuleCounts.backfill! does (review of #424): a rebuild or a second backfill never ends this one early.
  def backfill
    deadline = clock + INLINE_SECONDS
    synced = 0
    last = 0
    loop do
      batch = sync_batch
      return say("counted the CIS results of #{synced} hosts", true) if batch == :done
      break if batch.nil?

      synced += batch.size
      last = batch.last
      break if clock > deadline
    end
    say "counted the CIS results of #{synced} hosts in #{INLINE_SECONDS} s; the rest are counted in the background", true
    enqueue(last)
  end

  # One batch: the hosts after the cursor, or :done once there are none (the cursor row is deleted in the transaction
  # that found that), or nil when the hosts stay busy past LOCK_TIMEOUT.
  def sync_batch
    transaction do
      execute "SET LOCAL lock_timeout = #{quote(LOCK_TIMEOUT)}"
      id, after = select_rows("SELECT id, after_host_id FROM cis_rule_count_backfills ORDER BY id LIMIT 1 FOR UPDATE").first
      next :done if id.nil?

      ids = select_values("SELECT id FROM hosts WHERE id > #{Integer(after)} ORDER BY id LIMIT #{BATCH_HOSTS}").map(&:to_i)
      if ids.empty?
        execute "DELETE FROM cis_rule_count_backfills WHERE id = #{Integer(id)}"
        next :done
      end
      list = ids.join(",")
      execute "SELECT 1 FROM hosts WHERE id IN (#{list}) ORDER BY id FOR UPDATE"
      execute "SELECT cis_rule_counts_sync(ARRAY[#{list}]::bigint[])"
      execute "UPDATE cis_rule_count_backfills SET after_host_id = #{ids.last} WHERE id = #{Integer(id)}"
      ids
    end
  rescue ActiveRecord::LockWaitTimeout
    nil # left for the job
  end

  def enqueue(after)
    CisRuleCountsBackfillJob.perform_later(after:)
  rescue StandardError => e
    say "could not enqueue CisRuleCountsBackfillJob (#{e.class}); run bin/rails rules:backfill_counts to count the rest", true
  end
end
