# A host's CIS results say when its latest config report is not evaluated yet, and a lost CIS evaluation or matching job is
# queued again by itself (#529).
#
# - pending_config_snapshot_id: the test, shared by the operator API and the pages.
# - host_job_requests: the jobs asked for and not run yet (HostJobRequest).
# - The hosts that wait already, because their job was lost before this release, get a row each, so the sweep queues them.
#   It reads every host once, in batches of BATCH ids, each its own transaction, and writes only the waiting ones.
#
# Every step can be run again: a migration that gave up starts over.
class CreateHostJobRequests < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  BATCH = 10_000
  # The reasons of a stored result that a config report of the host's current machine makes wrong.
  NO_REPORTS = [ "The host has not sent a config report.", "The host was re-enrolled, and its new machine has not sent its inventory and config report yet." ].freeze

  # Results from an older snapshot; none, or only ones that say no report arrived, on a host whose current machine sent
  # both reports. A host outside every rule's platform has none either: its extra job changes nothing.
  CIS = <<~SQL.squish.freeze
    INSERT INTO host_job_requests (host_id, kind, attempts, requested_at, check_at)
    SELECT h.id, 'cis', 0, now(), now() FROM hosts h
      JOIN host_configs c ON c.host_id = h.id
     WHERE h.id > %<after>d AND h.id <= %<upto>d AND h.enrollment_state <> 'retired'
       AND (pending_config_snapshot_id(h.id) IS NOT NULL
            OR (EXISTS (SELECT 1 FROM cis_rules)
                AND EXISTS (SELECT 1 FROM host_inventories i WHERE i.host_id = h.id
                              AND NOT EXISTS (SELECT 1 FROM agent_credentials a WHERE a.host_id = h.id AND a.created_at > LEAST(i.received_at, c.received_at)))
                AND (NOT EXISTS (SELECT 1 FROM cis_results r WHERE r.host_id = h.id)
                     OR EXISTS (SELECT 1 FROM cis_results r WHERE r.host_id = h.id AND r.result = 'not_evaluated' AND r.reason IN (%<reasons>s)))))
    ON CONFLICT (host_id, kind) DO NOTHING
  SQL
  # Never matched, matched on an older package set, or with a re-triage that waits.
  MATCHING = <<~SQL.squish.freeze
    INSERT INTO host_job_requests (host_id, kind, attempts, requested_at, check_at)
    SELECT h.id, 'matching', 0, now(), now() FROM hosts h
      JOIN host_package_sets p ON p.host_id = h.id
      LEFT JOIN host_vulnerability_evaluations e ON e.host_id = h.id
     WHERE h.id > %<after>d AND h.id <= %<upto>d AND h.enrollment_state <> 'retired'
       AND (e.host_id IS NULL OR e.retriage_requested_at IS NOT NULL OR e.reason = 'no_package_report'
            OR (e.state = 'evaluated' AND e.package_set_id IS DISTINCT FROM p.package_set_id))
    ON CONFLICT (host_id, kind) DO NOTHING
  SQL

  def up
    execute Rails.root.join("db/functions/pending_config_snapshot_id_v01.sql").read
    step do
      create_table :host_job_requests, primary_key: %i[host_id kind], if_not_exists: true do |t|
        t.bigint :host_id, null: false
        t.string :kind, limit: 16, null: false
        t.uuid :job_id
        t.integer :attempts, limit: 2, null: false, default: 0
        t.datetime :requested_at, null: false
        t.datetime :check_at
        t.index :check_at, where: "check_at IS NOT NULL"
        t.check_constraint "kind IN ('cis', 'matching')", name: "host_job_requests_kind_valid"
        t.foreign_key :hosts, on_delete: :cascade
      end
    end
    fill
  end

  def down
    step { drop_table :host_job_requests, if_exists: true }
    execute "DROP FUNCTION IF EXISTS pending_config_snapshot_id(bigint)"
  end

  # Also run by hand after rolling back and forward again (docs/operations/upgrades.md).
  def fill
    reasons = NO_REPORTS.map { |reason| quote(reason) }.join(", ")
    after = 0
    while (upto = select_value("SELECT max(id) FROM (SELECT id FROM hosts WHERE id > #{after} ORDER BY id LIMIT #{BATCH}) h"))
      execute format(CIS, after:, upto:, reasons:)
      execute format(MATCHING, after:, upto:)
      after = upto
    end
  end

  private

  # The foreign key locks hosts for a moment: a step that waits longer than 3 s gives up.
  def step
    transaction do
      execute "SET LOCAL lock_timeout = '3s'"
      yield
    end
  end
end
