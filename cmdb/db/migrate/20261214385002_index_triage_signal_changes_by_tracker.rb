# After 20261214385001 (UB-TRIAGE-SOURCE #385), outside a transaction (CREATE INDEX CONCURRENTLY needs it): the pending
# changes' unique index on (kind, cve_id) becomes (kind, tracker, cve_id) NULLS NOT DISTINCT, so a Debian and a Ubuntu
# tracker change of one CVE are two rows, each coalescing with its own tracker's, while kev and epss rows (tracker NULL)
# still coalesce per CVE. The new index is built before the old one is dropped, so an upsert always has one to land on.
# An index a stopped build left INVALID is dropped and built again.
class IndexTriageSignalChangesByTracker < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  NEW = "index_triage_signal_changes_cve_by_tracker".freeze
  OLD = "index_triage_signal_changes_cve".freeze
  WHERE = "WHERE cve_id IS NOT NULL".freeze

  def up
    build(NEW, "triage_signal_changes (kind, tracker, cve_id) NULLS NOT DISTINCT #{WHERE}")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{OLD}"
  end

  # Down needs one row per (kind, cve_id) again: a Ubuntu tracker row whose CVE also has a Debian one is dropped first (the
  # next Ubuntu import queues it again).
  def down
    execute "DELETE FROM triage_signal_changes u USING triage_signal_changes d WHERE u.kind = 'tracker' AND d.kind = 'tracker' " \
            "AND u.cve_id = d.cve_id AND u.tracker = 'ubuntu' AND d.tracker = 'debian'"
    build(OLD, "triage_signal_changes (kind, cve_id) #{WHERE}")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{NEW}"
  end

  private

  def build(name, definition)
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(name)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" if invalid
    execute "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}"
  end
end
