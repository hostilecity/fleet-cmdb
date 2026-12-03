# Retention::RemovedFindings (#320) deletes findings of removed packages once vulnerabilities.removed_retention_days
# (or, unset, retention.days) has passed since they were resolved, a batch at a time in (resolved_at, id) order, each
# batch starting after the last one's key. This partial index holds only those findings, in that order, so each batch
# reads exactly its own rows: no scan over the open findings, the other resolutions, or the dead entries of the batches
# before it. Built concurrently, so matching keeps writing findings while it builds (as #251's).
#
# At fleet scale the build is long. One that was interrupted (the migration container killed) leaves an INVALID index,
# which IF NOT EXISTS would keep and the planner never uses, so an invalid one is dropped and built again, as
# 20261116196002 does (review of #330, S4).
class IndexRemovedFindingsByResolutionTime < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  NAME = "index_vulnerability_findings_removed".freeze

  def up
    drop_invalid(NAME)
    add_index :vulnerability_findings, %i[resolved_at id], name: NAME, algorithm: :concurrently, if_not_exists: true,
                                                           where: "state = 'resolved' AND resolution = 'removed'"
  end

  def down
    remove_index :vulnerability_findings, name: NAME, algorithm: :concurrently, if_exists: true
  end

  private

  # Drops the index if it exists and is INVALID (a failed CONCURRENTLY build).
  def drop_invalid(index)
    invalid = select_value(<<~SQL.squish)
      SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(index)} AND NOT i.indisvalid
    SQL
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{quote_table_name(index)}" if invalid
  end
end
