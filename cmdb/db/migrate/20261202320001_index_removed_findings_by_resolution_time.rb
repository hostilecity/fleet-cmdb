# Retention::RemovedFindings (#320) deletes findings of removed packages 90 days (vulnerabilities.removed_retention_days)
# after they were resolved, a batch at a time in (resolved_at, id) order, each batch starting after the last one's key.
# This partial index holds only those findings, in that order, so each batch reads exactly its own rows: no scan over
# the open findings, the other resolutions, or the dead entries of the batches before it. Built concurrently, so
# matching keeps writing findings while it builds (as #251's).
class IndexRemovedFindingsByResolutionTime < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_index :vulnerability_findings, %i[resolved_at id], name: "index_vulnerability_findings_removed", algorithm: :concurrently,
                                                           where: "state = 'resolved' AND resolution = 'removed'"
  end
end
