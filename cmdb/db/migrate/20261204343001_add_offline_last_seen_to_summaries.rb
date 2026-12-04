# The "Likely terminated" flag (#343, owner decision 2026-12-04): an active host whose last heartbeat is older than the
# setting liveness.likely_terminated_days. The fleet list filters by it and counts it, so it must not read
# host_liveness.last_seen_at for every host on every view, and that column cannot have an index: every heartbeat changes
# it, and an index would cost each one its heap-only update (ADR 0029).
#
# host_compliance_summaries gains offline_last_seen_at: the last heartbeat of an offline host, NULL for every other
# status. An offline host sends no heartbeat, and the next one makes it online, which changes the status, so the copy is
# exact for as long as it is offline and moves only when the status does (ADR 0026: a summary row is written when a
# liveness status changes, never by a steady heartbeat). Version 3 of host_compliance_summaries_sync and version 4 of
# host_compliance_summaries_flush copy it.
#
# This step is DDL only, so it is short (review of #345, S3). add_column takes an ACCESS EXCLUSIVE lock on
# host_compliance_summaries, held until this transaction commits; a nullable column without a default rewrites no row,
# and replacing the two functions takes no lock on the table. While it waits for the lock, every fleet-list read and
# every flush queues behind it, so it gives up if the lock is not granted within 3 s (as 20261124251001 does). From
# commit on, every status change copies the column. The hosts already offline are copied by 20261204343002, in batches
# under their host row locks; the index the filter reads is built concurrently by 20261204343003.
class AddOfflineLastSeenToSummaries < ActiveRecord::Migration[8.1]
  FUNCTIONS = { host_compliance_summaries_sync: [ 3, 2 ], host_compliance_summaries_flush: [ 4, 3 ] }.freeze

  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :host_compliance_summaries, :offline_last_seen_at, :datetime
    FUNCTIONS.each { |name, (version, _)| execute sql(name, version) }
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    FUNCTIONS.each { |name, (_, version)| execute sql(name, version) }
    remove_column :host_compliance_summaries, :offline_last_seen_at
  end

  private

  def sql(name, version) = Rails.root.join("db/functions/#{name}_v#{format('%02d', version)}.sql").read
end
