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
# One transaction: a nullable column (metadata only), the two functions, then the copy for the offline hosts alone,
# which takes their summary rows' locks until it commits (a few thousand rows on a fleet with that many offline hosts).
# The index the filter reads is built concurrently by 20261204343002.
class AddOfflineLastSeenToSummaries < ActiveRecord::Migration[8.1]
  FUNCTIONS = { host_compliance_summaries_sync: [ 3, 2 ], host_compliance_summaries_flush: [ 4, 3 ] }.freeze

  def up
    add_column :host_compliance_summaries, :offline_last_seen_at, :datetime
    FUNCTIONS.each { |name, (version, _)| execute sql(name, version) }
    execute <<~SQL.squish
      UPDATE host_compliance_summaries s SET offline_last_seen_at = l.last_seen_at
        FROM host_liveness l WHERE l.host_id = s.host_id AND l.liveness_status = 'offline'
    SQL
  end

  def down
    FUNCTIONS.each { |name, (_, version)| execute sql(name, version) }
    remove_column :host_compliance_summaries, :offline_last_seen_at
  end

  private

  def sql(name, version) = Rails.root.join("db/functions/#{name}_v#{format('%02d', version)}.sql").read
end
