# After 20261204343001 (#343): copies the last heartbeat of every host already offline into its summary's
# offline_last_seen_at. From that migration's commit on, each status change copies it (host_compliance_summaries_flush
# v04), so only the hosts offline before then need it here (review of #345, S3).
#
# Outside a transaction, in batches of BATCH_SIZE offline hosts in host id order, each batch in its own short
# transaction. A batch first locks its hosts rows FOR NO KEY UPDATE, in id order, as Liveness.transition_batch! does,
# then reads host_liveness and writes the summaries in a later statement, so it sees the latest committed status. A
# heartbeat (AgentHostLock, FOR UPDATE) and the liveness job (FOR NO KEY UPDATE) both wait for those locks, and take
# the summary rows' locks after the host's at commit, as this does, so they cannot deadlock with it. Without the host
# locks, a batch could read a host as offline, then write its old heartbeat over the NULL a concurrent heartbeat's flush
# had just set, and the host would be flagged while online. A heartbeat waits for at most one batch; nothing else waits.
#
# Rolling back does nothing here: 20261204343001's rollback drops the column.
class BackfillOfflineLastSeen < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  BATCH_SIZE = 1_000

  def up
    after = 0
    copied = 0
    loop do
      ids = select_values(<<~SQL.squish).map(&:to_i)
        SELECT host_id FROM host_liveness WHERE liveness_status = 'offline' AND host_id > #{Integer(after)}
         ORDER BY host_id LIMIT #{BATCH_SIZE}
      SQL
      break if ids.empty?

      copied += copy_batch(ids)
      after = ids.last
    end
    say "copied the last heartbeat of #{copied} offline hosts", true
  end

  def down; end

  private

  def copy_batch(ids)
    list = ids.join(",")
    transaction do
      execute "SELECT 1 FROM hosts WHERE id IN (#{list}) ORDER BY id FOR NO KEY UPDATE"
      exec_update(<<~SQL.squish)
        UPDATE host_compliance_summaries s SET offline_last_seen_at = l.last_seen_at
          FROM host_liveness l
         WHERE l.host_id = s.host_id AND l.host_id IN (#{list}) AND l.liveness_status = 'offline'
           AND s.offline_last_seen_at IS DISTINCT FROM l.last_seen_at
      SQL
    end
  end
end
