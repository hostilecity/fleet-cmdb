# Copies the distribution into the summary rows that 20261212392001 left reading 'unsynced' (UB-DASH #392): in batches of
# BATCH_SIZE hosts in id order, each in its own short transaction, through host_compliance_summaries_sync, which locks the
# batch's summary rows in host id order before it reads, as every commit's flush does. A host whose release turns out to
# be outside the fleet profile and still reads as evaluated is recounted in the same transaction (host_compliance_counts
# v06), so it never shows a tier from an earlier match. Run by migration 20261212392002 for a few seconds at boot, then
# by SummaryDistributionBackfillJob. Safe to run twice: a row already copied is not 'unsynced' any more.
module SummaryDistributionBackfill
  BATCH_SIZE = 1_000
  UNSYNCED = "unsynced".freeze

  Result = Data.define(:synced, :last_host_id, :done)

  module_function

  # Copies batches after the host id `after` until none is left (done) or the monotonic deadline passes.
  def run!(after: 0, deadline: nil)
    synced = 0
    loop do
      ids = next_ids(after)
      return Result.new(synced:, last_host_id: after, done: true) if ids.empty?

      sync(ids)
      synced += ids.size
      after = ids.last
      return Result.new(synced:, last_host_id: after, done: false) if deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    end
  end

  NEXT_IDS = "SELECT host_id FROM host_compliance_summaries WHERE host_id > ? AND distribution = ? ORDER BY host_id LIMIT ?".freeze
  SYNC = "SELECT host_compliance_summaries_sync(ARRAY[?]::bigint[])".freeze
  RECOUNT_OFF_PROFILE = <<~SQL.squish.freeze
    SELECT host_compliance_summaries_refresh(ARRAY(SELECT host_id FROM host_compliance_summaries
                                                    WHERE host_id IN (?) AND distribution = 'other' AND vuln_evaluated ORDER BY host_id))
  SQL

  def next_ids(after) = connection.select_values(sql(NEXT_IDS, after, UNSYNCED, BATCH_SIZE)).map(&:to_i)

  def sync(ids)
    ApplicationRecord.transaction do
      connection.execute(sql(SYNC, ids))
      connection.execute(sql(RECOUNT_OFF_PROFILE, ids))
    end
  end

  def sql(*statement) = ApplicationRecord.sanitize_sql_array(statement)

  def connection = ApplicationRecord.connection
end
