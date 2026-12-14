# Copies the distribution into the summary rows that 20261212392001 left reading 'unsynced' (UB-DASH #392): in batches of
# BATCH_SIZE hosts in id order, each in its own short transaction, through host_compliance_summaries_sync, which locks the
# batch's summary rows in host id order before it reads, as every commit's flush does. A host whose inventory names a
# release outside the fleet profile and still reads as evaluated is recounted in the same transaction
# (host_compliance_counts v06), so it never shows a tier from an earlier match. Those hosts go first, before the copy in
# id order (recount_off_profile!): a row not copied yet keeps only a tier that is still true (review of #437). Run by
# migration 20261212392002 for a few seconds at boot, then by SummaryDistributionBackfillJob, which the daily task
# starts again if a run was lost. Safe to run twice: a row already copied is not 'unsynced' any more.
module SummaryDistributionBackfill
  BATCH_SIZE = 1_000
  UNSYNCED = "unsynced".freeze

  Result = Data.define(:synced, :last_host_id, :done)

  module_function

  # Copies batches after the host id `after` until none is left (done) or the monotonic deadline passes.
  def run!(after: 0, deadline: nil) = each_batch(NEXT_IDS, after, deadline)

  # Copies, first, the rows not copied yet whose inventory names a release outside the fleet profile and that still read
  # as evaluated: hosts that left the profile since their last match, whose tier is from before (few on most fleets).
  def recount_off_profile!(deadline: nil) = each_batch(OFF_PROFILE_IDS, 0, deadline)

  # Whether any row is left to copy: one probe of host_compliance_summaries_distribution.
  def pending? = HostComplianceSummary.exists?(distribution: UNSYNCED)

  def each_batch(statement, after, deadline)
    synced = 0
    loop do
      ids = connection.select_values(sql(statement, after, UNSYNCED, BATCH_SIZE)).map(&:to_i)
      return Result.new(synced:, last_host_id: after, done: true) if ids.empty?

      sync(ids)
      synced += ids.size
      after = ids.last
      return Result.new(synced:, last_host_id: after, done: false) if deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    end
  end

  # The release outside the profile, from the inventory the host still has, as host_compliance_counts v06 decides it.
  OFF_PROFILE = "host_distribution(i.stable #>> '{os,id}', i.stable #>> '{os,version_id}') = 'other'".freeze
  NEXT_IDS = "SELECT host_id FROM host_compliance_summaries WHERE host_id > ? AND distribution = ? ORDER BY host_id LIMIT ?".freeze
  OFF_PROFILE_IDS = <<~SQL.squish.freeze
    SELECT s.host_id FROM host_compliance_summaries s JOIN host_inventories i ON i.host_id = s.host_id
     WHERE s.host_id > ? AND s.distribution = ? AND s.vuln_evaluated AND #{OFF_PROFILE} ORDER BY s.host_id LIMIT ?
  SQL
  SYNC = "SELECT host_compliance_summaries_sync(ARRAY[?]::bigint[])".freeze
  RECOUNT_OFF_PROFILE = <<~SQL.squish.freeze
    SELECT host_compliance_summaries_refresh(ARRAY(SELECT s.host_id FROM host_compliance_summaries s JOIN host_inventories i ON i.host_id = s.host_id
                                                    WHERE s.host_id IN (?) AND s.vuln_evaluated AND #{OFF_PROFILE} ORDER BY s.host_id))
  SQL

  def sync(ids)
    ApplicationRecord.transaction do
      connection.execute(sql(SYNC, ids))
      connection.execute(sql(RECOUNT_OFF_PROFILE, ids))
    end
  end

  def sql(*statement) = ApplicationRecord.sanitize_sql_array(statement)

  def connection = ApplicationRecord.connection
end
