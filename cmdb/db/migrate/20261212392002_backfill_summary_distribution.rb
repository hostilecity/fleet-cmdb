# After 20261212392001 (UB-DASH #392): copies every host's distribution into its summary row, which reads 'unsynced'
# ("Not known yet") until then. From that migration's commit on, every sync writes the real values, so only the rows
# already there need it.
#
# It runs inside db:prepare, before the server starts, so it is downtime, and at 1,000,000 hosts the whole copy takes
# minutes (#437's pull request). So it copies for at most INLINE_SECONDS, then enqueues SummaryDistributionBackfillJob
# for the rest (the bounded boot of #412). A row not copied yet says so on every page ("Not known yet"), never "Not
# reported". If the job cannot be enqueued, it says so, and bin/rails compliance_summaries:rebuild copies the rest
# (docs/operations/compliance-summaries.md). Each batch (SummaryDistributionBackfill) syncs its hosts in one short
# transaction, its rows locked in host id order first, as every commit's flush does, so the two never deadlock.
#
# Rolling back does nothing here: 20261212392001's rollback drops the columns.
class BackfillSummaryDistribution < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INLINE_SECONDS = 5

  def up
    result = SummaryDistributionBackfill.run!(deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + INLINE_SECONDS)
    return say("copied the distribution of #{result.synced} hosts", true) if result.done

    say "copied the distribution of #{result.synced} hosts in #{INLINE_SECONDS} s; the rest is copied in the background", true
    enqueue(result.last_host_id)
  end

  def down; end

  private

  def enqueue(after)
    SummaryDistributionBackfillJob.perform_later(after:)
  rescue StandardError => e
    say "could not enqueue SummaryDistributionBackfillJob (#{e.class}); run bin/rails compliance_summaries:rebuild to copy the rest", true
  end
end
