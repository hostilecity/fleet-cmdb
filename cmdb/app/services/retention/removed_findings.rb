# Retention of the findings of removed packages (#320, owner decisions 2026-12-02). Run daily by RetentionPruneJob.
# They keep the 90 days the general window gave them (P2-S12), now with a setting of their own.
#
# The rule. A finding is deleted when all of these hold:
# - state = 'resolved' and resolution = 'removed': VulnerabilityMatcher resolved it because its binary package (name
#   and architecture) is no longer in the host's package set. A finding reopened since has state 'reopened' and no
#   resolution, and one resolved again keeps only its last resolution, so a package reinstalled and removed again
#   counts from its last removal. Open, reopened, and kept findings (keep_only verdicts, #274) are active, never
#   resolved, so the rule never reaches them.
# - resolved_at is more than `vulnerabilities.removed_retention_days` (90 by default) before the run.
# - No operator decision (FindingDecision, #261), active or ended, names its host and advisory. Decisions are never
#   deleted, so a decision-linked finding is kept for good. Decisions and audit entries name the host, the advisory,
#   and the decision, never a finding id, and read only active findings, so a delete leaves them intact either way.
# A package installed again after its finding was deleted gets a new finding, with a new first-seen date: the matcher
# finds no old one to reopen.
#
# How. Batches of `batch_size` in (resolved_at, id) order, read from the partial index
# index_vulnerability_findings_removed, each starting after the previous batch's last key, so a batch never reads the
# rows earlier batches deleted or kept. Each batch is one short transaction:
# - lock_timeout LOCK_TIMEOUT (ScopedLockTimeout), so a batch never queues behind a long lock and holds up the agents
#   queued behind it. A batch that times out is left for the next run.
# - its hosts' rows taken FOR KEY SHARE, in id order. A decision is recorded, and a finding reopened, only under its
#   host's row lock (FOR UPDATE), so neither can commit in the middle of a batch: the delete's own conditions (state,
#   resolution, age, no decision) then decide on what is committed. A batch holds a few hosts, since each host's rows
#   from one removal share a resolved_at.
# - one DELETE. It fires host_compliance_summaries_findings_delete once, whose transition table holds the batch's rows;
#   none is open or reopened, so it marks no host and queues no summary flush. The batch size bounds that table.
# The run holds a session advisory lock (SessionLock, #198 and #237: on the direct connection behind a pooler,
# uncached), so two runs never overlap, and checks it before each batch. It stops after `time_limit`; the next run
# carries on, since the rows left are still the oldest.
module Retention
  module RemovedFindings
    LOCK_KEY = "320, 1".freeze
    BATCH_SIZE = 5_000
    LOCK_TIMEOUT = "1s".freeze
    TIME_LIMIT = 2.hours

    # A run's figures: rows deleted, batches run, batches left for the next run because a lock was not granted in
    # time, and why it stopped (nil when nothing was left).
    Result = Data.define(:deleted, :batches, :skipped, :stopped)

    CANDIDATES = <<~SQL.squish.freeze
      f.state = 'resolved' AND f.resolution = 'removed' AND f.resolved_at < :cutoff
      AND NOT EXISTS (SELECT 1 FROM finding_decisions d WHERE d.host_id = f.host_id AND d.advisory_id = f.advisory_id)
    SQL

    module_function

    # Deletes (or, in a dry run, counts) the findings due. Returns a Result, or nil when another run holds the lock.
    def prune!(now: Time.current, period: Setting.removed_findings_retention, dry_run: false, batch_size: BATCH_SIZE,
               time_limit: TIME_LIMIT, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      cutoff = now - period
      if dry_run
        count = connection.select_value(sql("SELECT count(*) FROM vulnerability_findings f WHERE #{CANDIDATES}", cutoff:)).to_i
        Rails.logger.info("[retention] dry run, would delete #{count} findings of removed packages resolved before #{cutoff.utc.iso8601}")
        return Result.new(deleted: count, batches: 0, skipped: 0, stopped: nil)
      end

      held = SessionLock.hold(LOCK_KEY) { |still_held| [ run(cutoff, batch_size:, deadline: clock.call + time_limit.to_f, clock:, still_held:) ] }
      unless held
        Rails.logger.info("[retention] another run is deleting findings of removed packages; this one skipped")
        return nil
      end

      result = held.first
      Rails.logger.info("[retention] deleted #{result.deleted} findings of removed packages resolved before #{cutoff.utc.iso8601} " \
                        "in #{result.batches} batches#{", #{result.skipped} left for the next run (lock wait)" if result.skipped.positive?}" \
                        "#{"; stopped at the #{TIME_LIMIT.inspect} limit, the next run carries on" if result.stopped == :time_limit}")
      result
    end

    def run(cutoff, batch_size:, deadline:, clock:, still_held:)
      deleted = batches = skipped = 0
      after = nil
      loop do
        return Result.new(deleted:, batches:, skipped:, stopped: :time_limit) if clock.call >= deadline

        still_held.call # before each batch (#198)
        keys = batch_keys(cutoff, after, batch_size)
        return Result.new(deleted:, batches:, skipped:, stopped: nil) if keys.empty?

        batches += 1
        begin
          deleted += delete_batch(cutoff, keys)
        rescue ActiveRecord::LockWaitTimeout
          skipped += 1
          Rails.logger.warn("[retention] a batch of findings of removed packages waited over #{LOCK_TIMEOUT} for a host's lock; the next run tries again")
        end
        after = keys.last.values_at(1, 0)
        return Result.new(deleted:, batches:, skipped:, stopped: nil) if keys.size < batch_size
      end
    end

    # [[id, resolved_at, host_id]] of the next batch, after the key [resolved_at, id] (nil: from the start).
    def batch_keys(cutoff, after, batch_size)
      scope = VulnerabilityFinding.from("vulnerability_findings f").where(sql(CANDIDATES, cutoff:))
      scope = scope.where("(f.resolved_at, f.id) > (?, ?)", after.first, after.last) if after
      scope.order(Arel.sql("f.resolved_at, f.id")).limit(batch_size).pluck(Arel.sql("f.id"), Arel.sql("f.resolved_at"), Arel.sql("f.host_id"))
    end

    # Deletes the batch's findings that still meet the rule, under its hosts' row locks. Returns how many.
    def delete_batch(cutoff, keys)
      ids = keys.map(&:first)
      hosts = keys.map(&:last).uniq.sort
      ScopedLockTimeout.within(connection, LOCK_TIMEOUT) do |c|
        c.select_values(sql("SELECT id FROM hosts WHERE id IN (:hosts) ORDER BY id FOR KEY SHARE", hosts:))
        c.exec_delete(sql("DELETE FROM vulnerability_findings f WHERE f.id IN (:ids) AND #{CANDIDATES}", ids:, cutoff:))
      end
    end

    def sql(text, **binds) = ApplicationRecord.sanitize_sql_array([ text, binds ])

    def connection = ApplicationRecord.connection

    private_class_method :run, :batch_keys, :delete_batch, :sql, :connection
  end
end
