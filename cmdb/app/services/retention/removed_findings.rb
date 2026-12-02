# Retention of the findings of removed packages (#320, owner decisions 2026-12-02). Run daily by RetentionPruneJob.
#
# The rule. A finding is deleted when all of these hold:
# - state = 'resolved' and resolution = 'removed': VulnerabilityMatcher resolved it because its binary package (name
#   and architecture) is no longer in the host's package set. A finding reopened since has state 'reopened' and no
#   resolution, and one resolved again keeps only its last resolution, so a package reinstalled and removed again
#   counts from its last removal. Open, reopened, and kept findings (keep_only verdicts, #274) are active, never
#   resolved, so the rule never reaches them.
# - resolved_at is more than Setting.removed_findings_retention before the run: vulnerabilities.removed_retention_days,
#   or, while that is unset (the default), retention.days, which pruned them before #320 (review of #330, S1).
# - No operator decision (FindingDecision, #261), active or ended, names its host and advisory. Decisions are never
#   deleted, so a decision-linked finding is kept for good. Decisions and audit entries name the host, the advisory,
#   and the decision, never a finding id, and read only active findings, so a delete leaves them intact either way.
# A package installed again after its finding was deleted gets a new finding, with a new first-seen date: the matcher
# finds no old one to reopen.
#
# How. Batches of up to `batch_size` rows in (resolved_at, id) order, read from the partial index
# index_vulnerability_findings_removed, each starting after the previous batch's last key, and cut short so that a
# batch spans at most MAX_HOSTS hosts. Each batch is one short transaction:
# - its hosts' rows taken FOR KEY SHARE SKIP LOCKED, in id order (review of #330, S2). A decision is recorded, and a
#   finding reopened, only under its host's row lock (FOR UPDATE), so neither can commit in the middle of a batch: the
#   delete's own conditions (state, resolution, age, no decision) then decide on what is committed. A host another
#   transaction holds (an agent's write, a matching batch, a decision) is skipped, not waited for, so the batch never
#   holds the hosts it got while it waits for one. The skipped hosts' rows are left for the next run. Every other lock
#   waits at most LOCK_TIMEOUT (ScopedLockTimeout); a batch that times out is left for the next run too.
# - one DELETE of the batch's rows of the hosts it got. It fires host_compliance_summaries_findings_delete once, whose
#   transition table holds the batch's rows; none is open or reopened, so it marks no host and queues no summary
#   flush. The batch size bounds that table.
# The run holds a session advisory lock (SessionLock, #198 and #237: on the direct connection behind a pooler,
# uncached), so two runs never overlap, and checks it before each batch. It stops after `time_limit`.
#
# Checkpoint (review of #330, S3). Each run starts after RetentionCheckpoint CHECKPOINT and moves it to the last key
# up to which every row is settled: deleted, or kept for good because a decision names it (decisions are never
# deleted, and a finding resolved again gets a new resolved_at, always newer than the cutoff, so a row behind the key
# never becomes due). It stops short of the first row left for the next run (a busy host, a batch that timed out), so
# that row is read again. A run that went through every due row with none left behind moves it to the newest key
# below the cutoff (tail_key), past the kept rows after the last row it deleted. So each decision-linked row is read
# once, not every day. reset! (bin/rails vulnerabilities:removed_findings_reset) starts the next run from the
# beginning, which a restore or a copy of findings with old resolution times would need.
module Retention
  module RemovedFindings
    LOCK_KEY = "320, 1".freeze
    CHECKPOINT = "removed_findings".freeze
    BATCH_SIZE = 5_000
    MAX_HOSTS = 500
    LOCK_TIMEOUT = "1s".freeze
    TIME_LIMIT = 2.hours

    # A run's figures: rows deleted, batches run, rows left for the next run (their host busy, or their batch timed
    # out), and why it stopped (nil when nothing was left).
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
                        "in #{result.batches} batches#{", #{result.skipped} left for the next run (host busy)" if result.skipped.positive?}" \
                        "#{"; stopped at the #{TIME_LIMIT.inspect} limit, the next run carries on" if result.stopped == :time_limit}")
      result
    end

    # Starts the next run from the beginning.
    def reset! = RetentionCheckpoint.where(name: CHECKPOINT).delete_all

    def run(cutoff, batch_size:, deadline:, clock:, still_held:)
      start = RetentionCheckpoint.position(CHECKPOINT)
      after = settled = start
      held_back = false # a row was left for the next run: the checkpoint stays before it
      deleted = batches = skipped = 0
      stopped = nil
      loop do
        if clock.call >= deadline
          stopped = :time_limit
          break
        end

        still_held.call # before each batch (#198)
        read = batch_keys(cutoff, after, batch_size)
        break if read.empty?

        keys = within_hosts(read)
        batches += 1
        count, missed = delete_batch(cutoff, keys)
        deleted += count
        first = keys.index { |key| missed.include?(key.last) }
        if first
          skipped += keys.count { |key| missed.include?(key.last) }
          settled = (first.zero? ? after : keys[first - 1].values_at(1, 0)) unless held_back
          held_back = true
        end
        after = keys.last.values_at(1, 0)
        settled = after unless held_back
        break if read.size < batch_size && keys.size == read.size
      end
      settled = [ settled, tail_key(cutoff) ].compact.max if stopped.nil? && !held_back
      RetentionCheckpoint.move!(CHECKPOINT, *settled) if settled && settled != start
      Result.new(deleted:, batches:, skipped:, stopped:)
    end

    # [[id, resolved_at, host_id]] of the next batch, after the key [resolved_at, id] (nil: from the start).
    def batch_keys(cutoff, after, batch_size)
      scope = VulnerabilityFinding.from("vulnerability_findings f").where(sql(CANDIDATES, cutoff:))
      scope = scope.where("(f.resolved_at, f.id) > (?, ?)", after.first, after.last) if after
      scope.order(Arel.sql("f.resolved_at, f.id")).limit(batch_size).pluck(Arel.sql("f.id"), Arel.sql("f.resolved_at"), Arel.sql("f.host_id"))
    end

    # The newest key of a removed package's finding resolved before the cutoff, or nil. Once a run has gone through
    # every due row with none left behind, every row up to it is deleted or kept for good, so the checkpoint moves
    # there: the next run does not read again the kept rows after the last one it deleted, nor, when nothing was due,
    # all of them.
    def tail_key(cutoff)
      VulnerabilityFinding.from("vulnerability_findings f").where("f.state = 'resolved' AND f.resolution = 'removed' AND f.resolved_at < ?", cutoff)
                          .order(Arel.sql("f.resolved_at DESC, f.id DESC")).limit(1).pick(Arel.sql("f.resolved_at"), Arel.sql("f.id"))
    end

    # The keys before the (MAX_HOSTS + 1)th host's first: a batch never locks more than MAX_HOSTS hosts. Kernel images
    # share one resolution time a host, so their batches hold a few hosts; most packages have one or two findings, so a
    # batch of them would otherwise hold thousands (review of #330, S2).
    def within_hosts(keys)
      hosts = Set.new
      keys.take_while { |key| hosts.include?(key.last) || (hosts.size < MAX_HOSTS && hosts.add(key.last)) }
    end

    # Deletes the batch's findings that still meet the rule, of the hosts whose rows it could lock. Returns [how many,
    # the hosts left for the next run].
    def delete_batch(cutoff, keys)
      hosts = keys.map(&:last).uniq.sort
      ScopedLockTimeout.within(connection, LOCK_TIMEOUT) do |c|
        got = c.select_values(sql("SELECT id FROM hosts WHERE id IN (:hosts) ORDER BY id FOR KEY SHARE SKIP LOCKED", hosts:)).map(&:to_i).to_set
        ids = keys.filter_map { |id, _, host| id if got.include?(host) }
        deleted = ids.empty? ? 0 : c.exec_delete(sql("DELETE FROM vulnerability_findings f WHERE f.id IN (:ids) AND #{CANDIDATES}", ids:, cutoff:))
        [ deleted, hosts.to_set - got ]
      end
    rescue ActiveRecord::LockWaitTimeout
      Rails.logger.warn("[retention] a batch of findings of removed packages waited over #{LOCK_TIMEOUT} for a lock; the next run tries again")
      [ 0, hosts.to_set ]
    end

    def sql(text, **binds) = ApplicationRecord.sanitize_sql_array([ text, binds ])

    def connection = ApplicationRecord.connection

    private_class_method :run, :batch_keys, :tail_key, :within_hosts, :delete_batch, :sql, :connection
  end
end
