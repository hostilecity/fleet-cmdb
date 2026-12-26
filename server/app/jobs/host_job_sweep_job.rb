# Queues again the CIS evaluations and matching jobs that were lost (#529; HostJobRequest). Every 10 minutes it looks at
# each request that is due:
#
# - Its job is still queued, running or waiting for a retry: nothing is queued, and the request is looked at again after
#   HostJobRequest::GRACE. So work that only waits in a long queue never gets a second job.
# - Its job failed (its worker was killed, or it raised on every retry): that same job is retried, which takes it off
#   Failed jobs.
# - Its job is gone (never queued, deleted, or the queue's database was restored): a new one is queued.
#
# At most LIMIT are queued a run, so an outage that lost many comes back in steps. A request queued again ATTEMPTS times
# is given up and logged: its last job, if there is one, stays on Failed jobs, and the host's pages still say that its
# report waits.
#
# Rows are locked with SKIP LOCKED and the queue is read while they are held, so two sweeps never queue one request twice,
# and an evaluation that is finishing is left alone. Jobs are queued after that commit, one at a time, each with its try
# (queued?): a sweep killed before it reached a job, or a job that cannot be queued, leaves a request that is looked at
# again after GRACE and has lost no try.
#
# Then it clears the failures that no longer say anything (clear_done; owner decision 2026-12-26): a failed job of these two
# classes whose hosts' work was done since, by a newer report's job or another way, so that it does not hold /health red.
class HostJobSweepJob < ApplicationJob
  queue_as :default

  LIMIT = 5_000
  SLICE = 1_000
  JOBS = { HostJobRequest::CIS => CisEvaluationJob, HostJobRequest::MATCHING => VulnerabilityMatchJob }.freeze

  # Returns { "waiting" => n, "queued" => n, "given_up" => n, "cleared" => n }.
  def perform(now: Time.current)
    totals = { "waiting" => 0, "queued" => 0, "given_up" => 0, "cleared" => 0 }
    ApplicationRecord.uncached do
      while totals["queued"] < LIMIT
        seen = sweep([ SLICE, LIMIT - totals["queued"] ].min, now, totals)
        break if seen.zero?
      end
      JOBS.each { |kind, job| totals["cleared"] += clear_done(kind, job) }
    end
    Rails.logger.warn("[host jobs] #{totals['queued']} lost CIS evaluation and matching jobs queued again") if totals["queued"].positive?
    Rails.logger.warn("[host jobs] #{totals['cleared']} failed CIS evaluation and matching jobs cleared: their work was done since") if totals["cleared"].positive?
    totals
  end

  private

  # One slice, in its own transaction. Every row it reads gets a later check_at (or none), so the next slice reads others.
  def sweep(size, now, totals)
    failed, fresh = [], []
    seen = HostJobRequest.transaction do
      rows = HostJobRequest.where(check_at: ..now).order(:check_at).limit(size).lock("FOR UPDATE SKIP LOCKED").to_a
      in_fleet = Host.in_fleet.where(id: rows.map(&:host_id)).pluck(:id).to_set
      rows_left, gone = rows.partition { |row| in_fleet.include?(row.host_id) }
      gone.group_by(&:kind).each { |kind, list| HostJobRequest.done!(kind, list.map(&:host_id)) }

      jobs = SolidQueue::Job.where(active_job_id: rows_left.filter_map(&:job_id), finished_at: nil).includes(:failed_execution).index_by(&:active_job_id)
      waiting, lost = rows_left.partition { |row| jobs[row.job_id] && !jobs[row.job_id].failed_execution }
      spent, again = lost.partition { |row| row.attempts >= HostJobRequest::ATTEMPTS }
      spent.each { |row| give_up(row) }
      again.each do |row|
        if (job = jobs[row.job_id])
          failed << [ row, job.failed_execution ]
        else
          fresh << [ row, new_job(row) ]
          row.job_id = fresh.last.last.job_id
        end
      end
      # Each row is written once: a second write in one transaction makes PostgreSQL check the foreign key, which waits for the
      # host's row, and a report or an evaluation holds that while it waits for this one.
      (waiting + failed.map(&:first)).group_by(&:kind).each { |kind, list| HostJobRequest.where(kind:, host_id: list.map(&:host_id)).update_all(check_at: now + HostJobRequest::GRACE) }
      save(spent + fresh.map(&:first), now)
      totals["waiting"] += waiting.size
      totals["given_up"] += spent.size
      rows.size
    end
    failed.each { |row, execution| totals["queued"] += 1 if queued?(row, now) { execution.retry } }
    fresh.each { |row, job| totals["queued"] += 1 if queued?(row, now) { job.enqueue || raise(job.enqueue_error) } }
    seen
  end

  def new_job(row) = JOBS.fetch(row.kind).new(host_ids: [ row.host_id ]).tap { |job| job.requested = true }

  # Queues one job (the block) and counts its try; whether it did. The queue has a database of its own, so the two cannot
  # share a transaction. The try is counted while the queue's is open, so no worker sees the job before it is counted:
  # a job that takes the sweep down with its worker is always counted, and is given up in the end. A kill between the two
  # commits, or a queue commit that fails, costs this one request a try, and the longer wait, for a job that was not queued.
  #
  # One that cannot be queued costs the others nothing: its row went meanwhile (an operator retried or discarded it), or
  # the queue refused, and its request is looked at again after GRACE.
  def queued?(row, now)
    SolidQueue::Record.transaction do
      yield
      count_try(row, now)
    end
    true
  rescue StandardError => e
    Rails.logger.warn("[host jobs] the #{JOBS.fetch(row.kind).name} of host #{row.host_id} was not queued again (#{e.class}): looked at again later")
    false
  end

  # Unless the host asked again or its work was done meanwhile.
  def count_try(row, now)
    HostJobRequest.where(kind: row.kind, host_id: row.host_id, job_id: row.job_id)
                  .update_all(attempts: row.attempts + 1, check_at: now + HostJobRequest::WAITS.fetch(row.attempts))
  end

  def give_up(row)
    row.check_at = nil
    Rails.logger.error("[host jobs] #{JOBS.fetch(row.kind).name} of host #{row.host_id} was lost or failed after being queued again #{row.attempts} times: given up")
  end

  # The given up rows as they are, and the ones with a new job with its id and the short wait.
  def save(rows, now)
    values = rows.map do |row|
      row.attributes.slice("host_id", "kind", "job_id", "attempts", "requested_at").merge("check_at" => row.check_at && (now + HostJobRequest::GRACE))
    end
    HostJobRequest.upsert_all(values, unique_by: %i[host_id kind], update_only: %i[job_id check_at], record_timestamps: false) if values.any?
  end

  # Discards the failed jobs of this class whose work was done since. Returns how many.
  def clear_done(kind, job)
    failures = SolidQueue::FailedExecution.where(job_id: SolidQueue::Job.where(class_name: job.name).select(:id))
    failures.includes(:job).in_batches(of: SLICE).sum do |batch|
      hosts = batch.to_h { |execution| [ execution, host_ids(execution.job) ] }.compact
      done(kind, hosts).count { |execution| discarded?(execution) }
    end
  end

  def host_ids(job) = job.arguments.is_a?(Hash) ? Array(job.arguments["arguments"]).first.then { |arguments| arguments["host_ids"].presence if arguments.is_a?(Hash) } : nil

  # Which of these failures { execution => host ids } have nothing left to do, read after they were:
  # - no host of theirs in the fleet has a request open. One that was given up is open too;
  # - and the job was a recorded one (HostRequested), so a request that is gone was ended by the work, in its transaction;
  #   or, for a matching job queued without a request (TriageListenerExpiryJob), every host was matched after it was queued.
  # A CIS evaluation that was not recorded has no such evidence, so its failure stays.
  def done(kind, hosts)
    ids = hosts.values.flatten.uniq
    open = HostJobRequest.where(kind:, host_id: ids).pluck(:host_id).to_set
    in_fleet = Host.in_fleet.where(id: ids).pluck(:id).to_set
    matched = kind == HostJobRequest::MATCHING ? HostVulnerabilityEvaluation.where(host_id: ids).pluck(:host_id, :evaluated_at).to_h : {}
    hosts.select do |execution, host_ids|
      left = host_ids.select { |id| in_fleet.include?(id) }
      left.none? { |id| open.include?(id) } &&
        (execution.job.arguments[HostRequested::KEY] || left.all? { |id| matched[id] && matched[id] > execution.job.created_at })
    end.keys
  end

  # false when the row went meanwhile: an operator retried or discarded it.
  def discarded?(execution)
    execution.discard
    true
  rescue ActiveRecord::RecordNotFound
    false
  end
end
