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
# is given up and logged: its last job stays on Failed jobs, and the host's pages still say that its report waits.
#
# Rows are locked with SKIP LOCKED and the queue is read while they are held, so two sweeps never queue one request twice,
# and an evaluation that is finishing is left alone. Jobs are queued after the commit: a sweep killed in between leaves
# requests that the next look finds.
class HostJobSweepJob < ApplicationJob
  queue_as :default

  LIMIT = 5_000
  SLICE = 1_000
  JOBS = { HostJobRequest::CIS => CisEvaluationJob, HostJobRequest::MATCHING => VulnerabilityMatchJob }.freeze

  # Returns { "waiting" => n, "queued" => n, "given_up" => n }.
  def perform(now: Time.current)
    totals = { "waiting" => 0, "queued" => 0, "given_up" => 0 }
    while totals["queued"] < LIMIT
      seen = sweep([ SLICE, LIMIT - totals["queued"] ].min, now, totals)
      break if seen.zero?
    end
    Rails.logger.warn("[host jobs] #{totals['queued']} lost CIS evaluation and matching jobs queued again") if totals["queued"].positive?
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
          failed << job
        else
          fresh << JOBS.fetch(row.kind).new(host_ids: [ row.host_id ])
          row.job_id = fresh.last.job_id
        end
        row.check_at = now + HostJobRequest::WAITS.fetch(row.attempts)
        row.attempts += 1
      end
      waiting.group_by(&:kind).each { |kind, list| HostJobRequest.where(kind:, host_id: list.map(&:host_id)).update_all(check_at: now + HostJobRequest::GRACE) }
      save(lost)
      { "waiting" => waiting, "queued" => again, "given_up" => spent }.each { |key, list| totals[key] += list.size }
      rows.size
    end
    SolidQueue::FailedExecution.where(job_id: failed.map(&:id)).find_each(&:retry)
    ActiveJob.perform_all_later(fresh)
    seen
  end

  def give_up(row)
    row.check_at = nil
    Rails.logger.error("[host jobs] #{JOBS.fetch(row.kind).name} of host #{row.host_id} was lost or failed after being queued again #{row.attempts} times: given up")
  end

  def save(rows)
    values = rows.map { |row| row.attributes.slice("host_id", "kind", "job_id", "attempts", "requested_at", "check_at") }
    HostJobRequest.upsert_all(values, unique_by: %i[host_id kind], update_only: %i[job_id attempts check_at], record_timestamps: false) if values.any?
  end
end
