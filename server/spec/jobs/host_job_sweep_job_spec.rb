require "rails_helper"

# #529: a host's CIS evaluation or matching job that was lost is found by its request (HostJobRequest) and queued again,
# through the real Solid Queue tables.
RSpec.describe HostJobSweepJob do
  let(:host) { enrolled_host.first }
  let(:cis) { HostJobRequest.find_by(host_id: host.id, kind: "cis") }
  let(:matching) { HostJobRequest.find_by(host_id: host.id, kind: "matching") }

  # Only these two, and undone with the example: other jobs inherit an adapter that is set on a class.
  before do
    [ VulnerabilityMatchJob, CisEvaluationJob ].each { |job| allow(job).to receive(:queue_adapter).and_return(ActiveJob::QueueAdapters::SolidQueueAdapter.new) }
    define_cis_rules(cis_rule_hash)
    record_inventory(host)
    CisEvaluation.evaluate!([ host.id ])
    SolidQueue::Job.destroy_all
  end

  def config(value) = record_config(host, { "sshd.permitrootlogin" => ok_fact(value) })
  def sweep(after: 0) = travel(after) { described_class.perform_now }
  def outcome(waiting: 0, queued: 0, given_up: 0, cleared: 0) = { "waiting" => waiting, "queued" => queued, "given_up" => given_up, "cleared" => cleared }
  def job_of(request) = SolidQueue::Job.find_by(active_job_id: request.reload.job_id)
  def request(kind) = HostJobRequest.find_by(host_id: host.id, kind:)

  # As Solid Queue leaves a killed worker's job: failed, with no retry.
  def fail!(job)
    job.ready_execution&.destroy!
    SolidQueue::FailedExecution.create!(job:, error: { "exception_class" => "SolidQueue::Processes::ProcessExitError", "message" => "killed", "backtrace" => [] })
  end

  def work
    worker = SolidQueue::Process.register(kind: "Worker", pid: 1, name: "worker-#{SecureRandom.hex(4)}", hostname: "jobs")
    SolidQueue::ReadyExecution.claim("*", 10, worker.id).each(&:perform)
  end

  it "keeps a request from the report's commit until the host is evaluated, and none for an unchanged report" do
    config("no")
    expect(cis).to have_attributes(attempts: 0, check_at: be_within(5.seconds).of(10.minutes.from_now), job_id: SolidQueue::Job.last.active_job_id)
    work
    expect(request("cis")).to be_nil
    config("no")
    expect(request("cis")).to be_nil
  end

  it "keeps a matching request until the host's transitions run" do
    import_advisories(osv_record(id: "DSA-9001-1", package: "openssl"))
    report_packages(host, [ [ "openssl", "3.5.0-1", "openssl" ] ])
    expect(matching).to be_present
    VulnerabilityMatcher.match!([ host.id ])
    expect(request("matching")).to be_nil
    expect(VulnerabilityFinding.where(host:)).to exist
  end

  it "keeps the matching request of a host whose set names a chunk that is not stored, whose job fails" do
    import_advisories(osv_record(id: "DSA-9001-1", package: "openssl"))
    report_packages(host, [ [ "openssl", "3.5.0-1", "openssl" ] ])
    PackageChunk.delete_all
    expect { VulnerabilityMatcher.match!([ host.id ]) }.to raise_error(VulnerabilityMatcher::DanglingChunks)
    expect(request("matching")).to be_present
  end

  it "keeps the request when only some rules are evaluated, for a rule change, and when an evaluation fails part way" do
    config("no")
    CisEvaluation.evaluate!([ host.id ], rule_ids: CisRule.ids)
    expect(request("cis")).to be_present
    allow(CisResult).to receive(:upsert_all).and_raise(ActiveRecord::StatementTimeout)
    expect { CisResult.transaction(requires_new: true) { CisEvaluation.evaluate!([ host.id ]) } }.to raise_error(ActiveRecord::StatementTimeout)
    expect(request("cis")).to be_present
  end

  it "ends the request of a host with no rule to evaluate" do
    config("no")
    CisResult.delete_all
    allow(CisRule).to receive(:all).and_return(CisRule.none)
    CisEvaluation.evaluate!([ host.id ])
    expect(request("cis")).to be_nil
  end

  it "asks for nothing when the report is rolled back" do
    Host.transaction(requires_new: true) do
      config("no")
      raise ActiveRecord::Rollback
    end
    expect(HostJobRequest.count).to eq(0)
  end

  it "queues no second job while the first is queued, running, or waits for a retry" do
    config("no")
    expect(sweep(after: 9.minutes)).to eq(outcome)
    expect(sweep(after: 11.minutes)).to eq(outcome(waiting: 1))
    expect(cis.reload).to have_attributes(attempts: 0, check_at: be_within(5.seconds).of(21.minutes.from_now))

    job = job_of(cis)
    job.ready_execution.destroy!
    SolidQueue::ScheduledExecution.create!(job:, scheduled_at: 1.hour.from_now)
    expect(sweep(after: 22.minutes)).to eq(outcome(waiting: 1))
    job.scheduled_execution.destroy!
    SolidQueue::ClaimedExecution.create!(job:, process: SolidQueue::Process.register(kind: "Worker", pid: 1, name: "worker-1", hostname: "jobs"))
    expect(sweep(after: 33.minutes)).to eq(outcome(waiting: 1))
    expect(SolidQueue::Job.count).to eq(1)
  end

  it "retries the failed job of a killed worker, which takes it off Failed jobs, and the host is evaluated" do
    config("no")
    fail!(job_of(cis))
    allow(Rails.logger).to receive(:warn)
    expect(sweep(after: 11.minutes)).to eq(outcome(queued: 1))
    expect(Rails.logger).to have_received(:warn).with("[host jobs] 1 lost CIS evaluation and matching jobs queued again")
    expect(SolidQueue::FailedExecution.count).to eq(0)
    expect(SolidQueue::Job.count).to eq(1)
    expect(sweep(after: 12.minutes)).to eq(outcome) # not due
    work
    expect(CisResult.where(host:).pluck(:result)).to eq([ "pass" ])
    expect(request("cis")).to be_nil
  end

  it "queues a new job for one that is gone, of either kind" do
    config("no")
    report_packages(host, [ [ "openssl", "3.5.0-1", "openssl" ] ])
    SolidQueue::Job.destroy_all
    expect(sweep(after: 11.minutes)).to eq(outcome(queued: 2))
    expect(SolidQueue::Job.order(:class_name).map { |job| [ job.class_name, job.arguments.dig("arguments", 0, "host_ids") ] })
      .to eq([ [ "CisEvaluationJob", [ host.id ] ], [ "VulnerabilityMatchJob", [ host.id ] ] ])
    expect([ job_of(cis), job_of(matching) ].map(&:class_name)).to eq(%w[CisEvaluationJob VulnerabilityMatchJob])
  end

  it "queues a new job when the one asked for finished and the work is still not done" do
    config("no")
    SolidQueue::Job.find_by(active_job_id: cis.job_id).tap { |job| job.ready_execution.destroy! }.update!(finished_at: Time.current)
    expect(sweep(after: 11.minutes)).to eq(outcome(queued: 1))
    expect(job_of(cis).finished_at).to be_nil
  end

  it "gives a job that always fails up after 3 times, over more than a day, and starts afresh with a newer report" do
    config("no")
    allow(Rails.logger).to receive(:error)
    at = 0
    [ 11.minutes, 61.minutes, 6.hours + 1.minute ].each_with_index do |wait, i|
      at += wait
      fail!(job_of(cis))
      expect(sweep(after: at - 2.minutes)).to eq(outcome)
      expect(sweep(after: at)).to eq(outcome(queued: 1)), "time #{i + 1}"
    end
    fail!(job_of(cis))
    expect(sweep(after: at + 23.hours)).to eq(outcome)
    expect(sweep(after: at + 25.hours)).to eq(outcome(given_up: 1))
    expect(Rails.logger).to have_received(:error).with("[host jobs] CisEvaluationJob of host #{host.id} was lost or failed after being queued again 3 times: given up")
    expect(cis.reload).to have_attributes(attempts: 3, check_at: nil)
    expect(sweep(after: 90.days)).to eq(outcome)
    expect(SolidQueue::FailedExecution.count).to eq(1) # still on Failed jobs

    config("yes")
    expect(cis.reload).to have_attributes(attempts: 0, check_at: be_present)
  end

  it "queues at most LIMIT a run, over as many slices as it takes, and the rest in the next runs" do
    stub_const("#{described_class}::LIMIT", 3)
    stub_const("#{described_class}::SLICE", 2)
    hosts = Array.new(5) { enrolled_host.first }
    HostJobRequest.insert_all!(hosts.map { |h| { host_id: h.id, kind: "cis", job_id: nil, requested_at: 1.hour.ago, check_at: 1.hour.ago } })
    expect(sweep).to eq(outcome(queued: 3))
    expect(sweep).to eq(outcome(queued: 2))
    expect(SolidQueue::Job.count).to eq(5)
  end

  it "looks past any number of waiting requests to the lost ones" do
    stub_const("#{described_class}::SLICE", 1)
    config("no")
    lost = enrolled_host.first
    HostJobRequest.insert_all!([ { host_id: lost.id, kind: "cis", requested_at: Time.current, check_at: 11.minutes.from_now } ])
    expect(sweep(after: 12.minutes)).to eq(outcome(waiting: 1, queued: 1))
  end

  describe "when a job cannot be queued" do
    let(:others) { Array.new(3) { enrolled_host.first } }

    # A lost job of each host: failed for the first ones, gone for the last.
    def lose!
      others.each { |h| Host.transaction { CisEvaluationJob.after_snapshot(h.id) } }
      others.first(2).each { |h| fail!(job_of(HostJobRequest.find_by(host_id: h.id))) }
      SolidQueue::Job.where(active_job_id: HostJobRequest.find_by(host_id: others.last.id).job_id).destroy_all
    end

    def requests = HostJobRequest.where(host_id: others.map(&:id)).order(:host_id).to_a
    def minutes(at) = requests.map { |request| ((request.check_at - at) / 60).round }

    it "queues the others when one failed job goes just before its retry, and that one costs no try" do
      lose!
      allow(Rails.logger).to receive(:warn)
      gone = false
      allow_any_instance_of(SolidQueue::FailedExecution).to receive(:retry).and_wrap_original do |retry_job|
        SolidQueue::FailedExecution.where(id: retry_job.receiver.id).delete_all unless gone
        gone = true
        retry_job.call
      end
      at = 11.minutes.from_now
      expect(sweep(after: 11.minutes)).to eq(outcome(queued: 2))
      expect(requests.map(&:attempts).tally).to eq(0 => 1, 1 => 2)
      expect(minutes(at).sort).to eq([ 10, 60, 60 ])
      expect(requests.last.attempts).to eq(1) # the new job, after the failed ones
      expect(Rails.logger).to have_received(:warn).with(/was not queued again \(ActiveRecord::RecordNotFound\)/)
    end

    it "costs no try and no hour when the sweep is killed after it recorded and before it queued" do
      lose!
      killed = true
      allow_any_instance_of(SolidQueue::FailedExecution).to receive(:retry).and_wrap_original { |retry_job| killed ? raise(SignalException, "KILL") : retry_job.call }
      at = 11.minutes.from_now
      expect { sweep(after: 11.minutes) }.to raise_error(SignalException)
      expect(requests.map(&:attempts)).to eq([ 0, 0, 0 ])
      expect(minutes(at)).to eq([ 10, 10, 10 ])
      killed = false
      expect(sweep(after: 22.minutes)).to eq(outcome(queued: 3))
      expect(requests.map(&:attempts)).to eq([ 1, 1, 1 ])
    end

    it "leaves the request of a newer report that arrives meanwhile as that report made it" do
      config("no")
      fail!(job_of(cis))
      allow_any_instance_of(SolidQueue::FailedExecution).to receive(:retry).and_wrap_original { |retry_job| config("yes") && retry_job.call }
      sweep(after: 11.minutes)
      expect(cis.reload).to have_attributes(attempts: 0, check_at: be_within(5.seconds).of(21.minutes.from_now))
    end

    it "leaves the new jobs' requests as they were when the queue refuses them" do
      lose!
      allow(Rails.logger).to receive(:warn)
      allow(SolidQueue::Job).to receive(:enqueue).and_raise(SolidQueue::Job::EnqueueError)
      expect(sweep(after: 11.minutes)).to eq(outcome(queued: 2))
      expect(requests.map(&:attempts)).to eq([ 1, 1, 0 ])
      expect(Rails.logger).to have_received(:warn).with(/was not queued again \(SolidQueue::Job::EnqueueError\)/)
    end

    # The worst case: a job takes its worker's process down, and the sweep with it, as soon as a worker can see it.
    it "gives a job up in the end that kills the sweep each time it is queued, and costs the others no try" do
      lose!
      allow(Rails.logger).to receive(:error)
      killer, later, gone = requests
      seen = []
      allow_any_instance_of(described_class).to receive(:queued?).and_wrap_original do |queued, row, now, &block|
        queued.call(row, now, &block).tap do
          next unless row.host_id == killer.host_id

          seen << killer.reload.attempts # what a worker that took the job at once would find
          raise SignalException, "KILL"
        end
      end
      at = 11.minutes
      [ 61.minutes, 6.hours + 1.minute, 1.day + 1.minute ].each do |wait|
        # The others' requests stay due later, so that only the killer's sweep is killed.
        HostJobRequest.where(host_id: [ later, gone ].map(&:host_id)).update_all(check_at: 1.year.from_now)
        expect { sweep(after: at) }.to raise_error(SignalException)
        fail!(job_of(killer))
        at += wait
      end
      expect(seen).to eq([ 1, 2, 3 ])
      expect(requests.last(2).map(&:attempts)).to eq([ 0, 0 ])
      expect(sweep(after: at)).to eq(outcome(given_up: 1))
      expect(killer.reload).to have_attributes(attempts: 3, check_at: nil)
      expect(SolidQueue::FailedExecution.where(job_id: job_of(killer).id)).to exist
    end

    it "costs the one request a try, and no other, when the sweep is killed between counting and queueing" do
      lose!
      allow_any_instance_of(described_class).to receive(:count_try).and_wrap_original { |count, *args| count.call(*args) && raise(SignalException, "KILL") }
      expect { sweep(after: 11.minutes) }.to raise_error(SignalException)
      expect(requests.map(&:attempts).sort).to eq([ 0, 0, 1 ])
      expect(SolidQueue::ReadyExecution.count).to eq(0)
      expect(SolidQueue::FailedExecution.count).to eq(2)
    end

    it "shows no job to a worker before its try is counted, and queues none when the count fails" do
      lose!
      allow(Rails.logger).to receive(:warn)
      allow_any_instance_of(described_class).to receive(:count_try).and_raise(ActiveRecord::QueryCanceled)
      expect(sweep(after: 11.minutes)).to eq(outcome)
      expect(SolidQueue::ReadyExecution.count).to eq(0)
      expect(SolidQueue::FailedExecution.count).to eq(2)
      expect(requests.map(&:attempts)).to eq([ 0, 0, 0 ])
    end
  end

  describe "a failure whose work was done since (owner decision 2026-12-26)" do
    before { allow(Rails.logger).to receive(:warn) }

    # A second job of the same host, as a new host's inventory and config report ask for one each.
    it "is cleared once a newer job has done the work, and not before" do
      config("no")
      old = job_of(cis)
      fail!(old)
      config("yes")
      expect(sweep).to eq(outcome)
      expect(JobHealth).to be_failing
      work
      expect(sweep).to eq(outcome(cleared: 1))
      expect(JobHealth).not_to be_failing
      expect(SolidQueue::Job.where(id: old.id)).not_to exist
      expect(Rails.logger).to have_received(:warn).with("[host jobs] 1 failed CIS evaluation and matching jobs cleared: their work was done since")
    end

    it "is cleared when the work was done another way, of either kind" do
      config("no")
      report_packages(host, [ [ "openssl", "3.5.0-1", "openssl" ] ])
      [ cis, matching ].each { |request| fail!(job_of(request)) }
      CisEvaluation.evaluate!([ host.id ])
      expect(sweep).to eq(outcome(cleared: 1))
      expect(SolidQueue::FailedExecution.includes(:job).map { |failed| failed.job.class_name }).to eq([ "VulnerabilityMatchJob" ])
      VulnerabilityMatcher.match!([ host.id ])
      expect(sweep).to eq(outcome(cleared: 1))
      expect(JobHealth).not_to be_failing
    end

    it "keeps the marker of a recorded job through its retries" do
      job = CisEvaluationJob.new(host_ids: [ host.id ]).tap { |j| j.requested = true }
      expect(ActiveJob::Base.deserialize(job.serialize).serialize).to include("host_request" => true)
      expect(CisEvaluationJob.new(host_ids: [ host.id ]).serialize).not_to have_key("host_request")
    end

    it "stays while the request is open, given up included" do
      config("no")
      fail!(job_of(cis))
      cis.update!(attempts: 3, check_at: nil)
      expect(sweep(after: 2.days)).to eq(outcome)
      expect(SolidQueue::FailedExecution.count).to eq(1)
    end

    it "stays for a job of another class, and for a CIS job that was not recorded, whose work nothing shows" do
      failed_job(class_name: "RetentionPruneJob")
      failed_job(class_name: "ProProfileMoveJob")
      failed_job(class_name: "CisEvaluationJob") # and with no arguments that name a host
      fail!(CisEvaluationJob.perform_later(host_ids: [ host.id ]).then { |job| SolidQueue::Job.find_by(active_job_id: job.job_id) })
      CisEvaluation.evaluate!([ host.id ])
      expect(sweep).to eq(outcome)
      expect(SolidQueue::FailedExecution.count).to eq(4)
    end

    it "is cleared for matching that was not recorded only once every host was matched after it was queued" do
      import_advisories(osv_record(id: "DSA-9001-1", package: "openssl"))
      hosts = [ host, enrolled_host.first ]
      hosts.last.then { |h| record_inventory(h) }
      VulnerabilityMatcher.match!(hosts.map(&:id))
      travel(1.minute)
      fail!(VulnerabilityMatchJob.perform_later(host_ids: hosts.map(&:id)).then { |job| SolidQueue::Job.find_by(active_job_id: job.job_id) })
      HostJobRequest.delete_all
      travel(1.minute)
      expect(sweep).to eq(outcome) # matched, but before
      VulnerabilityMatcher.match!([ host.id ])
      expect(sweep).to eq(outcome)
      VulnerabilityMatcher.match!([ hosts.last.id ])
      expect(sweep).to eq(outcome(cleared: 1))
    end

    it "is cleared for a host retired since" do
      fail!(CisEvaluationJob.perform_later(host_ids: [ host.id ]).then { |job| SolidQueue::Job.find_by(active_job_id: job.job_id) })
      Host.where(id: host.id).update_all(enrollment_state: "retired")
      expect(sweep).to eq(outcome(cleared: 1))
    end

    it "is left alone when an operator took it meanwhile" do
      config("no")
      fail!(job_of(cis))
      CisEvaluation.evaluate!([ host.id ])
      allow_any_instance_of(SolidQueue::FailedExecution).to receive(:discard).and_raise(ActiveRecord::RecordNotFound)
      expect(sweep).to eq(outcome)
    end
  end

  it "forgets what a retired host asked for" do
    config("no")
    Host.where(id: host.id).update_all(enrollment_state: "retired")
    expect(sweep(after: 11.minutes)).to eq(outcome)
    expect(HostJobRequest.count).to eq(0)
  end
end
