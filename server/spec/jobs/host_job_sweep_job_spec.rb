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
  def outcome(waiting: 0, queued: 0, given_up: 0) = { "waiting" => waiting, "queued" => queued, "given_up" => given_up }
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

  it "forgets what a retired host asked for" do
    config("no")
    Host.where(id: host.id).update_all(enrollment_state: "retired")
    expect(sweep(after: 11.minutes)).to eq(outcome)
    expect(HostJobRequest.count).to eq(0)
  end
end
