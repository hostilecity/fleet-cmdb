require "rails_helper"

# What a host loses with a worker killed at the jobs container's memory limit, and how it comes back, as
# docs/operations/scaling.md says: by itself (HostJobSweepJob, #529), or with the command there once that has given up.
# Through the real Solid Queue tables.
RSpec.describe "A host's jobs lost with a killed worker" do
  let(:jobs) { [ VulnerabilityMatchJob, CisEvaluationJob ] }
  let(:host) { enrolled_host.first }
  let(:command) do
    guide = Rails.root.join("../docs/operations/scaling.md").read
    guide[/^docker exec fleet-cmdb bin\/rails runner '(.+)'$/, 1]
  end

  # Only these two, and undone with the example: other jobs inherit an adapter that is set on a class.
  before { jobs.each { |job| allow(job).to receive(:queue_adapter).and_return(ActiveJob::QueueAdapters::SolidQueueAdapter.new) } }

  before do
    import_advisories(osv_record(id: "DSA-9001-1", package: "openssl"))
    define_cis_rules(cis_rule_hash)
    record_inventory(host)
    report
  end

  # The same content each time, as an unchanged host sends it.
  def report
    record_config(host, { "sshd.permitrootlogin" => ok_fact("no") })
    report_packages(host, [ [ "openssl", "3.5.0-1", "openssl" ] ])
  end

  def claim
    worker = SolidQueue::Process.register(kind: "Worker", pid: 1, name: "worker-#{SecureRandom.hex(4)}", hostname: "jobs")
    [ worker, SolidQueue::ReadyExecution.claim("*", 10, worker.id) ]
  end

  def kill_worker
    worker, = claim
    worker.fail_all_claimed_executions_with(SolidQueue::Processes::ProcessPrunedError.new(Time.current))
  end

  def work = claim.last.each(&:perform)
  def evaluated = [ VulnerabilityFinding.exists?(host:), CisResult.exists?(host:) ]

  it "is not made good by the same reports, and is by the documented command" do
    kill_worker
    lost = SolidQueue::FailedExecution.includes(:job).map { |failed| failed.job.class_name }
    expect(lost.uniq).to match_array(jobs.map(&:name))

    report
    expect(SolidQueue::ReadyExecution.count).to eq(0)
    expect(evaluated).to eq([ false, false ])

    other = failed_job.tap { |failed| failed.job.ready_execution&.destroy! }
    eval(command) # rubocop:disable Security/Eval -- the operator's command, from the guide
    expect(SolidQueue::FailedExecution.all).to eq([ other ])
    work
    expect(evaluated).to eq([ true, true ])
  end

  it "is made good by the sweep, for matching and CIS checks" do
    kill_worker
    report
    travel(11.minutes) { HostJobSweepJob.perform_now }
    # The CIS job its inventory asked for, which the one its config report asked for replaced, stays listed.
    expect(SolidQueue::FailedExecution.includes(:job).map { |failed| failed.job.class_name }).to eq([ "CisEvaluationJob" ])
    work
    expect(evaluated).to eq([ true, true ])
    expect(HostJobRequest.count).to eq(0)
  end

  it "is made good for matching, not for CIS checks, by vulnerabilities:match" do
    kill_worker
    VulnerabilityMatcher.match_again! # what the task runs
    expect(evaluated).to eq([ true, false ])
  end
end
