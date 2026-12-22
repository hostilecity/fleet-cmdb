require "rails_helper"

# Hosts on a Ubuntu Pro profile whose evidence lapsed with no report to say so are matched again (UB-PRO #389), a bounded
# number at a time, each once, behind the other work of the evaluation queue (review of #498).
RSpec.describe ProEvidenceExpiryJob do
  before do
    with_pro_facts
    allow(CisEvaluationJob).to receive(:perform_later)
    allow(VulnerabilityMatchJob).to receive(:perform_later)
  end

  # Jobs in Solid Queue's own tables, as in production: what waits is read from them.
  around do |example|
    adapter = ActiveJob::Base.queue_adapter
    ActiveJob::Base.queue_adapter = :solid_queue
    example.run
  ensure
    ActiveJob::Base.queue_adapter = adapter
  end

  def standard = "Ubuntu:26.04:LTS"
  def later = 4.days.from_now # every report is old
  def change = ProProfileMoveJob::CHANGED_PRIORITY
  def lapse = ProProfileMoveJob::LAPSED_PRIORITY

  def pro_host(expires: nil, ecosystem: "#{standard}+pro", **evaluation)
    enrolled_host.first.tap do |host|
      record_inventory(host, os: UbuntuProHelpers::UBUNTU_OS)
      report_pro(host, expires:)
      vulns_evaluated!(host, ecosystem:, **evaluation)
    end
  end

  def jobs = SolidQueue::Job.where(class_name: "ProProfileMoveJob", finished_at: nil).order(:id)
  def host_of(job) = job.arguments["arguments"].first["host_ids"].sole
  def queued = jobs.map { |job| host_of(job) }
  def moves = jobs.map { |job| [ host_of(job), job.priority ] }

  it "queues the hosts whose contract expired or whose report is old, one job each, and no other" do
    stub_const("#{described_class}::BATCH", 2)
    current = pro_host
    expired = pro_host(expires: 2.days.from_now.utc.to_date.iso8601)
    silent = pro_host
    pro_host(ecosystem: standard) # not matched on a Pro profile: its next report moves it
    unmatched = pro_host(state: "not_evaluated", reason: "no_package_report") # matched when it can be, whatever its evidence
    expect(described_class.perform_now).to eq([])

    at = 2.days.from_now
    HostConfig.where(host_id: [ current.id, expired.id ]).update_all(received_at: at, collected_at: at)
    HostConfig.where(host_id: [ silent.id, unmatched.id ]).update_all(collected_at: 2.days.ago)
    expect(described_class.perform_now(now: at)).to eq([ expired.id, silent.id ])
    expect(queued).to eq([ expired.id, silent.id ])
    expect(jobs.pluck(:queue_name, :priority).uniq).to eq([ [ "evaluation", ProProfileMoveJob::LAPSED_PRIORITY ] ])
  end

  it "never queues a retired host" do
    host = pro_host
    host.retire!(actor: Audit::SYSTEM)
    expect(described_class.perform_now(now: later)).to eq([])
  end

  it "keeps at most LIMIT waiting, queues none twice, and fills the room that opens" do
    stub_const("ProProfileMoveJob::LIMIT", 3)
    hosts = Array.new(5) { pro_host.id }
    expect(described_class.perform_now(now: later)).to eq(hosts.first(3))
    expect(described_class.perform_now(now: later)).to eq([])
    expect(ProProfileMoveJob.queue!(hosts, priority: lapse)).to eq([])
    jobs.first.finished!
    HostVulnerabilityEvaluation.where(host_id: hosts.first).update_all(ecosystem: standard) # moved
    expect(described_class.perform_now(now: later)).to eq([ hosts[3] ])
    expect(queued).to eq(hosts[1..3])
    stub_const("ProProfileMoveJob::LIMIT", 2) # two reports that found room at once can overfill it
    expect([ ProProfileMoveJob.queue!(hosts.last(1), priority: lapse), described_class.perform_now(now: later) ]).to eq([ [], [] ])
  end

  it "queues only the hosts not waiting while there is room, and does not count those waiting as found" do
    stub_const("#{described_class}::BATCH", 1)
    stub_const("ProProfileMoveJob::LIMIT", 3)
    hosts = Array.new(5) { pro_host.id }
    ProProfileMoveJob.queue!(Array.new(3) { pro_host(ecosystem: standard).id }, priority: change) # so the lapses' room alone ends the scan
    expect(ProProfileMoveJob.queue!(hosts.first(1), priority: lapse)).to eq(hosts.first(1))
    expect(ProProfileMoveJob.queue!(hosts.first(2), priority: lapse)).to eq([ hosts[1] ])
    expect(described_class.perform_now(now: later)).to eq([ hosts[2] ])
  end

  it "finds a silent detached host behind more lapses than have room, and stops reading once neither kind has any" do
    stub_const("#{described_class}::BATCH", 1)
    stub_const("ProProfileMoveJob::LIMIT", 1)
    lapsed = Array.new(3) { pro_host.id }
    detached = Array.new(2) { pro_host }
    pro_host
    detached.each { |host| report_pro(host, attached: false) }
    SolidQueue::Job.delete_all # they found no room
    allow(ProEvidence).to receive(:moves).and_call_original

    expect(described_class.perform_now(now: later)).to contain_exactly(lapsed.first, detached.first.id)
    expect(moves).to contain_exactly([ lapsed.first, lapse ], [ detached.first.id, change ])
    expect(ProEvidence).to have_received(:moves).exactly(4).times # the hosts after it are not read

    jobs.find_by!(priority: change).finished! # the lapses' place is full already
    HostVulnerabilityEvaluation.where(host_id: detached.first.id).update_all(ecosystem: standard)
    expect(described_class.perform_now(now: later)).to eq([ detached.second.id ])
  end

  it "does not take a running or a failed job for a waiting one" do
    ids = Array.new(3) { pro_host.id }
    described_class.perform_now(now: later)
    process = SolidQueue::Process.create!(kind: "Worker", pid: 1, name: "worker-1", last_heartbeat_at: Time.current)
    SolidQueue::ReadyExecution.claim("evaluation", 1, process.id)
    jobs.second.failed_with(RuntimeError.new("no"))
    expect(ProProfileMoveJob.waiting_host_ids).to eq([ ids.last ].to_set)
    expect(described_class.perform_now(now: later)).to eq(ids.first(2))
  end

  it "runs a changed report's move after every fleet-wide run's batches, one queued later too, and before a lapse's" do
    lapsed = pro_host
    described_class.perform_now(now: later)
    attached = pro_host(ecosystem: standard)
    report_pro(attached)
    detached = pro_host
    report_pro(detached, attached: false)
    2.times { EvaluationBatchJob.perform_later(1) }

    process = SolidQueue::Process.create!(kind: "Worker", pid: 1, name: "worker-1", last_heartbeat_at: Time.current)
    order = Array.new(5) { SolidQueue::ReadyExecution.claim("evaluation", 1, process.id).sole.job }
    expect(order.map(&:class_name)).to eq(%w[EvaluationBatchJob EvaluationBatchJob ProProfileMoveJob ProProfileMoveJob ProProfileMoveJob])
    expect(order.last(3).map { |job| host_of(job) }).to eq([ attached.id, detached.id, lapsed.id ])
  end

  it "keeps a place for a changed host when lapsed ones fill theirs, one that waits as lapsed too, and never queues it twice" do
    stub_const("ProProfileMoveJob::LIMIT", 2)
    lapsed = Array.new(3) { pro_host }
    described_class.perform_now(now: later)
    expect(moves).to eq(lapsed.first(2).map { |host| [ host.id, lapse ] })

    2.times { report_pro(lapsed.first, services: %w[esm-infra]) }
    attached = pro_host(ecosystem: standard)
    2.times { report_pro(attached) }
    expect(moves.drop(2)).to eq([ [ lapsed.first.id, change ], [ attached.id, change ] ])

    jobs.where(priority: lapse).each(&:finished!) # room for lapses again: the host that waits for its change is left out
    expect(ProProfileMoveJob.queue!([ attached.id ], priority: lapse)).to eq([])
    expect(described_class.perform_now(now: later)).to eq([ lapsed.second.id, lapsed.third.id ])
  end

  it "tries a changed host that found no room again as a change, at its next report or, when it is silent, hourly" do
    stub_const("ProProfileMoveJob::LIMIT", 1)
    report_pro(pro_host, attached: false)
    attached = pro_host(ecosystem: standard)
    detached = pro_host
    2.times { report_pro(attached) }
    report_pro(detached, attached: false)
    expect(jobs.size).to eq(1)

    jobs.sole.finished!
    report_pro(attached) # nothing in it is new
    expect(moves).to eq([ [ attached.id, change ] ])
    jobs.sole.finished!
    HostVulnerabilityEvaluation.where.not(host_id: detached.id).update_all(ecosystem: standard)
    expect(described_class.perform_now(now: later)).to eq([ detached.id ])
    expect(moves).to eq([ [ detached.id, change ] ])
  end

  it "runs hourly in production" do
    task = YAML.safe_load_file(Rails.root.join("config/recurring.yml")).dig("production", "pro_evidence_expiry")
    expect(task).to eq("class" => "ProEvidenceExpiryJob", "schedule" => "every hour at minute 33")
  end
end
