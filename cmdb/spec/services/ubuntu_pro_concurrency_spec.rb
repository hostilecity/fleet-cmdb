require "rails_helper"

# A config report that gives a host another profile while its match is under way (UB-PRO #389, review of #498): the match has
# no verdicts for the new profile, so it leaves the host alone, and always queues another, or a host whose first match this
# was would stay not evaluated. Outside the test transaction, so the match and the report each commit on their own connection.
RSpec.describe VulnerabilityMatcher do
  include ActiveJob::TestHelper

  self.use_transactional_tests = false

  before do
    with_pro_facts
    allow(CisEvaluationJob).to receive(:perform_later)
    @host = enrolled_host(hostname: "pro-race.example.lan").first
    import_advisories(ubuntu_fixture("USN-9386-1"), ubuntu_fixture("USN-8477-1"))
  end

  after do
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # hosts and audit are protected
    clear_package_store! # before the advisories its verdicts name
    [ VulnerabilityFinding, VulnerabilityWorkEvent, HostVulnerabilityEvaluation, HostPackageSet, PackageSnapshot, PackageReportReceipt, InventorySnapshot,
      HostInventory, InventoryReportReceipt, HostApplicability, HostConfig, ConfigSnapshot, ConfigReportReceipt, AgentCredential,
      EnrollmentToken ].each { |model| model.where(host_id: @host.id).delete_all }
    ActiveRecord::Base.connection.execute("DELETE FROM host_compliance_summaries WHERE host_id = #{@host.id}")
    AdvisoryPackage.delete_all
    Advisory.delete_all
    AuditEntry.where(target_type: %w[Host AdvisoryImport]).delete_all
    EvaluationRun.delete_all
    AdvisoryImport.delete_all
    Host.where(id: @host.id).delete_all
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  def pro_fix = "8.5.8+~cs9.3.30-1ubuntu0.1~esm1"
  def evaluation = HostVulnerabilityEvaluation.find_by(host_id: @host.id)
  def queued = enqueued_jobs.select { |j| %w[VulnerabilityMatchJob ProProfileMoveJob].include?(j["job_class"]) }.flat_map { |j| j["arguments"].first["host_ids"] }

  def reports(postcss)
    record_inventory(@host, os: UbuntuProHelpers::UBUNTU_OS, kernel_version: "7.0.0-44-generic")
    report_packages(@host, [ [ "node-postcss", postcss, "node-postcss", "all" ], [ "tar", "1.35+dfsg-4", "tar" ] ])
  end

  # Runs the host's match on another connection, and the block after the match has matched the host's chunks and before it
  # takes the host's lock.
  def during_match
    matched = Concurrent::CountDownLatch.new(1)
    reported = Concurrent::CountDownLatch.new(1)
    allow(VulnerabilityMatcher::Chunks).to receive(:ensure!).and_wrap_original do |original, *args, **options|
      original.call(*args, **options).tap do
        matched.count_down
        reported.wait(10)
      end
    end
    enqueued_jobs.reject! { |j| %w[VulnerabilityMatchJob ProProfileMoveJob].include?(j["job_class"]) } # the reports' own, run by hand here
    run = Thread.new { ActiveRecord::Base.connection_pool.with_connection { described_class.match!([ @host.id ]) } }
    expect(matched.wait(10)).to be(true)
    yield
  ensure
    reported.count_down
    run&.join
    allow(VulnerabilityMatcher::Chunks).to receive(:ensure!).and_call_original
  end

  def run_queued = perform_enqueued_jobs(only: [ VulnerabilityMatchJob, ProProfileMoveJob ])

  it "matches a new host whose first config report arrives during its first match" do
    reports("8.5.8+~cs9.3.30-1")
    during_match { report_pro(@host) }
    expect(evaluation).to be_nil # nothing was written for either profile
    expect(queued).to eq([ @host.id ])

    run_queued
    expect(evaluation).to have_attributes(state: "evaluated", ecosystem: "Ubuntu:26.04:LTS+pro")
    expect(VulnerabilityFinding.where(host: @host).pluck(:package, :last_fixed_version)).to contain_exactly([ "node-postcss", pro_fix ], [ "tar", "1.35+dfsg-4ubuntu0.1" ])
    expect(queued).to eq([])
  end

  it "matches a rebuilt host whose new machine's first config report arrives during its first match" do
    reports("8.5.8+~cs9.3.30-1")
    report_pro(@host)
    described_class.match!([ @host.id ])
    expect(evaluation.ecosystem).to eq("Ubuntu:26.04:LTS+pro")

    token = Enrollment::IssueToken.call(host: @host, actor: Audit::SYSTEM)
    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    reports("8.5.8+~cs9.3.30-0ubuntu1") # other packages than the old machine's, so chunks no profile has verdicts for
    during_match { report_pro(@host, services: %w[esm-infra]) }
    expect(queued).to include(@host.id)
    run_queued
    expect(evaluation).to have_attributes(state: "evaluated", ecosystem: "Ubuntu:26.04:LTS+pro-infra")
    expect(VulnerabilityFinding.find_by!(host: @host, package: "node-postcss")).to have_attributes(last_fixed_version: nil, pro_fix: true, last_ecosystem: "Ubuntu:26.04:LTS+pro-infra")
  end

  it "queues another when the evidence ages out between the two reads, with no report at all" do
    reports("8.5.8+~cs9.3.30-1")
    report_pro(@host)
    during_match { HostConfig.where(host_id: @host.id).update_all(collected_at: 4.days.ago) }
    expect(queued).to eq([ @host.id ])
    run_queued
    expect(evaluation).to have_attributes(state: "evaluated", ecosystem: "Ubuntu:26.04:LTS")
  end
end
