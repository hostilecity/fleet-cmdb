require "rails_helper"

# #364, owner decision 2026-12-06: the per-host re-check marker never clears too early. A kernel report that arrives
# while the host's transitions run waits for their host row lock, then stamps the marker after they committed, so their
# clear never covers it, and the findings it would move are re-triaged by the job it queued. Runs outside the test
# transaction so each thread commits on its own connection.
RSpec.describe VulnerabilityMatcher do
  self.use_transactional_tests = false

  after do
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # hosts and audit are protected
    clear_package_store! # before the advisories its verdicts name
    [ VulnerabilityFinding, VulnerabilityWorkEvent, HostVulnerabilityEvaluation, HostPackageSet, PackageSnapshot, PackageReportReceipt, InventorySnapshot,
      HostInventory, InventoryReportReceipt, HostApplicability, AgentCredential, EnrollmentToken ].each { |model| model.where(host_id: @host.id).delete_all }
    ActiveRecord::Base.connection.execute("DELETE FROM host_compliance_summaries WHERE host_id = #{@host.id}")
    AdvisoryPackage.delete_all
    Advisory.delete_all
    AuditEntry.where(target_type: %w[Host AdvisoryImport]).delete_all
    AdvisoryImport.delete_all
    Host.where(id: @host.id).delete_all
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  let(:packages) do
    [ [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ], [ "linux-image-6.12.57+deb13-amd64", "6.12.57-1", "linux-signed-amd64" ] ]
  end

  def marker = HostVulnerabilityEvaluation.find_by!(host_id: @host.id).retriage_requested_at

  def rule = VulnerabilityTriage.rule_for(VulnerabilityFinding.active.where(host_id: @host.id, package: packages[0][0]).pick(:bucket_rule))

  it "keeps the marker of a kernel report that lands while the host's transitions run, until the transitions it queued" do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    @host = debian_host(hostname: "marker-race.example.lan", packages:)
    record_inventory(@host, kernel_version: "6.12.48+deb13-amd64")
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-91001", package: "linux", fixed: "6.12.57-1"))
    described_class.match!([ @host.id ])
    expect(rule).to eq("K1") # a newer image installed, the old one running

    # The transitions hold the host row lock, have read the facts and the marker, and have not written yet.
    inside = Concurrent::CountDownLatch.new(1)
    allow(FindingDecisions::Lifecycle).to receive(:settle!).and_wrap_original do |m, *a, **k|
      inside.count_down
      sleep 0.3
      m.call(*a, **k)
    end
    run = Thread.new { ActiveRecord::Base.connection_pool.with_connection { described_class.match!([ @host.id ]) } }
    inside.wait
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    record_inventory(@host, kernel_version: "6.12.57+deb13-amd64") # waits for the host row lock
    waited = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    run.join

    expect(waited).to be > 0.2 # the report committed after the transitions
    expect(marker).to be_present # their clear did not cover it
    expect(rule).to eq("K1") # they read the old kernel
    expect(VulnerabilityMatchJob).to have_received(:perform_later).with(having_attributes(arguments: [ { host_ids: [ @host.id ] } ])).at_least(:once)

    allow(FindingDecisions::Lifecycle).to receive(:settle!).and_call_original
    described_class.match!([ @host.id ]) # the job the report queued
    expect(rule).to eq("I1")
    expect(marker).to be_nil
  end
end
