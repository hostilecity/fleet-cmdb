require "rails_helper"
require Rails.root.join("db/migrate/20261219386002_retriage_ubuntu_chunks")

# The upgrade of UB-TRIAGE-RULES (#386): Ubuntu hosts matched before Ubuntu's statuses decided their buckets are matched
# again in the background, so a fix only Ubuntu Pro publishes is N3, flagged and counted. No Debian chunk or host is
# touched.
RSpec.describe RetriageUbuntuChunks do
  include ActiveJob::TestHelper

  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }
  def rows(host) = VulnerabilityFinding.where(host:).order(:package).map { |f| [ f.package, VulnerabilityTriage.rule_for(f.bucket_rule), f.pro_fix ] }
  def debian_rows(host)
    [ VulnerabilityFinding.where(host:).pluck(:id, :bucket, :bucket_rule, :pro_fix, :updated_at),
      ChunkEvaluation.where(ecosystem: "Debian:13").pluck(:package_chunk_id, :verdicts_version, :evaluated_at) ]
  end

  it "queues one re-match of the profiles reading Ubuntu:26.04:LTS, once a Ubuntu chunk has been matched" do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    debian = debian_host(packages: [ [ "expat", "2.7.1-2", "expat" ] ])
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-86001", package: "expat", fixed: nil))
    VulnerabilityMatcher.match!([ debian.id ])
    expect { migrate }.not_to change(EvaluationRun, :count) # no Ubuntu chunk matched yet

    ubuntu = debian_host(os: { "id" => "ubuntu", "version_id" => "26.04" },
                         packages: [ [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ], [ "matanza", "0.13+ds2-2build1", "matanza" ] ])
    import_advisories(*%w[USN-9386-1 UBUNTU-CVE-2009-3560].map { |name| JSON.parse(Rails.root.join("spec/fixtures/ubuntu/osv/#{name}.json").read) })
    TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "matanza", cve_id: "CVE-2009-3560", status: "deferred")
    VulnerabilityMatcher.match!([ ubuntu.id ])
    # As before the upgrade: bases that read neither the Pro fix nor Ubuntu's triage, and no flag.
    l5 = { "bucket" => VulnerabilityTriage::BUCKETS.fetch("low_risk"), "rule" => VulnerabilityTriage::RULE_IDS.fetch("L5") }
    ChunkMatch.where(ecosystem: "Ubuntu:26.04:LTS").update_all(base_bucket: l5["bucket"], base_rule: l5["rule"])
    VulnerabilityFinding.where(host: ubuntu).update_all(bucket: l5["bucket"], bucket_rule: l5["rule"], pro_fix: false)
    expect(rows(ubuntu)).to eq([ [ "matanza", "L5", false ], [ "node-postcss", "L5", false ] ])
    expect(HostComplianceSummary.find_by(host_id: ubuntu.id).pro_fix_count).to eq(0)
    before = debian_rows(debian)

    expect { migrate }.to change(EvaluationRun, :count).by(1)
    run = EvaluationRun.last
    expect(run).to have_attributes(kind: "advisories", scope: { "packages" => {}, "all" => [ "Ubuntu:26.04:LTS" ], "reason" => "matching" })
    perform_enqueued_jobs { EvaluationRunJob.perform_now(run.id) }
    expect(run.reload).to have_attributes(state: "finished", host_count: 1)
    expect(rows(ubuntu)).to eq([ [ "matanza", "L4", false ], [ "node-postcss", "N3", true ] ])
    expect(HostComplianceSummary.find_by(host_id: ubuntu.id).pro_fix_count).to eq(1)
    expect(debian_rows(debian)).to eq(before)
  end

  it "rolls back without a change" do
    expect { ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:down) } }.not_to change(EvaluationRun, :count)
  end
end
