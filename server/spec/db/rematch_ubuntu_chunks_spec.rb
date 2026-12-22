require "rails_helper"
require Rails.root.join("db/migrate/20261214383002_rematch_ubuntu_chunks")

# The upgrade of UB-MATCH (#383): Ubuntu chunks matched before it are matched again in the background, so the running
# kernel's signed image is matched as linux and every verdict gets the Pro fix its advisory names. No Debian chunk or
# host is touched.
RSpec.describe RematchUbuntuChunks do
  include ActiveJob::TestHelper

  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }

  def pro_only
    record = JSON.parse(Rails.root.join("spec/fixtures/ubuntu/osv/USN-9386-1.json").read)
    record["affected"] << { "package" => { "ecosystem" => "Ubuntu:26.04:LTS", "name" => "node-postcss" }, "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" } ] } ] }
    record
  end

  it "queues one re-match of every chunk of the profiles reading Ubuntu:26.04:LTS, once a Ubuntu chunk has been matched" do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    expect { migrate }.not_to change(EvaluationRun, :count) # nothing matched yet

    debian = debian_host(packages: [ [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ] ])
    ubuntu = debian_host(os: { "id" => "ubuntu", "version_id" => "26.04" },
                         packages: [ [ "linux-image-7.0.0-44-generic", "7.0.0-44.44", "linux-signed" ], [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ] ])
    kernel = osv_record(id: "UBUNTU-CVE-2026-91002", ecosystem: "Ubuntu:26.04:LTS", package: "linux", fixed: "7.0.0-48.48")
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-91001", package: "linux", fixed: "6.12.88-1"), kernel, pro_only)
    allow(SignedSources).to receive(:table).and_return(SignedSources.table.slice("Debian")) # matched before the upgrade
    VulnerabilityMatcher.match!([ debian.id, ubuntu.id ])
    ChunkMatch.where(ecosystem: "Ubuntu:26.04:LTS").update_all(pro_fixed_version: nil, pro_pocket: nil) # stored before the column
    expect(VulnerabilityFinding.with_details.where(host: ubuntu).pluck(:package)).to eq([ "node-postcss" ])
    allow(SignedSources).to receive(:table).and_call_original
    debian_chunks = ChunkEvaluation.where(ecosystem: "Debian:13").pluck(:package_chunk_id, :verdicts_version, :evaluated_at)

    expect { migrate }.to change(EvaluationRun, :count).by(1)
    run = EvaluationRun.last
    expect(run).to have_attributes(kind: "advisories", scope: { "packages" => {}, "all" => [ "Ubuntu:26.04:LTS" ], "reason" => "matching" })
    seen = []
    allow(VulnerabilityMatcher).to receive(:match!).and_wrap_original { |original, ids, **options| seen.concat(ids) && original.call(ids, **options) }
    perform_enqueued_jobs { EvaluationRunJob.perform_now(run.id) }
    expect(run.reload).to have_attributes(state: "finished", host_count: 1)
    expect(seen).to eq([ ubuntu.id ])
    expect(VulnerabilityFinding.with_details.where(host: ubuntu).order(:package).pluck(:package, :source, :fixed_version))
      .to eq([ [ "linux-image-7.0.0-44-generic", "linux", "7.0.0-48.48" ], [ "node-postcss", "node-postcss", nil ] ])
    expect(ChunkMatch.where(ecosystem: "Ubuntu:26.04:LTS", package: "node-postcss").pluck(:pro_fixed_version, :pro_pocket))
      .to eq([ [ "8.5.8+~cs9.3.30-1ubuntu0.1~esm1", "esm-apps" ] ])
    expect(ChunkEvaluation.where(ecosystem: "Debian:13").pluck(:package_chunk_id, :verdicts_version, :evaluated_at)).to eq(debian_chunks)
  end

  it "rolls back without a change" do
    expect { ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:down) } }.not_to change(EvaluationRun, :count)
  end
end
