require "rails_helper"
require Rails.root.join("db/migrate/20261221465001_rematch_debian_kernel_tools")

# The upgrade of #465: Debian's bpftool and usbip, matched before at their own versions, are matched again at linux's. Only
# the hosts holding them are; no Ubuntu chunk or host is touched.
RSpec.describe RematchDebianKernelTools do
  include ActiveJob::TestHelper

  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }

  def findings(host)
    VulnerabilityFinding.with_details.where(host:).order(:package).pluck(:package, :state, :resolution)
  end

  it "reopens bpftool's finding wrongly resolved as fixed and resolves usbip's, re-matching only the hosts holding them" do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    expect { migrate }.not_to change(EvaluationRun, :count) # nothing matched yet

    image = [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ]
    tools = debian_host(packages: [ image, [ "bpftool", "7.5.0+6.12.48-1", "linux" ] ])
    fixed = debian_host(packages: [ [ "usbip", "2.0+6.12.88-1", "linux" ] ])
    plain = debian_host(packages: [ image ])
    ubuntu = debian_host(os: { "id" => "ubuntu", "version_id" => "26.04" }, packages: [ [ "bpftool", "7.7.0+7.0.0-44.44", "linux" ] ])
    hosts = [ tools, fixed, plain, ubuntu ]
    ubuntu_advisory = osv_record(id: "UBUNTU-CVE-2026-93002", ecosystem: "Ubuntu:26.04:LTS", package: "linux", fixed: "7.0.0-48.48")
    table = SignedSources.table
    before = table.merge("Debian" => table["Debian"].except("linux")) # matched before the upgrade
    allow(SignedSources).to receive(:table).and_return(before)
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-93001", package: "linux", fixed: nil, modified: "2026-11-01T00:00:00Z"), ubuntu_advisory)
    VulnerabilityMatcher.match!(hosts.map(&:id))
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-93001", package: "linux", fixed: "6.12.88-1", modified: "2026-11-02T00:00:00Z"))
    VulnerabilityMatcher.match!(hosts.map(&:id))
    expect(findings(tools)).to eq([ [ "bpftool", "resolved", "fixed" ], [ image[0], "open", nil ] ]) # the bug: nothing changed on the host
    expect(findings(fixed)).to eq([ [ "usbip", "open", nil ] ]) # and its opposite: the fix is installed
    allow(SignedSources).to receive(:table).and_return(table)
    others = -> { [ findings(plain), findings(ubuntu), ChunkEvaluation.where(ecosystem: "Ubuntu:26.04:LTS").pluck(:package_chunk_id, :verdicts_version, :evaluated_at) ] }
    untouched = others.call
    EvaluationRun.delete_all # the imports' own runs have finished: an unfinished one would hand this run its lower bound

    expect { migrate }.to change(EvaluationRun, :count).by(1)
    run = EvaluationRun.last
    expect(run).to have_attributes(kind: "advisories", scope: { "packages" => { "Debian:13" => [ "linux" ] }, "reason" => "matching", "changed_after" => an_instance_of(Integer) })
    seen = []
    allow(VulnerabilityMatcher).to receive(:match!).and_wrap_original { |original, ids, **options| seen.concat(ids) && original.call(ids, **options) }
    perform_enqueued_jobs { EvaluationRunJob.perform_now(run.id) }
    expect(run.reload).to have_attributes(state: "finished", host_count: 2)
    expect(seen).to contain_exactly(tools.id, fixed.id)
    expect(findings(tools)).to eq([ [ "bpftool", "reopened", nil ], [ image[0], "open", nil ] ])
    expect(findings(fixed)).to eq([ [ "usbip", "resolved", "fixed" ] ])
    expect(others.call).to eq(untouched)
  end

  it "rolls back without a change" do
    expect { ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:down) } }.not_to change(EvaluationRun, :count)
  end
end
