require "rails_helper"
require Rails.root.join("db/migrate/20261214384002_rematch_ubuntu_kernels")

# The upgrade of UB-KERNEL (#384): Ubuntu hosts matched before the Ubuntu applicability family existed are matched
# again in the background, so their kernel packages get I1, I2, K1 and K2 and their evaluations kernel_not_matched. No
# Debian chunk or host is touched.
RSpec.describe RematchUbuntuKernels do
  include ActiveJob::TestHelper

  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }
  def rules(host) = VulnerabilityFinding.active.where(host:).order(:package).pluck(:package, :bucket_rule).map { |package, id| [ package, VulnerabilityTriage.rule_for(id) ] }

  it "queues one re-match of the profiles reading Ubuntu:26.04:LTS, once a Ubuntu chunk has been matched" do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    expect { migrate }.not_to change(EvaluationRun, :count) # nothing matched yet

    debian = debian_host(packages: [ [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ], [ "linux-libc-dev", "6.12.48-1", "linux" ] ])
    record_inventory(debian, kernel_version: "6.12.48+deb13-amd64")
    ubuntu = debian_host(os: { "id" => "ubuntu", "version_id" => "26.04" },
                         packages: [ [ "linux-image-7.0.0-44-generic", "7.0.0-44.44", "linux-signed" ], [ "linux-modules-7.0.0-44-generic", "7.0.0-44.44", "linux" ],
                                     [ "linux-libc-dev", "7.0.0-44.44", "linux" ] ])
    record_inventory(ubuntu, os: { "id" => "ubuntu", "version_id" => "26.04" }, kernel_version: "7.0.0-44-generic")
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-84101", package: "linux", fixed: "6.12.57-1"),
                      osv_record(id: "UBUNTU-CVE-2026-84102", ecosystem: "Ubuntu:26.04:LTS", package: "linux", fixed: "7.0.0-48.48"))
    allow(VulnerabilityTriage::Applicability).to receive(:for).and_wrap_original { |original, ecosystem| original.call(ecosystem) unless ecosystem.to_s.start_with?("Ubuntu") }
    VulnerabilityMatcher.match!([ debian.id, ubuntu.id ]) # as before the upgrade
    HostVulnerabilityEvaluation.update_all(kernel_not_matched: nil)
    expect(rules(ubuntu)).to eq([ [ "linux-image-7.0.0-44-generic", "F1" ], [ "linux-libc-dev", "F1" ], [ "linux-modules-7.0.0-44-generic", "F1" ] ])
    allow(VulnerabilityTriage::Applicability).to receive(:for).and_call_original
    debian_rows = [ rules(debian), ChunkEvaluation.where(ecosystem: "Debian:13").pluck(:package_chunk_id, :verdicts_version, :evaluated_at) ]

    expect { migrate }.to change(EvaluationRun, :count).by(1)
    run = EvaluationRun.last
    expect(run).to have_attributes(kind: "advisories", scope: { "packages" => {}, "all" => [ "Ubuntu:26.04:LTS" ], "reason" => "matching" })
    perform_enqueued_jobs { EvaluationRunJob.perform_now(run.id) }
    expect(run.reload).to have_attributes(state: "finished", host_count: 1)
    expect(rules(ubuntu)).to eq([ [ "linux-image-7.0.0-44-generic", "K2" ], [ "linux-libc-dev", "I2" ], [ "linux-modules-7.0.0-44-generic", "K2" ] ])
    expect(HostVulnerabilityEvaluation.where(host_id: [ debian.id, ubuntu.id ]).order(:host_id).pluck(:kernel_not_matched)).to eq([ nil, false ])
    expect([ rules(debian), ChunkEvaluation.where(ecosystem: "Debian:13").pluck(:package_chunk_id, :verdicts_version, :evaluated_at) ]).to eq(debian_rows)
  end

  it "rolls back without a change" do
    expect { ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:down) } }.not_to change(EvaluationRun, :count)
  end
end
