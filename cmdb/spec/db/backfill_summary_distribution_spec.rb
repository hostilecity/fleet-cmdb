require "rails_helper"
require Rails.root.join("db/migrate/20261212392002_backfill_summary_distribution")

# The backfill of the summaries' distribution copies (UB-DASH #392): in batches, through host_compliance_summaries_sync,
# which locks each batch's summary rows in host id order before it reads the inventories. At boot for a few seconds
# only, then in SummaryDistributionBackfillJob (the bounded boot of #412, review of #437).
RSpec.describe BackfillSummaryDistribution do
  include ActiveJob::TestHelper

  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }
  def copies = HostComplianceSummary.order(:host_id).pluck(:distribution, :distribution_name, :os_id, :os_version_id)

  let!(:hosts) do
    [ nil, { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }, { "id" => "debian", "version_id" => "14", "pretty_name" => "Debian 14" } ]
      .map { |os| enrolled_host.first.tap { |host| os ? record_inventory(host, os:) : record_inventory(host) } } + [ enrolled_host.first ]
  end
  let(:copied) do
    [ [ "Debian:13", "Debian 13", "debian", "13" ], [ "Ubuntu:26.04:LTS", "Ubuntu 26.04 LTS", "ubuntu", "26.04" ],
      [ "other", "Debian 14: not in the fleet profile", "debian", "14" ], [ nil, "Not reported", nil, nil ] ]
  end

  # As 20261212392001 leaves every row: the columns' defaults, stored once.
  before { HostComplianceSummary.update_all(distribution: "unsynced", distribution_name: "Not known yet", os_id: nil, os_version_id: nil) }

  it "copies every host's distribution within its few seconds, in batches, each through the sync" do
    stub_const("SummaryDistributionBackfill::BATCH_SIZE", 3)
    statements = []
    subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| statements << payload[:sql] }
    expect { migrate }.not_to have_enqueued_job(SummaryDistributionBackfillJob)
    ActiveSupport::Notifications.unsubscribe(subscriber)
    expect(copies).to eq(copied)
    expect(statements.grep(/SELECT host_compliance_summaries_sync/).size).to eq(2) # two batches
    expect(HostComplianceSummary.drift).to be_empty
  end

  it "leaves the rest to SummaryDistributionBackfillJob once its seconds are up, and the rows not copied say so" do
    stub_const("SummaryDistributionBackfill::BATCH_SIZE", 1)
    stub_const("#{described_class}::INLINE_SECONDS", 0)
    expect { migrate }.to have_enqueued_job(SummaryDistributionBackfillJob).with(after: hosts.first.id)
    expect(copies.first).to eq(copied.first)
    expect(copies.drop(1).map(&:first)).to all(eq("unsynced"))
    expect(FleetDistributions.name_for("unsynced")).to eq("Not known yet")
    expect(FleetList.tallies(by_distribution: true).distributions).to include("unsynced" => 3)
    perform_enqueued_jobs { SummaryDistributionBackfillJob.perform_now(after: hosts.first.id) }
    expect(copies).to eq(copied)
  end

  it "re-enqueues the job after the last host it reached when its time is up" do
    stub_const("SummaryDistributionBackfill::BATCH_SIZE", 2)
    stub_const("SummaryDistributionBackfillJob::TIME_LIMIT", -1.second)
    expect { SummaryDistributionBackfillJob.perform_now }.to have_enqueued_job(SummaryDistributionBackfillJob).with(after: hosts.second.id)
  end

  it "recounts a host it finds outside the fleet profile that still reads as evaluated" do
    host = hosts.third
    package_set!(host)
    vulns_evaluated!(host)
    HostComplianceSummary.where(host_id: host.id).update_all(distribution: "unsynced", vuln_evaluated: true)
    migrate
    expect(HostComplianceSummary.find(host.id)).to have_attributes(distribution: "other", vuln_evaluated: false)
  end

  # Verification review of #437 (nit): a row not copied yet keeps no tier from before its host left the fleet profile.
  # Those rows go first, even with no time left for the copy in id order, and a host whose re-enrollment is pending
  # (no distribution in its summary) is recounted from its inventory too.
  it "copies and recounts first the hosts outside the fleet profile that still read as evaluated, a pending one too" do
    stub_const("SummaryDistributionBackfill::BATCH_SIZE", 2)
    stub_const("#{described_class}::INLINE_SECONDS", 0)
    pending = enrolled_host.first.tap { |host| record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" }) }
    Host.transaction { pending.lock!.supersede_enrollment_paths!(actor: Audit::SYSTEM) }
    [ hosts.third, pending ].each do |host|
      package_set!(host)
      vulns_evaluated!(host)
      findings!(host, "high", rule: "F1")
    end
    HostComplianceSummary.where(host_id: [ hosts.third.id, pending.id ]).update_all(distribution: "unsynced", vuln_evaluated: true, exposure_tier: 2, exposure_points: 10)
    expect { migrate }.to have_enqueued_job(SummaryDistributionBackfillJob).with(after: hosts.second.id) # one batch of each
    expect(HostComplianceSummary.find(hosts.third.id).attributes.values_at("distribution", "vuln_evaluated", "exposure_tier")).to eq([ "other", false, nil ])
    expect(HostComplianceSummary.find(pending.id).attributes.values_at("distribution", "vuln_evaluated", "exposure_tier")).to eq([ nil, false, nil ])
    expect(HostComplianceSummary.find(hosts.fourth.id).distribution).to eq("unsynced") # left for the job
  end

  # Verification review of #437 (should-fix 3): a lost run is started again by the daily task.
  it "is started again by the daily task, which ends after one probe once no row is left" do
    recurring = YAML.load_file(Rails.root.join("config/recurring.yml"))
    expect(%w[development production].map { |env| recurring.dig(env, "summary_distribution_backfill", "class") }).to all(eq("SummaryDistributionBackfillJob"))
    expect { SummaryDistributionBackfillJob.perform_now }.not_to have_enqueued_job(SummaryDistributionBackfillJob)
    expect(copies).to eq(copied)
    statements = []
    subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| statements << payload[:sql] }
    expect(SummaryDistributionBackfillJob.perform_now).to be_nil
    ActiveSupport::Notifications.unsubscribe(subscriber)
    expect(statements.size).to eq(1)
  end

  it "says so when the job cannot be enqueued" do
    stub_const("#{described_class}::INLINE_SECONDS", 0)
    stub_const("SummaryDistributionBackfill::BATCH_SIZE", 1)
    allow(SummaryDistributionBackfillJob).to receive(:perform_later).and_raise(ActiveJob::EnqueueError)
    migration = described_class.new
    allow(migration).to receive(:say)
    migration.migrate(:up)
    expect(migration).to have_received(:say).with(/could not enqueue SummaryDistributionBackfillJob .*run bin\/rails compliance_summaries:rebuild/, true)
  end

  it "rolls back without changing anything, as 20261212392001's rollback drops the columns" do
    migrate
    expect { ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:down) } }.not_to(change { copies })
  end
end
