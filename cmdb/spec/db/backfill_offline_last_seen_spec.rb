require "rails_helper"
require Rails.root.join("db/migrate/20261204343002_backfill_offline_last_seen")

# The backfill of offline_last_seen_at for hosts already offline when the column was added (#343; review of #345, S3):
# in batches, each locking its host rows before it reads host_liveness and writes the summaries.
RSpec.describe BackfillOfflineLastSeen do
  let(:now) { Time.current }

  def silent_host(name, ago)
    host = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan").first
    travel_to(now - ago) { record_heartbeat(host) }
    host
  end

  def copied(host) = HostComplianceSummary.find(host.id).offline_last_seen_at
  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }

  let!(:offline) { Array.new(3) { |i| silent_host("Offline #{i}", (8 + i).days) } }
  let!(:online) { silent_host("Online", 0.seconds) }

  before do
    Liveness.evaluate!(now:)
    HostComplianceSummary.update_all(offline_last_seen_at: nil) # as 20261204343001 leaves every row
  end

  it "copies the last heartbeat of each offline host, in batches, and leaves the others NULL" do
    stub_const("#{described_class}::BATCH_SIZE", 2)
    migrate
    expect(offline.map { |host| copied(host) }).to eq(offline.map { |host| host.reload.last_seen_at })
    expect(copied(online)).to be_nil
    expect(HostComplianceSummary.drift).to be_empty
    expect(LikelyTerminated.count(cutoff: LikelyTerminated.cutoff(now:))).to eq(3)
  end

  it "locks each batch's host rows FOR NO KEY UPDATE before it reads their status and writes their summaries" do
    stub_const("#{described_class}::BATCH_SIZE", 2)
    statements = []
    subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| statements << payload[:sql] }
    migrate
    ActiveSupport::Notifications.unsubscribe(subscriber)
    work = statements.grep(/FOR NO KEY UPDATE|UPDATE host_compliance_summaries s SET offline_last_seen_at/)
    expect(work.size).to eq(4) # two batches: lock, then copy
    expect(work.each_slice(2).map { |lock, copy| [ lock.include?("FROM hosts") && lock.include?("ORDER BY id FOR NO KEY UPDATE"), copy.start_with?("UPDATE") ] })
      .to eq([ [ true, true ], [ true, true ] ])
  end

  it "rolls back without changing anything, as 20261204343001's rollback drops the column" do
    migrate
    expect { ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:down) } }.not_to(change { offline.map { |host| copied(host) } })
  end
end
