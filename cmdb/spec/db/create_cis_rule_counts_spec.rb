require "rails_helper"
require Rails.root.join("db/migrate/20261208415001_create_cis_rule_counts")

# UB-CIS-COUNTS (#415): the migration makes the count tables and triggers, then counts the hosts already there in
# batches that lock their hosts, for a few seconds at container start, and leaves the rest to
# CisRuleCountsBackfillJob. Until every host is counted the readers count from cis_results, so a partial count is never
# shown.
RSpec.describe CreateCisRuleCounts do
  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let(:c) { ApplicationRecord.connection }

  def fleet(count)
    define_cis_rules(cis_rule_hash)
    hosts = Array.new(count) do
      enrolled_host.first.tap do |host|
        record_inventory(host)
        record_config(host)
      end
    end
    CisEvaluation.evaluate!(hosts.map(&:id))
    hosts
  end

  # The install as it was before this migration: no count tables, functions or triggers.
  def before_migration = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:down) }

  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }

  def tally(rows) = rows.to_h { |row| [ row.first(6), row.last ] }

  def exact? = tally(CisRuleCounts.read(CisRule.ids)) == tally(CisPlatformCounts.scan(CisRule.ids))

  it "counts every host there is when there is time, and the readers read the counts" do
    fleet(3)
    before_migration
    migrate
    expect(CisRuleCounts.pending?).to be(false)
    expect(exact?).to be(true)
    expect(c.select_value("SELECT count(*) FROM cis_rule_count_hosts")).to eq(Host.count)
  end

  it "leaves nothing to do on a new install" do
    before_migration
    expect { migrate }.not_to have_enqueued_job(CisRuleCountsBackfillJob)
    expect(CisRuleCounts.pending?).to be(false)
  end

  it "stops after its few seconds, the readers counting from cis_results, and CisRuleCountsBackfillJob carries on" do
    hosts = fleet(3)
    before_migration
    stub_const("#{described_class}::BATCH_HOSTS", 1)
    stub_const("#{described_class}::INLINE_SECONDS", -1) # one batch, then the deadline has passed
    expect { migrate }.to have_enqueued_job(CisRuleCountsBackfillJob).with(after: hosts.first.id)
    expect(CisRuleCounts.read(CisRule.ids)).to be_nil
    expect(CisPlatformCounts.by_rule(CisRule.all.to_a).values.first).to eq("pass" => 3)

    CisEvaluation.evaluate!([ hosts.last.id ], now: 1.minute.from_now) # counted when reached, as it then is
    stub_const("CisRuleCounts::BACKFILL_HOSTS", 1)
    stub_const("CisRuleCountsBackfillJob::TIME_LIMIT", -1.second) # one batch a run
    expect { CisRuleCountsBackfillJob.perform_now(after: hosts.first.id) }.to have_enqueued_job(CisRuleCountsBackfillJob).with(after: hosts.second.id)
    expect(CisRuleCounts.pending?).to be(true)
    stub_const("CisRuleCountsBackfillJob::TIME_LIMIT", 10.minutes)
    expect { CisRuleCountsBackfillJob.perform_now(after: hosts.second.id) }.not_to have_enqueued_job(CisRuleCountsBackfillJob)
    expect(CisRuleCounts.pending?).to be(false)
    expect(exact?).to be(true)
  end

  it "leaves a batch to the job when it waits too long for its hosts' locks, and the job tries again later" do
    fleet(1)
    before_migration
    migration = described_class.new
    allow(migration).to receive(:execute).and_call_original
    allow(migration).to receive(:execute).with(/FOR UPDATE/).and_raise(ActiveRecord::LockWaitTimeout)
    expect { ActiveRecord::Migration.suppress_messages { migration.migrate(:up) } }.to have_enqueued_job(CisRuleCountsBackfillJob).with(after: 0)
    expect(CisRuleCounts.pending?).to be(true)

    allow(CisRuleCounts).to receive(:backfill!).and_return(CisRuleCounts::Backfill.new(hosts: 0, batches: 0, last_host_id: 0, done: false))
    expect { CisRuleCountsBackfillJob.perform_now(after: 0) }.to have_enqueued_job(CisRuleCountsBackfillJob).with(after: 0).at(be_within(5.seconds).of(CisRuleCountsBackfillJob::WAIT.from_now))
  end

  it "says so when it cannot enqueue the job, naming the rake task" do
    fleet(2)
    before_migration
    stub_const("#{described_class}::BATCH_HOSTS", 1)
    stub_const("#{described_class}::INLINE_SECONDS", -1)
    allow(CisRuleCountsBackfillJob).to receive(:perform_later).and_raise(ActiveRecord::ConnectionNotEstablished)
    verbose = ActiveRecord::Migration.verbose
    ActiveRecord::Migration.verbose = true
    expect { described_class.new.migrate(:up) }.to output(/could not enqueue CisRuleCountsBackfillJob.*rules:backfill_counts/m).to_stdout
  ensure
    ActiveRecord::Migration.verbose = verbose
  end

  it "runs one CisRuleCountsBackfillJob at a time, for longer than a run lasts; the fold job runs every minute on the realtime queue" do
    expect(CisRuleCountsBackfillJob.concurrency_limit).to eq(1)
    expect(CisRuleCountsBackfillJob.concurrency_duration).to be > CisRuleCountsBackfillJob::TIME_LIMIT
    expect(CisRuleCountsFoldJob.new.queue_name).to eq("realtime")
    expect(CisRuleCountsFoldJob::TIME_LIMIT).to eq(2.seconds) # the realtime worker has one thread (review of #424)
    expect(CisRuleCountsReconcileJob.new.queue_name).to eq("evaluation")
    expect(CisRuleCountsReconcileJob.concurrency_limit).to eq(1)
  end

  it "reconciles in the daily job, and leaves it to the next day when a rebuild holds the counts" do
    fleet(1)
    c.execute("UPDATE cis_rule_count_hosts SET reported = false")
    allow(Rails.error).to receive(:report)
    expect(CisRuleCountsReconcileJob.perform_now).to have_attributes(synced: 1, skipped: false)
    expect(exact?).to be(true)
    c.execute("INSERT INTO cis_rule_count_backfills (after_host_id, started_at) VALUES (0, now())")
    expect(CisRuleCountsReconcileJob.perform_now).to have_attributes(skipped: true)
    allow(CisRuleCounts).to receive(:reconcile!).and_raise(ActiveRecord::LockWaitTimeout)
    expect(CisRuleCountsReconcileJob.perform_now).to be_nil
  end

  it "folds in the fold job, and leaves the work to the next minute when another fold holds the lock" do
    fleet(1)
    expect(CisRuleCountsFoldJob.perform_now).to be_positive
    allow(CisRuleCounts).to receive(:fold!).and_raise(ActiveRecord::LockWaitTimeout)
    expect(CisRuleCountsFoldJob.perform_now).to eq(0)
  end
end
