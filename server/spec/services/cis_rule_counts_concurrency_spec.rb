require "rails_helper"

# UB-CIS-COUNTS (#415): the per-rule fleet counts stay exact when their writers overlap. Runs outside the test
# transaction so each thread commits on its own connection. The writers here take no host row lock (raw writes, as a
# bulk SQL update would), so the counts' own row locks are what keeps them right: a result counted under a host's key
# and that host's move to another key never pass each other, and a fold never waits for, nor takes, a delta that is not
# committed yet.
RSpec.describe CisRuleCounts do
  self.use_transactional_tests = false

  ubuntu = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  after do
    ids = Array(@hosts).map(&:id)
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # hosts and audit are protected
    [ CisResultChange, CisResult, HostConfig, ConfigSnapshot, ConfigReportReceipt, InventorySnapshot, HostInventory, InventoryReportReceipt,
      AgentCredential, EnrollmentToken ].each { |model| model.where(host_id: ids).delete_all }
    CisRule.update_all(current_version_id: nil)
    CisRuleVersion.delete_all
    CisRule.delete_all
    AuditEntry.where(target_type: %w[Host CisRule]).delete_all
    Host.where(id: ids).delete_all
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  # The connection of the thread calling it (a memoized let would hand one thread's connection to another).
  def c = ActiveRecord::Base.connection

  def setup_fleet
    @rule = define_cis_rules(cis_rule_hash(key: "both", applies_to: [ { "distribution" => "debian", "versions" => [ "13" ] }, { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ])).first
    @hosts = Array.new(2) do |i|
      enrolled_host(hostname: "counts-#{i}.example.lan").first.tap do |host|
        record_inventory(host)
        record_config(host, "sshd.permitrootlogin" => ok_fact("no"))
      end
    end
    CisEvaluation.evaluate!(@hosts.map(&:id))
  end

  def tally(rows) = rows.to_h { |row| [ row.first(6), row.last ] }

  def exact? = tally(described_class.read(CisRule.ids)) == tally(CisPlatformCounts.scan(CisRule.ids))

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # Runs the block in a transaction on its own connection, which stays open until release is called.
  def open_transaction(&block)
    started = Concurrent::CountDownLatch.new(1)
    release = Concurrent::CountDownLatch.new(1)
    committed_at = nil
    thread = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do
        ActiveRecord::Base.transaction do
          block.call
          started.count_down
          release.wait(10)
        end
        committed_at = clock
      end
    end
    started.wait(10)
    [ -> { release.count_down }, -> { thread.join && committed_at } ]
  end

  def os_change(host, os) = c.execute("UPDATE host_inventories SET stable = jsonb_set(stable, '{os}', #{c.quote(os.to_json)}::jsonb) WHERE host_id = #{host.id}")

  def fail_result(host) = c.execute("UPDATE cis_results SET result = 'fail' WHERE host_id = #{host.id}")

  it "a fold neither waits for an evaluation nor takes the deltas it has not committed" do
    setup_fleet
    described_class.fold!
    release, join = open_transaction { fail_result(@hosts.first) }
    started = clock
    expect(described_class.fold!).to eq(0) # nothing committed to fold
    expect(clock - started).to be < 1
    expect(exact?).to be(true) # without the open transaction's change, which no one can see yet
    release.call
    join.call
    expect(exact?).to be(true)
    expect(described_class.fold!).to be_positive
    expect(exact?).to be(true)
  end

  it "an os change waits for a transaction counting a result under the host's old key, then moves it" do
    setup_fleet
    release, join = open_transaction { fail_result(@hosts.first) }
    mover = Thread.new { ActiveRecord::Base.connection_pool.with_connection { os_change(@hosts.first, ubuntu) && clock } }
    sleep 0.3
    release.call
    committed_at = join.call
    expect(mover.value).to be > committed_at
    expect(exact?).to be(true)
  end

  it "a result waits for a transaction moving its host to another key, then counts under the new one" do
    setup_fleet
    release, join = open_transaction { os_change(@hosts.first, ubuntu) }
    writer = Thread.new { ActiveRecord::Base.connection_pool.with_connection { fail_result(@hosts.first) && clock } }
    sleep 0.3
    release.call
    committed_at = join.call
    expect(writer.value).to be > committed_at
    expect(exact?).to be(true)
    described_class.fold!
    expect(exact?).to be(true)
  end

  it "the backfill waits for an evaluation holding a host's row, then counts what it committed" do
    setup_fleet
    allow(described_class).to receive(:backfill!).and_return(nil)
    described_class.rebuild! # forgotten, as before the upgrade's backfill
    allow(described_class).to receive(:backfill!).and_call_original
    release, join = open_transaction do
      Host.lock.where(id: @hosts.first.id).to_a # as every writer of results holds it
      fail_result(@hosts.first) # not counted: the host has no key row yet
    end
    backfill = Thread.new { ActiveRecord::Base.connection_pool.with_connection { described_class.backfill! && clock } }
    sleep 0.3
    release.call
    committed_at = join.call
    expect(backfill.value).to be > committed_at
    expect(described_class.pending?).to be(false)
    expect(exact?).to be(true)
  end

  # A result committed by another session between the kept counts' read and the recount's (review of #424).
  def write_between_reads
    allow(CisPlatformCounts).to receive(:scan).and_wrap_original do |original, *args, **options|
      Thread.new { ActiveRecord::Base.connection_pool.with_connection { fail_result(@hosts.first) } }.join
      original.call(*args, **options)
    end
  end

  it "differences reads the kept counts and the recount in one snapshot, so a write between them is no drift" do
    setup_fleet
    write_between_reads
    expect(described_class.differences).to eq({})
    allow(CisPlatformCounts).to receive(:scan).and_call_original
    expect(described_class.differences).to eq({}) # the write, counted by its trigger
  end

  it "the reconcile corrects only real drift, not a write committed during its snapshot" do
    setup_fleet
    c.execute("UPDATE cis_rule_fleet_counts SET hosts = hosts - 1 WHERE result = 'pass'") if described_class.fold!.positive? # an undercount
    write_between_reads
    result = described_class.reconcile!
    allow(CisPlatformCounts).to receive(:scan).and_call_original
    expect(result.corrected.values).to all(satisfy { |kept, recounted| recounted.to_i - kept.to_i == 1 })
    expect(exact?).to be(true)
  end

  it "a rebuild gives up, changing nothing, when the counts stay busy past its tries" do
    setup_fleet
    stub_const("#{described_class}::REBUILD_TRIES", 2)
    stub_const("#{described_class}::REBUILD_PAUSE", 0)
    release, join = open_transaction { fail_result(@hosts.first) } # an evaluation's chunk, holding its hosts' key rows
    started = clock
    expect { described_class.rebuild! }.to raise_error(described_class::Busy)
    expect(clock - started).to be_between(3.5, 8) # two tries of 2 s, never queued for longer
    release.call
    join.call
    expect(described_class.pending?).to be(false)
    expect(exact?).to be(true)
  end

  it "a backfill waiting for a rebuild's lock carries on from the rebuild's new cursor, and never reports done early" do
    setup_fleet
    allow(described_class).to receive(:backfill!).and_return(nil)
    described_class.rebuild! # the backfill pending, nothing counted
    allow(described_class).to receive(:backfill!).and_call_original
    release, join = open_transaction do # a rebuild between its reset and its commit
      c.execute("LOCK TABLE cis_rule_count_backfills, cis_rule_fleet_counts, cis_rule_count_hosts, cis_rule_count_deltas IN EXCLUSIVE MODE")
      c.execute("DELETE FROM cis_rule_count_backfills")
      c.execute("INSERT INTO cis_rule_count_backfills (after_host_id, started_at) VALUES (0, now())")
    end
    backfill = Thread.new { ActiveRecord::Base.connection_pool.with_connection { described_class.backfill! } }
    sleep 0.3
    release.call
    join.call
    result = backfill.value
    expect(result).to have_attributes(done: true, hosts: @hosts.size)
    expect(described_class.pending?).to be(false)
    expect(exact?).to be(true)
  end

  it "the reconcile waits at most the lock timeout for the backfill's cursor table, and the job says why (review of #424)" do
    setup_fleet
    release, join = open_transaction { c.execute("LOCK TABLE cis_rule_count_backfills IN ROW EXCLUSIVE MODE") } # as a backfill batch's UPDATE
    allow(Rails.logger).to receive(:warn).and_call_original
    started = clock
    expect(CisRuleCountsReconcileJob.perform_now).to be_nil
    expect(clock - started).to be < 5
    expect(Rails.logger).to have_received(:warn).with(/cis_rule_count_backfills stayed locked past 2s/)
    release.call
    join.call
    expect(described_class.reconcile!).to have_attributes(skipped: false, corrected: {})
    expect(c.select_value("SELECT current_setting('lock_timeout')")).to eq("0") # the setting stayed in its transaction
  end

  it "two folds at once add each delta once" do
    setup_fleet
    @hosts.each { |host| fail_result(host) }
    threads = Array.new(2) { Thread.new { ActiveRecord::Base.connection_pool.with_connection { described_class.fold!(batch: 1) } } }
    expect(threads.sum(&:value)).to be_positive
    expect(c.select_value("SELECT count(*) FROM cis_rule_count_deltas")).to eq(0)
    expect(exact?).to be(true)
  end
end
