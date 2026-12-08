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

  it "two folds at once add each delta once" do
    setup_fleet
    @hosts.each { |host| fail_result(host) }
    threads = Array.new(2) { Thread.new { ActiveRecord::Base.connection_pool.with_connection { described_class.fold!(batch: 1) } } }
    expect(threads.sum(&:value)).to be_positive
    expect(c.select_value("SELECT count(*) FROM cis_rule_count_deltas")).to eq(0)
    expect(exact?).to be(true)
  end
end
