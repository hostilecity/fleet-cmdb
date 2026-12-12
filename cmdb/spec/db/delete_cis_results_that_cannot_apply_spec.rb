require "rails_helper"
require Rails.root.join("db/migrate/20261208406001_delete_cis_results_that_cannot_apply")

# UB-CIS-SKIP (#406): the migration deletes the rows the evaluator used to store for rules that cannot apply to the
# host's os, in batches that lock their hosts (skipping a busy one), for a few seconds at container start, and leaves
# the rest to CisStaleResultsPruneJob (CisEvaluation::StaleRows, which rules:prune_stale_results runs too).
RSpec.describe DeleteCisResultsThatCannotApply do
  ubuntu_os = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let(:debian_rule) { define_cis_rules(cis_rule_hash).first }
  let(:ubuntu_rule) { define_cis_rules(cis_rule_hash(key: "ubuntu-2604-ssh-root-login-off", applies_to: [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ])).first }
  let(:any_ubuntu_rule) { define_cis_rules(cis_rule_hash(key: "ubuntu-any", applies_to: [ { "distribution" => "ubuntu" } ])).first }

  def host(os: nil)
    host = enrolled_host.first
    os == :none ? nil : record_inventory(host, **(os ? { os: } : {}))
    record_config(host)
    host
  end

  # A row as the evaluator stored it before UB-CIS-SKIP.
  def store(host, rule, result, reason = "stored before")
    CisResult.create!(host:, cis_rule: rule, cis_rule_version: (rule.current_version if result != "not_evaluated"), result:, reason:, evaluated_at: Time.current, changed_at: Time.current)
  end

  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }

  # The rows a migration or prune run would delete: StaleRows and the migration share the rule, each with its own SQL.
  def stale_count
    ApplicationRecord.connection.select_value("SELECT count(*) FROM cis_results r JOIN host_inventories i ON i.host_id = r.host_id " \
                                              "JOIN cis_rules c ON c.id = r.cis_rule_id JOIN cis_rule_versions v ON v.id = c.current_version_id " \
                                              "WHERE #{described_class::STALE}").to_i
  end

  it "deletes the not_applicable and not_evaluated rows of rules that cannot apply, and nothing else" do
    debian = host
    ubuntu = host(os: ubuntu_os)
    bare = host(os: :none)
    stale = [ store(debian, ubuntu_rule, "not_applicable"), store(ubuntu, debian_rule, "not_evaluated", CisEvaluation::DISABLED) ]
    kept = [
      store(debian, debian_rule, "pass"), store(ubuntu, ubuntu_rule, "fail"), store(ubuntu, any_ubuntu_rule, "not_applicable"), # can apply
      store(debian, any_ubuntu_rule, "fail"), # cannot apply, but a real result: the evaluator removes it with its history row
      store(bare, ubuntu_rule, "not_readable"), store(bare, debian_rule, "not_evaluated") # os unknown
    ]
    expect(stale_count).to eq(2)
    expect(described_class::STALE).to eq(CisEvaluation::StaleRows::STALE) # the copy says what the class says, today
    expect { migrate }.not_to change(CisResultChange, :count)
    expect(CisResult.where(id: stale.map(&:id))).to be_empty
    expect(CisResult.where(id: kept.map(&:id)).count).to eq(kept.size)
  end

  it "keeps the rows of a host whose os id is missing or only white space, as the evaluator does (os unknown)" do
    # A no-break space is blank to Ruby but not to PostgreSQL's [:space:] (found in #424): PRESENT_SQL lists Ruby's.
    [ { "pretty_name" => "Something" }, { "id" => " \t", "version_id" => "26.04" }, { "id" => "\u00a0", "version_id" => "26.04" },
      { "id" => "\u00a0\u2007\u3000\u0085", "version_id" => "26.04" } ].each do |os|
      unknown = host
      unknown.inventory.update_columns(stable: unknown.inventory.stable.merge("os" => os))
      kept = store(unknown, ubuntu_rule, "not_evaluated")
      CisEvaluation::StaleRows.run!(pause: 0)
      migrate
      expect(CisResult.where(id: kept.id)).to exist
      expect(CisEvaluation.stored?(ubuntu_rule.current_version.applies_to, unknown.inventory.reload.stable["os"])).to be(true)
      expect(CisPlatformCounts.by_rule([ ubuntu_rule ]).fetch(ubuntu_rule.id)).not_to include("not_applicable") # counted as it is stored
      kept.delete # with no row, the rules list still counts it as unknown os: waiting, never not applicable
      counts = CisPlatformCounts.by_rule([ ubuntu_rule ]).fetch(ubuntu_rule.id)
      expect(counts.keys).to eq([ "awaiting" ]) # its stored not_evaluated row (a stale one, as it has reported) waits too
      expect(counts).not_to include("not_applicable")
      store(unknown, ubuntu_rule, "not_evaluated")
    end
  end

  it "matches the evaluator's applies_to: a host with no version_id matches only an every-release entry" do
    host = host(os: { "id" => "ubuntu", "pretty_name" => "Ubuntu" })
    gone = store(host, ubuntu_rule, "not_applicable")
    kept = store(host, any_ubuntu_rule, "not_applicable")
    CisEvaluation::StaleRows.run!(pause: 0)
    expect(CisResult.where(id: [ gone.id, kept.id ]).pluck(:id)).to eq([ kept.id ])
    expect(CisEvaluation.stored?(ubuntu_rule.current_version.applies_to, host.inventory.stable["os"])).to be(false)
    expect(CisEvaluation.stored?(any_ubuntu_rule.current_version.applies_to, host.inventory.stable["os"])).to be(true)
  end

  it "runs in batches of hosts, each locking its hosts FOR UPDATE SKIP LOCKED in id order, and stops at its deadline" do
    stub_const("CisEvaluation::StaleRows::BATCH_HOSTS", 2)
    hosts = Array.new(5) { host }
    hosts.each { |h| store(h, ubuntu_rule, "not_applicable") }
    statements = []
    subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| statements << payload[:sql] }
    ticks = [ 0, 10 ].each
    result = CisEvaluation::StaleRows.run!(deadline: 5, clock: -> { ticks.next }, pause: 0)
    ActiveSupport::Notifications.unsubscribe(subscriber)
    expect(result).to have_attributes(deleted: 4, batches: 2, skipped: 0, last_host_id: hosts[3].id, done: false)
    expect(statements.grep(/FOR UPDATE SKIP LOCKED/).size).to eq(2)
    expect(statements.grep(/FOR UPDATE SKIP LOCKED/)).to all(include("ORDER BY id"))
    expect(CisEvaluation::StaleRows.run!(after: result.last_host_id, pause: 0)).to have_attributes(deleted: 1, done: true)
  end

  it "stops after its few seconds and leaves the rest to CisStaleResultsPruneJob, which carries on until every host is done" do
    stub_const("#{described_class}::BATCH_HOSTS", 1)
    stub_const("#{described_class}::INLINE_SECONDS", -1) # one batch, then the deadline has passed
    hosts = Array.new(3) { host }
    hosts.each { |h| store(h, ubuntu_rule, "not_applicable") }
    expect { migrate }.to have_enqueued_job(CisStaleResultsPruneJob).with(after: hosts.first.id)
    expect(stale_count).to eq(2)
    stub_const("CisEvaluation::StaleRows::PAUSE", 0)
    stub_const("CisStaleResultsPruneJob::TIME_LIMIT", -1.second) # one batch a run
    stub_const("CisEvaluation::StaleRows::BATCH_HOSTS", 1)
    expect { CisStaleResultsPruneJob.perform_now(after: hosts.first.id) }.to have_enqueued_job(CisStaleResultsPruneJob).with(after: hosts.second.id)
    expect(stale_count).to eq(1)
    stub_const("CisStaleResultsPruneJob::TIME_LIMIT", 10.minutes)
    expect { CisStaleResultsPruneJob.perform_now(after: hosts.second.id) }.not_to have_enqueued_job(CisStaleResultsPruneJob)
    expect(stale_count).to eq(0)
  end

  it "runs one CisStaleResultsPruneJob at a time, for longer than a run lasts" do
    expect(CisStaleResultsPruneJob.concurrency_limit).to eq(1)
    expect(CisStaleResultsPruneJob.concurrency_duration).to be > CisStaleResultsPruneJob::TIME_LIMIT
  end

  it "says so when it cannot enqueue the job, naming the rake task" do
    stub_const("#{described_class}::BATCH_HOSTS", 1)
    stub_const("#{described_class}::INLINE_SECONDS", -1)
    2.times { store(host, ubuntu_rule, "not_applicable") }
    allow(CisStaleResultsPruneJob).to receive(:perform_later).and_raise(ActiveRecord::ConnectionNotEstablished)
    verbose = ActiveRecord::Migration.verbose
    ActiveRecord::Migration.verbose = true
    expect { described_class.new.migrate(:up) }.to output(/could not enqueue CisStaleResultsPruneJob.*rules:prune_stale_results/m).to_stdout
  ensure
    ActiveRecord::Migration.verbose = verbose
  end

  it "leaves a batch to the job when it waits too long for a lock" do
    store(host, ubuntu_rule, "not_applicable")
    migration = described_class.new
    allow(migration).to receive(:select_values).and_call_original
    allow(migration).to receive(:select_values).with(/FOR UPDATE SKIP LOCKED/).and_raise(ActiveRecord::LockWaitTimeout)
    ActiveRecord::Migration.suppress_messages { migration.migrate(:up) }
    expect(stale_count).to eq(1)
  end

  it "leaves the rest, and says so, when a batch waits too long for a lock" do
    store(host, ubuntu_rule, "not_applicable")
    allow(ScopedLockTimeout).to receive(:within).and_raise(ActiveRecord::LockWaitTimeout)
    expect(CisEvaluation::StaleRows.run!(pause: 0)).to have_attributes(deleted: 0, skipped: 1, done: true)
    expect(stale_count).to eq(1)
  end

  it "pauses between batches" do
    store(host, ubuntu_rule, "not_applicable")
    allow(CisEvaluation::StaleRows).to receive(:sleep)
    CisEvaluation::StaleRows.run!
    expect(CisEvaluation::StaleRows).to have_received(:sleep).with(CisEvaluation::StaleRows::PAUSE)
  end
end
