require "rails_helper"
require Rails.root.join("db/migrate/20261208406001_delete_cis_results_that_cannot_apply")

# UB-CIS-SKIP (#406): the migration deletes the rows the evaluator used to store for rules that cannot apply to the
# host's os, with CisEvaluation::StaleRows, in batches that lock their hosts (skipping a busy one), within a time
# limit; rules:prune_stale_results finishes what it left.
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
    expect(CisEvaluation::StaleRows.count).to eq(2)
    expect { migrate }.not_to change(CisResultChange, :count)
    expect(CisResult.where(id: stale.map(&:id))).to be_empty
    expect(CisResult.where(id: kept.map(&:id)).count).to eq(kept.size)
  end

  it "keeps the rows of a host whose inventory names no os id, as the evaluator does (os unknown)" do
    unknown = host
    unknown.inventory.update_columns(stable: unknown.inventory.stable.merge("os" => { "pretty_name" => "Something" }))
    kept = store(unknown, ubuntu_rule, "not_evaluated")
    CisEvaluation::StaleRows.run!(pause: 0)
    expect(CisResult.where(id: kept.id)).to exist
    expect(CisEvaluation.stored?(ubuntu_rule.current_version.applies_to, unknown.inventory.reload.stable["os"])).to be(true)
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
    ticks = [ 0, 0, 10 ].each
    result = CisEvaluation::StaleRows.run!(deadline: 5, clock: -> { ticks.next }, pause: 0)
    ActiveSupport::Notifications.unsubscribe(subscriber)
    expect(result).to have_attributes(deleted: 4, batches: 2, skipped: 0, last_host_id: hosts[3].id, done: false)
    expect(statements.grep(/FOR UPDATE SKIP LOCKED/).size).to eq(2)
    expect(statements.grep(/FOR UPDATE SKIP LOCKED/)).to all(include("ORDER BY id"))
    expect(CisEvaluation::StaleRows.run!(after: result.last_host_id, pause: 0)).to have_attributes(deleted: 1, done: true)
  end

  it "says when it did not finish, leaving the rest for rules:prune_stale_results" do
    store(host, ubuntu_rule, "not_applicable")
    allow(CisEvaluation::StaleRows).to receive(:run!).and_return(CisEvaluation::StaleRows::Result.new(deleted: 0, batches: 1, skipped: 1, last_host_id: 9, done: false))
    verbose = ActiveRecord::Migration.verbose
    ActiveRecord::Migration.verbose = true
    expect { described_class.new.migrate(:up) }.to output(/not finished \(1 busy hosts skipped, stopped after host 9\).*rules:prune_stale_results/m).to_stdout
  ensure
    ActiveRecord::Migration.verbose = verbose
  end

  it "leaves the rest, and says so, when a batch waits too long for a lock" do
    store(host, ubuntu_rule, "not_applicable")
    allow(ScopedLockTimeout).to receive(:within).and_raise(ActiveRecord::LockWaitTimeout)
    expect(CisEvaluation::StaleRows.run!(pause: 0)).to have_attributes(deleted: 0, skipped: 1, done: true)
    expect(CisEvaluation::StaleRows.count).to eq(1)
  end

  it "pauses between batches" do
    store(host, ubuntu_rule, "not_applicable")
    allow(CisEvaluation::StaleRows).to receive(:sleep)
    CisEvaluation::StaleRows.run!
    expect(CisEvaluation::StaleRows).to have_received(:sleep).with(CisEvaluation::StaleRows::PAUSE)
  end
end
