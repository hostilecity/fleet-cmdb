require "rails_helper"

# UB-CIS-COUNTS (#415, ADR 0037): the per-rule fleet counts the triggers keep give exactly what counting cis_results
# gives (CisPlatformCounts.scan, the reader before #415 and the oracle here), in every state UB-CIS-SKIP's specs cover:
# before a rule's run, mid-run, a failed run, applies_to widened and narrowed, an os change, an unknown os, a host no
# rule applies to, a host that reported but was not evaluated again, a rule disabled, retire and a host brought back,
# the stale-row prune, and random fleets. Each check compares the kept counts with the deltas not folded yet, then
# folds and compares again, and compares what the rules list and a version page show either way.
RSpec.describe CisRuleCounts do
  ubuntu = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }
  interim = { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" }
  debian_13 = [ { "distribution" => "debian", "versions" => [ "13" ] } ]
  ubuntu_2604 = [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ]

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let(:c) { ApplicationRecord.connection }

  let!(:rules) do
    define_cis_rules(cis_rule_hash(key: "deb"), cis_rule_hash(key: "ubu", applies_to: ubuntu_2604),
                     cis_rule_hash(key: "both", applies_to: debian_13 + ubuntu_2604), cis_rule_hash(key: "any-debian", applies_to: [ { "distribution" => "debian" } ]))
  end

  def host(name, os: nil, facts: nil)
    host = enrolled_host(name:, hostname: "#{name}.example.lan").first
    record_inventory(host, **(os ? { os: } : {})) unless os == :none
    record_config(host, facts) if facts
    host
  end

  def passing = { "sshd.permitrootlogin" => ok_fact("no") }
  def failing = { "sshd.permitrootlogin" => ok_fact("yes") }

  def evaluate(hosts = Host.in_fleet, rule_ids: nil) = CisEvaluation.evaluate!(Array(hosts).map(&:id), rule_ids:)

  def tally(rows) = rows.to_h { |row| [ row.first(6), row.last ] }

  def deltas = c.select_value("SELECT count(*) FROM cis_rule_count_deltas")

  # What the rules list and every version page show: CisPlatformCounts' answers, and the version page's count as it was
  # read before #415 (stored rows naming the version, plus the derived not applicable under the current one).
  def views
    all = CisRule.includes(:current_version, :versions).order(:id).to_a
    {
      by_rule: CisPlatformCounts.by_rule(all),
      versions: all.flat_map { |rule| rule.versions.map { |version| [ version.id, CisPlatformCounts.using_version(rule, version) ] } }
    }
  end

  def scanned_views
    allow(described_class).to receive(:read).and_return(nil)
    views
  ensure
    allow(described_class).to receive(:read).and_call_original
  end

  def version_page_before_415(rule, version)
    used = CisResult.joins(:host).merge(Host.in_fleet).where(cis_rule_version_id: version.id).count
    version.id == rule.current_version_id ? used + CisPlatformCounts.derived_not_applicable(rule) : used
  end

  def check!(state)
    ids = CisRule.ids
    expect(tally(described_class.read(ids))).to eq(tally(CisPlatformCounts.scan(ids))), state
    expect(views).to eq(scanned_views), state
    CisRule.includes(:versions).find_each do |rule|
      rule.versions.each { |version| expect(CisPlatformCounts.using_version(rule, version)).to eq(version_page_before_415(rule, version)), "#{state}: #{rule.key} v#{version.version}" }
    end
    described_class.fold!
    expect(deltas).to eq(0)
    expect(tally(described_class.read(ids))).to eq(tally(CisPlatformCounts.scan(ids))), "#{state}, folded"
    expect(c.select_value("SELECT count(*) FROM cis_rule_fleet_counts WHERE hosts <= 0")).to eq(0)
  end

  def redefine(key, **changes)
    rule = CisRule.find_by!(key:)
    CisRule.transaction { CisRule.define!(CisRules::Definition.new(**rule.current_version.definition.to_h.merge(changes)), actor: Audit::SYSTEM) }
    rule.reload
  end

  def unretire(host)
    c.execute("ALTER TABLE hosts DISABLE TRIGGER hosts_enrollment_state_guard") # retired is terminal in the app (FR-1.1)
    c.execute("UPDATE hosts SET enrollment_state = 'active' WHERE id = #{host.id}")
    c.execute("ALTER TABLE hosts ENABLE TRIGGER hosts_enrollment_state_guard")
  end

  it "matches a count from cis_results through every state UB-CIS-SKIP covers" do
    fleet = {
      pass: host("deb-01", facts: passing), fail: host("deb-02", facts: failing), ubuntu: host("ubu-01", os: ubuntu, facts: passing),
      interim: host("ubu-02", os: interim, facts: {}), bare: host("bare-01", os: :none, facts: {}), silent: host("deb-03"),
      blank: host("blank-01", os: { "id" => " \t", "version_id" => "13" }, facts: passing)
    }
    check!("enrolled and reported, nothing evaluated")

    evaluate(fleet.values_at(:pass, :ubuntu))
    check!("mid-run")

    allow(CisResultChange).to receive(:insert_all!).and_raise(ActiveRecord::StatementInvalid, "the run fails")
    expect { CisResult.transaction(requires_new: true) { evaluate(fleet.values_at(:fail, :interim)) } }.to raise_error(ActiveRecord::StatementInvalid)
    allow(CisResultChange).to receive(:insert_all!).and_call_original
    check!("a failed run")

    evaluate
    check!("every host evaluated")

    fresh = define_cis_rules(cis_rule_hash(key: "new")).first
    check!("a new rule before its run")
    evaluate(fleet[:pass], rule_ids: [ fresh.id ])
    check!("a new rule mid-run")

    redefine("deb", applies_to: debian_13 + ubuntu_2604)
    check!("applies_to widened, before its run")
    evaluate
    check!("applies_to widened, evaluated")
    redefine("deb", applies_to: debian_13)
    check!("applies_to narrowed, before its run")
    evaluate
    check!("applies_to narrowed, evaluated")

    CisRule.transaction { CisRule.find_by!(key: "both").disable!(actor: Audit::SYSTEM) }
    check!("a rule disabled, before its run")
    evaluate
    check!("a rule disabled, evaluated")

    record_inventory(fleet[:fail], os: ubuntu)
    check!("an os change, not evaluated again")
    evaluate(fleet[:fail])
    check!("an os change, evaluated")
    record_inventory(fleet[:interim], os: { "pretty_name" => "Something" })
    check!("an os that became unknown")

    early = host("deb-04")
    evaluate(early)
    record_config(early, passing)
    check!("evaluated before its first config report, then reported")
    record_config(early, failing)
    check!("a second config report")

    Host.find(fleet[:pass].id).retire!(actor: Audit::SYSTEM)
    check!("a host retired")
    CisResult.where(host: fleet[:pass]).update_all(result: "fail") # written while retired (the evaluator skips it; SQL need not)
    check!("a retired host's results changed")
    unretire(fleet[:pass])
    check!("a host brought back")

    allow(CisEvaluation).to receive(:stored?).and_return(true) # the evaluator before UB-CIS-SKIP: a row for every rule
    evaluate
    allow(CisEvaluation).to receive(:stored?).and_call_original
    check!("the old evaluator's rows")
    CisEvaluation::StaleRows.run!(pause: 0)
    check!("the stale rows pruned")

    c.execute("DELETE FROM host_inventories WHERE host_id = #{fleet[:ubuntu].id}")
    c.execute("DELETE FROM host_configs WHERE host_id = #{fleet[:blank].id}")
    check!("an inventory and a config report deleted")
  end

  [ 11, 22, 33 ].each do |seed|
    it "matches a count from cis_results on a random fleet (seed #{seed})" do
      random = Random.new(seed)
      oses = [ nil, ubuntu, interim, :none, { "id" => "debian", "version_id" => "12" } ]
      hosts = Array.new(6) { |i| host("r-#{i}", os: oses.sample(random:), facts: [ passing, failing, nil ].sample(random:)) }
      steps = {
        evaluate_some: -> { evaluate(hosts.sample(3, random:).reject(&:retired?)) },
        evaluate_all: -> { evaluate },
        os_change: -> { (h = hosts.sample(random:)).retired? || record_inventory(h, os: oses.compact.reject { |os| os == :none }.sample(random:)) },
        report: -> { (h = hosts.sample(random:)).retired? || record_config(h, [ passing, failing ].sample(random:)) },
        retire: -> { (h = hosts.sample(random:)).reload.retired? ? unretire(h) : h.retire!(actor: Audit::SYSTEM) },
        new_rule: -> { define_cis_rules(cis_rule_hash(key: "rule-#{random.rand(1000)}", applies_to: [ debian_13, ubuntu_2604, debian_13 + ubuntu_2604 ].sample(random:))) },
        edit_rule: -> { redefine(rules.sample(random:).key, applies_to: [ debian_13, ubuntu_2604, debian_13 + ubuntu_2604 ].sample(random:)) },
        fold: -> { described_class.fold!(batch: 3) }
      }
      12.times do |i|
        name, step = steps.to_a.sample(random:)
        step.call
        hosts.each(&:reload)
        check!("seed #{seed}, step #{i}: #{name}")
      end
    end
  end

  describe "the triggers" do
    let!(:debian) { host("deb-01", facts: passing) }

    before do
      evaluate
      described_class.fold!
    end

    it "append nothing for a re-evaluation that changes no result, or a config report after the first" do
      travel(1.minute) { evaluate }
      record_config(debian, passing.merge("other.fact" => ok_fact("x")))
      expect(deltas).to eq(0)
      expect(CisResult.where(host: debian).pluck(:evaluated_at).uniq.size).to eq(1) # rewritten, with the same keys
    end

    it "sum each statement's rows per key: one evaluation of many hosts appends one row a key" do
      more = Array.new(3) { |i| host("deb-1#{i}", facts: passing) }
      evaluate(more)
      expect(c.select_rows("SELECT cis_rule_id, result, hosts FROM cis_rule_count_deltas WHERE cis_rule_id IS NOT NULL ORDER BY 1")).to all(satisfy { |row| row.last == 3 })
    end

    it "refuse TRUNCATE on the tables the counts are built from or kept in" do
      %w[host_configs cis_rule_count_hosts cis_rule_count_deltas cis_rule_fleet_counts].each do |table|
        expect { CisResult.transaction(requires_new: true) { c.execute("TRUNCATE #{table} CASCADE") } }.to raise_error(ActiveRecord::StatementInvalid, /not truncated.*rules:rebuild_counts/), table
      end
    end

    it "leave out a host the backfill has not reached, and count it as it is once it does" do
      c.execute("DELETE FROM cis_rule_count_hosts WHERE host_id = #{debian.id}") # as before the backfill
      c.execute("DELETE FROM cis_rule_fleet_counts")
      c.execute("INSERT INTO cis_rule_count_backfills (after_host_id, started_at) VALUES (0, now())")
      record_config(debian, failing)
      evaluate
      expect(deltas).to eq(0)
      expect(described_class.read(CisRule.ids)).to be_nil # the readers count from cis_results meanwhile
      expect(described_class.backfill!).to have_attributes(hosts: 1, batches: 1, done: true)
      expect(tally(described_class.read(CisRule.ids))).to eq(tally(CisPlatformCounts.scan(CisRule.ids)))
    end
  end

  describe ".read" do
    let!(:debian) { host("deb-01", facts: passing) }

    before { evaluate }

    it "is one statement, the folded counts plus the deltas not folded yet" do
      statements = []
      ids = CisRule.ids
      subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| statements << payload[:sql] unless payload[:name].in?(%w[SCHEMA TRANSACTION]) }
      described_class.read(ids)
      ActiveSupport::Notifications.unsubscribe(subscriber)
      expect(statements.size).to eq(1)
      expect(statements.first).to include("cis_rule_fleet_counts", "cis_rule_count_deltas", "cis_rule_count_backfills")
    end

    it "gives nil while the backfill is pending, and the readers count from cis_results" do
      c.execute("INSERT INTO cis_rule_count_backfills (after_host_id, started_at) VALUES (0, now())")
      expect(described_class.read(CisRule.ids)).to be_nil
      expect(described_class.pending?).to be(true)
      expect(CisPlatformCounts.by_rule(rules).fetch(rules.first.id)).to eq("pass" => 1)
    end

    it "gives nil for a count below zero, reports it, and the readers count from cis_results" do
      c.execute("INSERT INTO cis_rule_count_deltas (cis_rule_id, cis_rule_version_id, os_id, os_version, reported, result, hosts) " \
                "VALUES (#{rules.first.id}, #{rules.first.current_version_id}, 'debian', '13', true, 'fail', -1)")
      allow(Rails.error).to receive(:report)
      expect(described_class.read(CisRule.ids)).to be_nil
      expect(described_class.read(CisRule.ids)).to be_nil # every page view finds it again, but it is reported once
      expect(Rails.error).to have_received(:report).with(an_instance_of(described_class::Drift), handled: true, source: "cis_rule_counts").once
      later = described_class.send(:clock) + described_class::DRIFT_REPORT_SECONDS + 1
      allow(described_class).to receive(:clock).and_return(later)
      described_class.read(CisRule.ids)
      allow(described_class).to receive(:clock).and_call_original
      expect(Rails.error).to have_received(:report).twice
      expect(CisPlatformCounts.by_rule(rules).fetch(rules.first.id)).to eq("pass" => 1)
      expect(described_class.differences).to eq([ rules.first.id, rules.first.current_version_id, "fail", "debian", "13", true ] => [ -1, nil ])
      described_class.rebuild!
      expect(described_class.differences).to eq({})
    end
  end

  describe ".fold!" do
    let!(:debian) { host("deb-01", facts: passing) }

    before { evaluate([ debian, host("deb-02", facts: failing) ]) }

    it "is idempotent: a second fold, or one that fails, adds nothing twice" do
      before = tally(described_class.read(CisRule.ids))
      expect(described_class.fold!).to be_positive
      expect(described_class.fold!).to eq(0)
      evaluate(host("deb-03", facts: passing))
      allow(c).to receive(:execute).and_call_original
      allow(c).to receive(:execute).with("DELETE FROM cis_rule_fleet_counts WHERE hosts = 0").and_raise(ActiveRecord::StatementInvalid, "fails")
      expect { CisResult.transaction(requires_new: true) { described_class.fold! } }.to raise_error(ActiveRecord::StatementInvalid)
      allow(c).to receive(:execute).and_call_original
      expect(deltas).to be_positive # rolled back with the fold
      expect(tally(described_class.read(CisRule.ids))).to eq(tally(CisPlatformCounts.scan(CisRule.ids)))
      expect(before).not_to eq(tally(described_class.read(CisRule.ids)))
    end

    it "folds in batches, oldest first, until none are left or its deadline passes, and drops counts that reach zero" do
      Host.find(debian.id).retire!(actor: Audit::SYSTEM)
      left = deltas
      expect(described_class.fold!(batch: 2, deadline: -1)).to eq(2)
      expect(deltas).to eq(left - 2)
      expect(described_class.fold!(batch: 2)).to eq(left - 2)
      expect(c.select_value("SELECT count(*) FROM cis_rule_fleet_counts WHERE hosts = 0")).to eq(0)
      expect(tally(described_class.read(CisRule.ids))).to eq(tally(CisPlatformCounts.scan(CisRule.ids)))
    end

    it "takes a lock only folds and rebuilds take, with a lock timeout" do
      statements = []
      subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| statements << payload[:sql] }
      described_class.fold!
      ActiveSupport::Notifications.unsubscribe(subscriber)
      expect(statements).to include("SET LOCAL lock_timeout = '2s'", "LOCK TABLE cis_rule_fleet_counts IN SHARE ROW EXCLUSIVE MODE")
    end
  end

  describe ".reconcile!" do
    before do
      host("deb-01", facts: passing)
      host("deb-02", facts: failing)
      host("ubu-01", os: ubuntu, facts: passing)
      evaluate
      described_class.fold!
      allow(Rails.error).to receive(:report)
    end

    def corrected = described_class.reconcile!

    it "heals drift in both directions and a stale host key, in one snapshot, and reports it once (review of #424)" do
      rule = rules.first
      c.execute("UPDATE cis_rule_fleet_counts SET hosts = hosts - 1 WHERE cis_rule_id = #{rule.id} AND result = 'fail'") # a missed +: the fleet looks safer
      c.execute("UPDATE cis_rule_fleet_counts SET hosts = hosts + 2 WHERE cis_rule_id = #{rule.id} AND result = 'pass'") # a doubled +
      c.execute("UPDATE cis_rule_count_hosts SET reported = false WHERE host_id = (SELECT min(id) FROM hosts)") # a key written with triggers off
      expect(described_class.differences).not_to be_empty
      result = corrected
      expect(result.synced).to eq(1)
      expect(result.corrected).not_to be_empty
      expect(described_class.differences).to eq({})
      expect(tally(described_class.read(CisRule.ids))).to eq(tally(CisPlatformCounts.scan(CisRule.ids)))
      described_class.fold!
      expect(tally(described_class.read(CisRule.ids))).to eq(tally(CisPlatformCounts.scan(CisRule.ids)))
      expect(Rails.error).to have_received(:report).with(an_instance_of(described_class::Drift), handled: true, source: "cis_rule_counts").once

      expect(corrected).to have_attributes(synced: 0, corrected: {}, skipped: false) # nothing left to heal, nothing reported
      expect(Rails.error).to have_received(:report).once
    end

    it "heals a count below zero, so the pages read the counts again" do
      c.execute("UPDATE cis_rule_fleet_counts SET hosts = -1 WHERE cis_rule_id = #{rules.first.id} AND result = 'pass'")
      expect(described_class.read(CisRule.ids)).to be_nil
      corrected
      expect(tally(described_class.read(CisRule.ids))).to eq(tally(CisPlatformCounts.scan(CisRule.ids)))
    end

    it "does nothing while a backfill is pending, but enqueues the backfill again in case its job died (review of #424)" do
      c.execute("INSERT INTO cis_rule_count_backfills (after_host_id, started_at) VALUES (0, now())")
      expect { expect(corrected).to have_attributes(skipped: true, synced: 0, busy: 0, corrected: {}) }.to have_enqueued_job(CisRuleCountsBackfillJob)
      expect(deltas).to eq(0)
    end

    it "skips a slice whose hosts stay locked, and leaves those hosts out of the correction until their key is synced (review of #424)" do
      stale = Host.order(:id).first
      c.execute("UPDATE cis_rule_count_hosts SET reported = false WHERE host_id = #{stale.id}") # its key, written with triggers off
      c.execute("UPDATE cis_rule_fleet_counts SET hosts = hosts + 1 WHERE cis_rule_id = #{rules.first.id} AND result = 'pass'") # drift elsewhere
      tries = 0
      allow(ScopedLockTimeout).to receive(:within).and_wrap_original do |original, *args, &block|
        (tries += 1) == 1 ? raise(ActiveRecord::LockWaitTimeout) : original.call(*args, &block)
      end
      expect(corrected).to have_attributes(synced: 0, busy: 1, skipped: false)
      allow(ScopedLockTimeout).to receive(:within).and_call_original
      # Healed but for the busy host: its rows still count under its old key, which a sync then moves exactly once.
      left = described_class.differences
      expect(left).not_to be_empty
      expect(left.keys.map { |key| key.last(3) }.uniq).to contain_exactly([ "debian", "13", true ], [ "debian", "13", false ])
      expect(described_class.read(CisRule.ids)).not_to be_nil # nothing below zero meanwhile
      expect(corrected).to have_attributes(synced: 1, busy: 0)
      expect(described_class.differences).to eq({})
    end

    it "holds the backfill's cursor table SHARE in its snapshot, so a rebuild never interleaves with it" do
      statements = []
      subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| statements << payload[:sql] }
      corrected
      ActiveSupport::Notifications.unsubscribe(subscriber)
      lock = statements.index("LOCK TABLE cis_rule_count_backfills IN SHARE MODE")
      expect(lock).to be < statements.index { |sql| sql.include?("FROM cis_rule_fleet_counts") }
    end
  end

  describe ".rebuild! when the count tables are busy" do
    before do
      host("deb-01", facts: passing)
      evaluate
      allow(described_class).to receive(:sleep)
    end

    it "waits at most the lock timeout a try, and tries again" do
      tries = 0
      allow(ScopedLockTimeout).to receive(:within).and_wrap_original do |original, *args, &block|
        tries += 1
        raise ActiveRecord::LockWaitTimeout if tries <= 2

        original.call(*args, &block)
      end
      expect(described_class.rebuild!).to have_attributes(done: true)
      expect(described_class).to have_received(:sleep).with(described_class::REBUILD_PAUSE).twice
    end

    it "gives up after its tries, changing nothing, and says why" do
      before = tally(described_class.read(CisRule.ids))
      allow(ScopedLockTimeout).to receive(:within).and_raise(ActiveRecord::LockWaitTimeout)
      expect { described_class.rebuild! }.to raise_error(described_class::Busy, /busy for #{described_class::REBUILD_TRIES} tries of 2s \(the daily reconcile, CisRuleCountsReconcileJob at 5:23,/)
      allow(ScopedLockTimeout).to receive(:within).and_call_original
      expect(tally(described_class.read(CisRule.ids))).to eq(before)
    end
  end

  describe ".backfill! and .rebuild!" do
    before do
      Array.new(3) { |i| host("deb-0#{i}", facts: passing) }
      evaluate
    end

    it "count again from cis_results in batches, the readers counting from cis_results until the last" do
      stub_const("#{described_class}::BACKFILL_HOSTS", 2)
      described_class.fold!
      c.execute("DELETE FROM cis_rule_fleet_counts") # drift: counts forgotten
      expect(described_class.differences).not_to be_empty
      allow(described_class).to receive(:backfill!).and_return(nil)
      described_class.rebuild!
      allow(described_class).to receive(:backfill!).and_call_original
      expect(described_class.read(CisRule.ids)).to be_nil
      expect(described_class.differences).to be_nil
      expect(described_class.backfill!(deadline: -1)).to have_attributes(hosts: 2, batches: 1, done: false)
      expect(described_class.read(CisRule.ids)).to be_nil
      expect(described_class.backfill!).to have_attributes(hosts: 1, batches: 1, done: true)
      expect(described_class.differences).to eq({})
      expect(deltas).to eq(0) # the last batch folds
      expect(described_class.backfill!).to have_attributes(hosts: 0, done: true)
    end

    it "never ends early when a rebuild restarts the backfill part-way: no partial count is shown (review of #424)" do
      stub_const("#{described_class}::BACKFILL_HOSTS", 2)
      3.times { |i| host("deb-1#{i}", facts: failing) } # six hosts in all: three pass, three fail
      evaluate
      allow(described_class).to receive(:backfill!).and_return(nil)
      described_class.rebuild! # the upgrade's state: nothing counted, the backfill pending
      allow(described_class).to receive(:backfill!).and_call_original
      ticks = 0
      allow(described_class).to receive(:clock).and_wrap_original do |original|
        ticks += 1
        described_class.rebuild!(deadline: -1) if ticks == 2 # the job has counted hosts 1 to 4; a rebuild runs one batch
        original.call
      end
      described_class.backfill!(deadline: Float::INFINITY) # the job carries on to the end
      allow(described_class).to receive(:clock).and_call_original
      kept = described_class.read(CisRule.ids)
      expect(kept.nil? || tally(kept) == tally(CisPlatformCounts.scan(CisRule.ids))).to be(true), "kept #{kept.inspect}"
      described_class.backfill! while described_class.pending?
      expect(tally(described_class.read(CisRule.ids))).to eq(tally(CisPlatformCounts.scan(CisRule.ids)))
    end

    it "stops at a batch whose hosts stay busy past the lock timeout, leaving it for the next run" do
      described_class.rebuild!(deadline: -1) # one batch of all three; the cursor is left after the last
      c.execute("UPDATE cis_rule_count_backfills SET after_host_id = 0")
      allow(c).to receive(:execute).and_call_original
      allow(c).to receive(:execute).with(/FOR UPDATE/).and_raise(ActiveRecord::LockWaitTimeout)
      expect(described_class.backfill!).to have_attributes(hosts: 0, batches: 0, done: false)
      expect(described_class.pending?).to be(true)
    end
  end
end
