require "rails_helper"

# Every two-number advisory lock namespace belongs to one lock family (#359; ADR 0031 lists them). The two-number
# locks are collected from the app's source (spec/support/advisory_lock_namespaces.rb): literal keys, and the
# constants that name a namespace, in pg_*advisory*lock calls and in SessionLock.hold's keys. The one-number locks are
# a keyspace of their own and cannot meet them.
RSpec.describe "Advisory lock namespaces" do
  # namespace => the family that takes it. A new two-number lock goes here and in ADR 0031's list.
  EXPECTED_LOCK_FAMILIES = {
    196 => "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE", # chunk locks, (196, hashtext), also VulnerabilityTriage::Base
    259 => "VulnerabilityMatcher::Chunks::SIGNALS_LOCK",
    263 => "ComplianceKernelRecountJob::LOCK_KEY",
    320 => "Retention::RemovedFindings::LOCK_KEY",
    1961 => "PackageStoreBackfill::LOCK_KEY",
    3471 => "OperatorApi::V1::HostsController::LINEAGE_LOCK_NAMESPACE",
    3472 => "OperatorApi::V1::HostsController::HOSTNAME_LOCK_NAMESPACE",
    0x726f6c6c => "Rollouts::PREPARE_LOCK_KEY"
  }.freeze

  let(:scan) { AdvisoryLockNamespaces.app }
  let(:locks) { scan.first }

  it "reads every advisory lock call and SessionLock key in the app" do
    expect(scan.last).to be_empty, "the scan cannot read these locks' keys; teach it their form: #{scan.last.map(&:to_h)}"
  end

  it "gives each two-number namespace to one lock family" do
    shared = AdvisoryLockNamespaces.shared(locks)
    expect(shared).to be_empty, "these namespaces are taken by more than one lock family: #{shared}. Give each family its own (ADR 0031)"
  end

  it "finds the two-number locks ADR 0031 lists, and no others" do
    found = locks.group_by(&:namespace).transform_values { |all| all.map(&:family).uniq.sort.join(", ") }
    expect(found).to eq(EXPECTED_LOCK_FAMILIES), "add a new two-number lock to EXPECTED_LOCK_FAMILIES and ADR 0031's list"
    # The families taken in more than one place are each seen everywhere: the chunk locks in both services, and the
    # backfill's lock in its SessionLock key and its LOCK statement (the specs hold it from another session).
    at = ->(namespace) { locks.select { |lock| lock.namespace == namespace }.map { |lock| lock.at.split(":").first }.uniq.sort }
    expect(at.(196)).to eq([ "app/services/vulnerability_matcher/chunks.rb", "app/services/vulnerability_triage/base.rb" ])
    expect(locks.count { |lock| lock.family == "PackageStoreBackfill::LOCK_KEY" }).to eq(2)
  end

  it "takes the keys the app's code takes" do
    expect(PackageStoreBackfill::LOCK_KEY).to eq("1961, 1")
    expect(PackageStoreBackfill::LOCK).to eq("SELECT pg_try_advisory_lock(1961, 1)")
  end

  describe "the scan" do
    def scan(sources) = AdvisoryLockNamespaces.scan(sources)

    it "fails when two families share a namespace, whatever form each takes" do
      sources = {
        "app/services/chunked.rb" => "x = \"SELECT pg_advisory_xact_lock(\#{VulnerabilityMatcher::Chunks::LOCK_NAMESPACE}, hashtext('a'))\"",
        "app/services/backfill.rb" => "SessionLock.hold(\"196, 3\") { }",
        "app/services/literal.rb" => "c.execute(\"SELECT pg_try_advisory_xact_lock_shared(259, 7)\")",
        "app/services/rollouts.rb" => "SessionLock.hold(ApplicationRecord.sanitize_sql_array([ \"?, ?::int\", PREPARE_LOCK_KEY, id ]), &)"
      }
      locks, unreadable = scan(sources)
      expect(unreadable).to be_empty
      expect(locks.map { |lock| [ lock.namespace, lock.family ] }).to contain_exactly(
        [ 196, "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE" ], [ 196, "literal at app/services/backfill.rb:1" ],
        [ 259, "literal at app/services/literal.rb:1" ], [ 0x726f6c6c, "Rollouts::PREPARE_LOCK_KEY" ]
      )
      expect(AdvisoryLockNamespaces.shared(locks)).to eq(196 => [ "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE", "literal at app/services/backfill.rb:1" ])
    end

    it "would have found the overlap #359 fixed" do
      sources = { "app/services/package_store_backfill.rb" => "LOCK_KEY = \"196, 3\"\nSessionLock.hold(LOCK_KEY) { }",
                  "app/services/vulnerability_matcher/chunks.rb" => "c.execute(\"SELECT pg_advisory_xact_lock(\#{LOCK_NAMESPACE}, hashtext(k))\")" }
      stub_const("PackageStoreBackfill::LOCK_KEY", "196, 3")
      expect(AdvisoryLockNamespaces.shared(scan(sources).first)).to eq(196 => [ "PackageStoreBackfill::LOCK_KEY", "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE" ])
    end

    it "leaves the one-number locks out, and comments" do
      sources = { "app/models/liveness.rb" => "SessionLock.hold(EVALUATION_LOCK_KEY.to_s) { }\n# pg_advisory_lock(196, 1) in a comment",
                  "app/services/onboarding/start.rb" => "c.execute(\"SELECT pg_advisory_xact_lock(\#{LOCK_KEY})\")",
                  "app/services/named.rb" => "c.execute(\"SELECT pg_advisory_xact_lock(hashtext(\#{c.quote('a, b')}))\")" }
      expect(scan(sources)).to eq([ [], [] ])
    end

    it "reports a lock whose key it cannot read, rather than skipping it" do
      sources = { "app/services/opaque.rb" => "SessionLock.hold(key) { }\nc.execute(\"SELECT pg_advisory_lock(\#{key_sql})\")\nc.execute(\"SELECT pg_advisory_lock(\#{ns}, 1)\")" }
      locks, unreadable = scan(sources)
      expect(locks).to be_empty
      expect(unreadable.map(&:at)).to eq([ "app/services/opaque.rb:2", "app/services/opaque.rb:3", "app/services/opaque.rb:1" ])
    end
  end
end
