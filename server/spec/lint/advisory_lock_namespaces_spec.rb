require "rails_helper"

# Every two-number advisory lock namespace belongs to one lock family (#359; ADR 0031 lists them). The two-number
# locks are collected from the repository's source (spec/support/advisory_lock_namespaces.rb): literal keys, and the
# constants that name a namespace, in pg_*advisory*lock calls and in SessionLock.hold's keys. The one-number locks are
# a keyspace of their own and cannot meet them.
RSpec.describe "Advisory lock namespaces" do
  # namespace => the family that takes it (its constant and level). A new two-number lock goes here and in ADR 0031's list: a fixed list, the
  # owner's decision (2026-12-06), so a family the scan stops seeing fails too.
  let(:expected_families) do
    {
      196 => "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE (transaction)", # chunk locks, (196, hashtext); VulnerabilityTriage::Base too
      259 => "VulnerabilityMatcher::Chunks::SIGNALS_LOCK (transaction)",
      263 => "ComplianceKernelRecountJob::LOCK_KEY (session)",
      320 => "Retention::RemovedFindings::LOCK_KEY (session)",
      1961 => "PackageStoreBackfill::LOCK_KEY (session)",
      3471 => "OperatorApi::V1::HostsController::LINEAGE_LOCK_NAMESPACE (transaction)",
      3472 => "OperatorApi::V1::HostsController::HOSTNAME_LOCK_NAMESPACE (transaction)",
      0x726f6c6c => "Rollouts::PREPARE_LOCK_KEY (session)"
    }
  end
  let(:scan) { AdvisoryLockNamespaces.app }
  let(:locks) { scan.first }

  it "scans the server's code, scripts and SQL, and the ops scripts and SQL (review of #361)" do
    paths = AdvisoryLockNamespaces.paths
    expect(paths).to include("server/app/services/vulnerability_matcher/chunks.rb", "server/db/functions/audit_entries_append_only_v01.sql",
                             "server/lib/tasks/packages.rake", "server/config/application.rb", "server/bin/docker-entrypoint",
                             "server/script/dpkg-corpus.sh", "ops/deploy/deploy.sh", "ops/backup/package-backfill.sh", "ops/postgres/audit-guard.sql")
    expect(paths.grep(%r{\Aserver/spec/})).to be_empty
  end

  it "reads every advisory lock call and SessionLock key in the repository" do
    expect(scan.last).to be_empty, "the scan cannot read these locks' keys; teach it their form: #{scan.last.map(&:to_h)}"
  end

  it "gives each two-number namespace to one lock family" do
    shared = AdvisoryLockNamespaces.shared(locks)
    expect(shared).to be_empty, "these namespaces are taken by more than one lock family: #{shared}. Give each family its own (ADR 0031)"
  end

  it "finds the two-number locks ADR 0031 lists, and no others" do
    found = AdvisoryLockNamespaces.families(locks)
    missing = expected_families.reject { |namespace, family| found.fetch(namespace, []).include?(family) }
    unlisted = found.flat_map { |namespace, families| families.map { |family| [ namespace, family ] } }.reject { |pair| expected_families.to_a.include?(pair) }
    message = [ ("listed but no longer found (the scan may have stopped seeing a lock whose form changed: fix the scan; or " \
                 "the lock is gone: drop it from this list and ADR 0031's): #{missing}" if missing.any?),
                ("found but not listed (add a new lock to this list and ADR 0031's): #{unlisted.to_h}" if unlisted.any?) ].compact.join(". ")
    expect(found).to eq(expected_families.transform_values { |family| [ family ] }), message
    # The families taken in more than one place are each seen everywhere: the chunk locks in both services, and the
    # backfill's lock in its SessionLock key and its LOCK statement (the specs hold it from another session).
    at = ->(namespace) { locks.select { |lock| lock.namespace == namespace }.map { |lock| lock.at.split(":").first }.uniq.sort }
    expect(at.(196)).to eq([ "server/app/services/vulnerability_matcher/chunks.rb", "server/app/services/vulnerability_triage/base.rb" ])
    expect(locks.count { |lock| lock.family == "PackageStoreBackfill::LOCK_KEY (session)" }).to eq(2)
  end

  it "names each lock's own line (review of #361)" do
    line = ->(at) { path, number = at.split(":"); AdvisoryLockNamespaces.root.join(path).readlines.fetch(Integer(number) - 1) }
    expect(locks.map { |lock| line.(lock.at) }).to all(match(/advisory\w*lock|SessionLock\.hold/i))
  end

  it "takes the keys the app's code takes" do
    expect(PackageStoreBackfill::LOCK_KEY).to eq("1961, 1")
    expect(PackageStoreBackfill::LOCK).to eq("SELECT pg_try_advisory_lock(1961, 1)")
  end

  describe "the scan" do
    def scan(sources) = AdvisoryLockNamespaces.scan(sources)
    def found(sources) = scan(sources).first.map { |lock| [ lock.namespace, lock.family ] }
    def unreadable(sources) = scan(sources).last.map(&:at)

    it "fails when two families share a namespace, whatever form each takes" do
      sources = {
        "server/app/services/chunked.rb" => "x = \"SELECT pg_advisory_xact_lock(\#{VulnerabilityMatcher::Chunks::LOCK_NAMESPACE}, hashtext('a'))\"",
        "server/app/services/backfill.rb" => "SessionLock.hold(\"196, 3\") { }",
        "server/app/services/literal.rb" => "c.execute(\"SELECT pg_try_advisory_xact_lock_shared(259, 7)\")",
        "server/app/services/rollouts.rb" => "SessionLock.hold(ApplicationRecord.sanitize_sql_array([ \"?, ?::int\", PREPARE_LOCK_KEY, id ]), &)"
      }
      locks, unreadable = scan(sources)
      expect(unreadable).to be_empty
      expect(locks.map { |lock| [ lock.namespace, lock.family ] }).to contain_exactly(
        [ 196, "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE (transaction)" ], [ 196, "literal at server/app/services/backfill.rb:1 (session)" ],
        [ 259, "literal at server/app/services/literal.rb:1 (transaction)" ], [ 0x726f6c6c, "Rollouts::PREPARE_LOCK_KEY (session)" ]
      )
      expect(AdvisoryLockNamespaces.shared(locks)).to eq(196 => [ "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE (transaction)", "literal at server/app/services/backfill.rb:1 (session)" ])
    end

    it "would have found the overlap #359 fixed" do
      sources = { "server/app/services/package_store_backfill.rb" => "LOCK_KEY = \"196, 3\"\nSessionLock.hold(LOCK_KEY) { }",
                  "server/app/services/vulnerability_matcher/chunks.rb" => "c.execute(\"SELECT pg_advisory_xact_lock(\#{LOCK_NAMESPACE}, hashtext(k))\")" }
      stub_const("PackageStoreBackfill::LOCK_KEY", "196, 3")
      expect(AdvisoryLockNamespaces.shared(scan(sources).first)).to eq(196 => [ "PackageStoreBackfill::LOCK_KEY (session)", "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE (transaction)" ])
    end

    it "reads a SessionLock key string with interpolations, the per-id form (review of #361)" do
      sources = { "server/app/services/a.rb" => "SessionLock.hold(\"\#{VulnerabilityMatcher::Chunks::LOCK_NAMESPACE}, \#{id}\") { }",
                  "server/app/services/b.rb" => "SessionLock.hold(\"196, \#{rollout.id}\") { }",
                  "server/app/services/c.rb" => "SessionLock.hold(\"\#{PackageStoreBackfill::LOCK_KEY}\") { }" }
      expect(found(sources)).to contain_exactly([ 196, "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE (session)" ], [ 196, "literal at server/app/services/b.rb:1 (session)" ],
                                                [ 1961, "PackageStoreBackfill::LOCK_KEY (session)" ])
    end

    it "counts a constant taken at two levels as two families: a session lock on the chunk namespace shares it (review of #361)" do
      sources = { "server/app/services/vulnerability_matcher/chunks.rb" => "c.execute(\"SELECT pg_advisory_xact_lock(\#{LOCK_NAMESPACE}, hashtext(k))\")",
                  "server/app/services/probe.rb" => "SessionLock.hold(\"\#{VulnerabilityMatcher::Chunks::LOCK_NAMESPACE}, \#{id}\") { }",
                  "server/app/services/vulnerability_triage/base.rb" => "c.execute(\"SELECT pg_advisory_xact_lock(\#{VulnerabilityMatcher::Chunks::LOCK_NAMESPACE}, hashtext(k))\")" }
      expect(AdvisoryLockNamespaces.shared(scan(sources).first)).to eq(196 => [ "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE (session)", "VulnerabilityMatcher::Chunks::LOCK_NAMESPACE (transaction)" ])
      expect(AdvisoryLockNamespaces.shared(scan(sources.except("server/app/services/probe.rb")).first)).to be_empty
    end

    it "finds SQL in any case, with a space before the parenthesis (review of #361)" do
      sources = { "server/db/functions/f.sql" => "SELECT PG_ADVISORY_XACT_LOCK(1961, 2);\nSELECT pg_advisory_xact_lock (196, 1);" }
      expect(found(sources)).to eq([ [ 1961, "literal at server/db/functions/f.sql:1 (transaction)" ], [ 196, "literal at server/db/functions/f.sql:2 (transaction)" ] ])
    end

    it "prints the line of the call, after blank lines and comments (review of #361)" do
      text = "class A\n\n  # a comment\n\n  # another\n  def x = c.execute(\"SELECT pg_advisory_lock(42, 1)\")\nend\n"
      expect(found("server/app/services/a.rb" => text)).to eq([ [ 42, "literal at server/app/services/a.rb:6 (session)" ] ])
      expect(AdvisoryLockNamespaces.strip_comments(text).lines.size).to eq(text.lines.size)
    end

    it "leaves the one-number locks out, and comments" do
      sources = { "server/app/models/liveness.rb" => "SessionLock.hold(EVALUATION_LOCK_KEY.to_s) { }\n# pg_advisory_lock(196, 1) in a comment",
                  "server/app/services/onboarding/start.rb" => "c.execute(\"SELECT pg_advisory_xact_lock(\#{LOCK_KEY})\")",
                  "server/app/services/named.rb" => "c.execute(\"SELECT pg_advisory_xact_lock(hashtext(\#{c.quote('a, b')}))\")",
                  "server/app/services/digits.rb" => "SessionLock.hold(\"42\") { }\nSessionLock.hold('7') { }",
                  "ops/backup/lock.sh" => "#!/bin/sh\n# pg_advisory_lock(1, 2) in a shell comment\npsql -c 'SELECT pg_advisory_lock(42)'" }
      expect(scan(sources)).to eq([ [], [] ])
    end

    it "reports a lock whose key it cannot read, rather than skipping it" do
      sources = { "server/app/services/opaque.rb" => "SessionLock.hold(key) { }\nc.execute(\"SELECT pg_advisory_lock(\#{key_sql})\")\nc.execute(\"SELECT pg_advisory_lock(\#{ns}, 1)\")",
                  "server/app/services/words.rb" => "SessionLock.hold(\"chunks\") { }\nSessionLock.hold(\"\#{name}\") { }\nSessionLock.hold(\"1, 2, 3\") { }" }
      expect(unreadable(sources)).to contain_exactly("server/app/services/opaque.rb:1", "server/app/services/opaque.rb:2", "server/app/services/opaque.rb:3",
                                                     "server/app/services/words.rb:1", "server/app/services/words.rb:2", "server/app/services/words.rb:3")
    end

    it "reports a call it cannot parse, and a lock it does not recognise as a call (review of #361)" do
      sources = { "server/app/services/a.rb" => "c.execute(\"SELECT pg_advisory_lock(hashtext(\#{c.quote(\"a}b\")})\")",
                  "server/db/functions/f.sql" => "SELECT pg_advisory_lock(hashtext($q$it's$q$));",
                  "server/app/services/b.rb" => "SessionLock.hold LOCK_KEY do\nend\nc.get_advisory_lock(1)" }
      reported = scan(sources).last.to_h { |entry| [ entry.at, entry.call[/\A[^:]*/] ] }
      expect(reported).to eq("server/app/services/a.rb:1" => "no closing parenthesis", "server/db/functions/f.sql:1" => "no closing parenthesis",
                             "server/app/services/b.rb:1" => "not a call the scan reads", "server/app/services/b.rb:3" => "not a call the scan reads")
    end
  end
end
