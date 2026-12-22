require "rails_helper"

# Retention of the findings of removed packages (#320, owner decisions 2026-12-02): deleted 90 days after they were
# resolved, as before, now with a setting of their own, in batches; never open, reopened, or kept findings, and never
# one an operator decision names.
RSpec.describe Retention::RemovedFindings do
  let(:now) { Time.utc(2026, 12, 2, 12, 0, 0) }
  let(:host) { create(:host) }
  let(:operator) { create(:operator) }

  # A finding of host for advisory (a new one by default), in state with resolution, resolved days before now.
  def finding(host, state: "resolved", resolution: "removed", days: 400, advisory: nil, package: "linux-image-#{SecureRandom.hex(3)}")
    advisory ||= Advisory.create!(advisory_id: "DSA-#{SecureRandom.hex(4)}-1", source: "test", severity: "high", modified_at: now)
    resolved = state == "open" ? nil : now - days.days
    VulnerabilityFinding.create!(host:, advisory:, package:, architecture: "amd64", state:, resolution: (state == "resolved" ? resolution : nil),
                                 first_seen_at: now - 800.days, resolved_at: resolved, reopened_at: (now - 10.days if state == "reopened"),
                                 last_source: "linux", last_installed_version: "6.12.41-1")
  end

  # ended: how many days before now the decision ended (nil: still active).
  def decide(host, advisory, ended: nil)
    decision = FindingDecision.create!(host:, advisory:, kind: "accepted", reason: "Mitigated by the firewall rule.", expires_on: Date.current + 30,
                                       created_by: operator, evidence: { "severity" => "high" })
    decision.update!(ended_at: now - ended.days, ended_why: "operator", ended_by: operator) if ended
    decision
  end

  def kept?(*rows) = rows.map { |row| VulnerabilityFinding.exists?(row.id) }

  it "deletes findings of removed packages resolved more than 90 days ago, and nothing else" do
    old = finding(host, days: 100)
    recent = finding(host, days: 30)
    just_inside = finding(host, days: 90)
    open = finding(host, state: "open")
    reopened = finding(host, state: "reopened", days: 500)
    fixed = finding(host, resolution: "fixed", days: 400) # the general window's (Retention.prune!), not this job's

    result = described_class.prune!(now:)
    expect(result).to have_attributes(deleted: 1, skipped: 0, stopped: nil)
    expect(kept?(old, recent, just_inside, open, reopened, fixed)).to eq([ false, true, true, true, true, true ])
  end

  it "uses the configured period" do
    Setting.update_removed_retention_days!(200, actor: Audit::SYSTEM)
    old = finding(host, days: 250)
    recent = finding(host, days: 150)

    described_class.prune!(now:)
    expect(kept?(old, recent)).to eq([ false, true ])
  end

  it "follows retention.days while its own setting is unset, as the general window pruned them before #320 (review of #330, S1)" do
    expect(Setting.removed_findings_retention).to eq(90.days)
    Setting.update_retention_days!(365, actor: Audit::SYSTEM)
    kept_a_year = finding(host, days: 300)
    described_class.prune!(now:)
    expect(kept?(kept_a_year)).to eq([ true ])

    Setting.update_retention_days!(30, actor: Audit::SYSTEM)
    expect(Setting.removed_findings_retention).to eq(30.days)
    Setting.update_removed_retention_days!(400, actor: Audit::SYSTEM) # its own setting wins
    described_class.prune!(now:)
    expect(kept?(kept_a_year)).to eq([ true ])

    expect { Setting.update_removed_retention_days!("", actor: Audit::SYSTEM) }.to change(AuditEntry, :count).by(1)
    expect(AuditEntry.last.changeset).to eq("vulnerabilities.removed_retention_days" => [ 400, nil ])
    expect { Setting.update_removed_retention_days!(nil, actor: Audit::SYSTEM) }.not_to change(AuditEntry, :count) # already unset
    described_class.reset! # the earlier runs moved the checkpoint past it while it was not due
    described_class.prune!(now:)
    expect(kept?(kept_a_year)).to eq([ false ])
  end

  it "keeps a finding while a decision on its host and advisory is active, and deletes it a period after the decision ended (owner decision 2026-12-02)" do
    advisories = Array.new(6) { |i| Advisory.create!(advisory_id: "DSA-932#{i}-1", source: "test", severity: "high", modified_at: now) }
    # The active decision covers the advisory's open finding on the new kernel; the old image's removed finding of the
    # same advisory is named through it too.
    finding(host, state: "open", advisory: advisories[0], package: "linux-image-6.12.48")
    active = finding(host, advisory: advisories[0], package: "linux-image-6.12.41")
    elsewhere = finding(create(:host), advisory: advisories[0]) # the same advisory on a host with no decision
    ended_recently = finding(host, advisory: advisories[1])         # resolved 400 days ago, its decision ended 30
    ended_long_ago = finding(host, advisory: advisories[2])         # resolved 400 days ago, its decision ended 100
    resolved_after = finding(host, advisory: advisories[3], days: 100) # its decision ended 200 days ago, before it resolved
    resolved_later = finding(host, advisory: advisories[4], days: 30)  # its decision ended 200 days ago; resolved 30 days ago
    renewed = finding(host, advisory: advisories[5])                # an old decision ended long ago, and a new one active
    decisions = [ decide(host, advisories[0]), decide(host, advisories[1], ended: 30), decide(host, advisories[2], ended: 100),
                  decide(host, advisories[3], ended: 200), decide(host, advisories[4], ended: 200), decide(host, advisories[5], ended: 400) ]
    decisions << decide(host, advisories[5])
    audit = AuditEntry.count

    expect(described_class.prune!(now:).deleted).to eq(3)
    expect(kept?(active, elsewhere, ended_recently, ended_long_ago, resolved_after, resolved_later, renewed))
      .to eq([ true, false, true, false, false, true, true ])
    expect(FindingDecision.where(id: decisions.map(&:id)).count).to eq(7)
    expect(AuditEntry.count).to eq(audit)
  end

  it "gives a package installed again after its finding was deleted a new finding, with a new first-seen date" do
    import_advisories(osv_record(id: "DSA-9322-1", package: "openssl", fixed: "3.5.1-1+deb13u1"), full: true)
    vulnerable = debian_host(packages: [ [ "openssl", "3.5.0-1", "openssl" ] ])
    VulnerabilityMatcher.match!([ vulnerable.id ])
    VulnerabilityFinding.sole.update_columns(state: "resolved", resolution: "removed", first_seen_at: now - 800.days, resolved_at: now - 400.days,
                                             bucket: nil, bucket_rule: nil, kev: nil, listener: nil)

    described_class.prune!(now:)
    expect(VulnerabilityFinding.count).to eq(0)
    VulnerabilityMatcher.match!([ vulnerable.id ])
    expect(VulnerabilityFinding.sole).to have_attributes(state: "open", reopened_at: nil, resolved_at: nil)
    expect(VulnerabilityFinding.sole.first_seen_at).to be > now - 1.day
  end

  it "deletes in batches by key, each its own short transaction with a lock timeout and its hosts' rows locked in id order" do
    hosts = create_list(:host, 2)
    rows = hosts.flat_map { |h| Array.new(3) { finding(h) } }
    statements = []
    counter = ->(*, payload) { statements << payload[:sql] }

    result = ActiveSupport::Notifications.subscribed(counter, "sql.active_record") { described_class.prune!(now:, batch_size: 2) }
    expect(result).to have_attributes(deleted: 6, batches: 3, skipped: 0)
    expect(kept?(*rows)).to all(be(false))
    expect(statements.grep(/\ADELETE FROM vulnerability_findings/).size).to eq(3)
    expect(statements.grep(/SET LOCAL lock_timeout = '1s'/).size).to eq(3)
    expect(statements.grep(/FROM hosts WHERE id IN .* ORDER BY id FOR KEY SHARE SKIP LOCKED/).size).to eq(3)
    # After the first batch, each starts after the last key of the one before.
    expect(statements.grep(/\(f\.resolved_at, f\.id\) >/).grep_v(/<=/).size).to eq(3) # first_kept's reads also bound the range from above
  end

  it "queues no summary flush: the rows it deletes are resolved, which no summary counts" do
    finding(host)
    pending = -> { ApplicationRecord.connection.select_value("SELECT count(*) FROM host_compliance_pending").to_i }
    expect { described_class.prune!(now:) }.not_to(change { pending.call })
    expect(VulnerabilityFinding.count).to eq(0)
  end

  it "counts what it would delete in a dry run, and deletes nothing" do
    rows = [ finding(host), finding(host), finding(host, days: 10) ]
    allow(Rails.logger).to receive(:info)

    expect(described_class.prune!(now:, dry_run: true)).to have_attributes(deleted: 2, batches: 0)
    expect(kept?(*rows)).to all(be(true))
    expect(Rails.logger).to have_received(:info).with("[retention] dry run, would delete 2 findings of removed packages resolved before 2026-09-03T12:00:00Z")
  end

  it "logs what it deleted, the rows left for the next run, and a stop at the time limit" do
    3.times { finding(host) }
    allow(Rails.logger).to receive(:info)
    allow(Rails.logger).to receive(:warn)
    calls = 0
    allow(ScopedLockTimeout).to receive(:within).and_wrap_original do |original, *args, &block|
      (calls += 1) == 1 ? raise(ActiveRecord::LockWaitTimeout) : original.call(*args, &block)
    end
    ticks = [ 0, 0, 0, 10_000 ].each
    clock = -> { ticks.next }

    result = described_class.prune!(now:, batch_size: 1, clock:)
    expect(result).to have_attributes(deleted: 1, batches: 2, skipped: 1, stopped: :time_limit)
    expect(VulnerabilityFinding.count).to eq(2)
    expect(Rails.logger).to have_received(:warn).with(/waited over 1s for a lock; the next run tries again/)
    expect(Rails.logger).to have_received(:info).with("[retention] deleted 1 findings of removed packages resolved before 2026-09-03T12:00:00Z in 2 batches, " \
                                                      "1 left for the next run (host busy); stopped at the 2 hours limit, the next run carries on")
  end

  it "skips the run when another one holds its lock" do
    finding(host)
    allow(SessionLock).to receive(:hold).with(described_class::LOCK_KEY).and_return(nil)
    allow(Rails.logger).to receive(:info)

    expect(described_class.prune!(now:)).to be_nil
    expect(VulnerabilityFinding.count).to eq(1)
    expect(Rails.logger).to have_received(:info).with(/another run is deleting findings of removed packages/)
  end

  it "checks its lock before each batch, and stops once it is lost" do
    3.times { finding(host) }
    checks = 0
    still_held = -> { raise SessionLock::Lost, "lost" if (checks += 1) > 1 }
    allow(SessionLock).to receive(:hold).with(described_class::LOCK_KEY) { |&block| block.call(still_held) }

    expect { described_class.prune!(now:, batch_size: 1) }.to raise_error(SessionLock::Lost)
    expect(VulnerabilityFinding.count).to eq(2)
  end

  it "locks at most MAX_HOSTS hosts a batch, cutting a batch short at the next host (review of #330, S2)" do
    stub_const("#{described_class}::MAX_HOSTS", 2)
    hosts = create_list(:host, 5).sort_by(&:id)
    rows = hosts.each_with_index.map { |h, i| finding(h, days: 400 - i) } # one finding a host, as most packages have
    rows << finding(hosts.first, days: 400) # a second finding of the first host, at the same time
    locked = []
    counter = ->(*, payload) { locked << payload[:sql].scan(/IN \(([\d, ]+)\) ORDER BY id FOR KEY SHARE/).flatten.first&.split(",")&.size }

    result = ActiveSupport::Notifications.subscribed(counter, "sql.active_record") { described_class.prune!(now:, batch_size: 100) }
    expect(result).to have_attributes(deleted: 6, batches: 3, skipped: 0)
    expect(locked.compact).to eq([ 2, 2, 1 ])
    expect(kept?(*rows)).to all(be(false))
  end

  describe "the checkpoint (review of #330, S3)" do
    let(:checkpoint) { -> { RetentionCheckpoint.position(described_class::CHECKPOINT) } }

    def keyed(row) = [ row.resolved_at, row.id ]

    it "stays before the first row a decision keeps, which a later run deletes once the decision ended a period ago" do
      advisory = Advisory.create!(advisory_id: "DSA-9330-1", source: "test", severity: "high", modified_at: now)
      linked = finding(host, advisory:, days: 500) # the oldest key
      decision = decide(host, advisory)
      due = finding(host, days: 400)

      expect(described_class.prune!(now:).deleted).to eq(1)
      expect(checkpoint.call).to be_nil # nothing before the kept row: it is read again
      expect(kept?(linked, due)).to eq([ true, false ])
      expect(described_class.prune!(now:)).to have_attributes(deleted: 0, batches: 0) # only the kept row is left: nothing due
      expect(checkpoint.call).to be_nil

      decision.update!(ended_at: now - 100.days, ended_why: "operator", ended_by: operator)
      expect(described_class.prune!(now:).deleted).to eq(1)
      expect(kept?(linked)).to eq([ false ])
      expect(checkpoint.call).to eq(keyed(linked)) # every row it read was deleted: the newest below the cutoff
    end

    it "stays before a row a decision recorded between the batch's read and its delete keeps, so a later run reads it again" do
      row = finding(host, days: 400)
      later = finding(host, days: 300)
      allow(ScopedLockTimeout).to receive(:within).and_wrap_original do |original, *args, &block|
        decide(host, row.advisory) unless FindingDecision.exists? # committed before the batch takes its host
        original.call(*args, &block)
      end

      expect(described_class.prune!(now:).deleted).to eq(1)
      expect(kept?(row, later)).to eq([ true, false ])
      expect(checkpoint.call).to be_nil # not past the row the DELETE kept
    end

    it "starts each run after the checkpoint, reading only the rows newer than it" do
      first = finding(host, days: 400)
      expect(described_class.prune!(now:).deleted).to eq(1)
      expect(checkpoint.call).to eq(keyed(first))

      reads = []
      counter = ->(*, payload) { reads << payload[:sql] if payload[:sql].include?("ORDER BY f.resolved_at, f.id") }
      later = finding(host, days: 200)
      not_due = finding(host, days: 10)
      ActiveSupport::Notifications.subscribed(counter, "sql.active_record") { expect(described_class.prune!(now:).deleted).to eq(1) }
      expect(reads.first).to include("(f.resolved_at, f.id) >") # its first read starts after the checkpoint
      expect(checkpoint.call).to eq(keyed(later)) # not the one not due yet
      expect(kept?(not_due)).to eq([ true ])
    end

    it "stays before the first row left for the next run, which the next run deletes" do
      first, second = finding(host, days: 400), finding(create(:host), days: 300)
      allow(Rails.logger).to receive(:warn)
      calls = 0
      allow(ScopedLockTimeout).to receive(:within).and_wrap_original do |original, *args, &block|
        (calls += 1) == 1 ? raise(ActiveRecord::LockWaitTimeout) : original.call(*args, &block)
      end

      expect(described_class.prune!(now:, batch_size: 1)).to have_attributes(deleted: 1, skipped: 1)
      expect(checkpoint.call).to be_nil # nothing before the row left behind
      expect(kept?(first, second)).to eq([ true, false ])
      expect(described_class.prune!(now:).deleted).to eq(1)
      expect(checkpoint.call).to eq(keyed(first))
    end

    it "keeps the last key it settled when it stops at the time limit, and reset! starts again from the oldest" do
      rows = Array.new(3) { |i| finding(host, days: 400 - i) }
      ticks = [ 0, 0, 0, 10_000 ].each
      expect(described_class.prune!(now:, batch_size: 1, clock: -> { ticks.next })).to have_attributes(deleted: 2, stopped: :time_limit)
      expect(checkpoint.call).to eq(keyed(rows[1]))

      described_class.reset!
      expect(checkpoint.call).to be_nil
      expect(described_class.prune!(now:).deleted).to eq(1)
    end
  end

  describe RetentionPruneJob do
    it "runs it daily with the other retention, and as a dry run" do
      allow(Retention::RemovedFindings).to receive(:prune!)
      described_class.perform_now
      described_class.perform_now(dry_run: true)
      expect(Retention::RemovedFindings).to have_received(:prune!).with(dry_run: false)
      expect(Retention::RemovedFindings).to have_received(:prune!).with(dry_run: true)
    end

    it "collects the package store before it, so a failure in its batches never skips the collection (review of #330, N2)" do
      allow(PackageStore).to receive(:collect!)
      allow(Retention::RemovedFindings).to receive(:prune!).and_raise(SessionLock::Lost, "lost")
      expect { described_class.perform_now }.to have_enqueued_job(described_class) # retried, as every job (NFR-4)
      expect(PackageStore).to have_received(:collect!).with(dry_run: false)
    end
  end

  # Other sessions at once: runs outside the test transaction, so each thread commits on its own connection.
  describe "with other sessions" do
    self.use_transactional_tests = false

    after do
      c = ActiveRecord::Base.connection
      c.execute("SET session_replication_role = replica") # decisions and audit entries are protected
      VulnerabilityFinding.where(host_id: @hosts.map(&:id)).delete_all
      FindingDecision.where(host_id: @hosts.map(&:id)).delete_all
      Advisory.where(id: @advisories.map(&:id)).delete_all
      AuditEntry.where(target_type: "Host", target_id: @hosts.map(&:id)).delete_all
      Host.where(id: @hosts.map(&:id)).delete_all
      Operator.where(id: @operator&.id).delete_all
      RetentionCheckpoint.delete_all
    ensure
      c.execute("SET session_replication_role = DEFAULT")
    end

    def setup_rows
      @hosts = [ create(:host) ]
      @advisories = [ Advisory.create!(advisory_id: "DSA-#{SecureRandom.hex(4)}-1", source: "test", severity: "high", modified_at: now) ]
      finding(@hosts.first, advisory: @advisories.first)
    end

    # Holds the host's row lock (as a decision and the matcher take it) in another session while the block runs.
    def holding_host(host, seconds:)
      locked = Concurrent::CountDownLatch.new(1)
      thread = Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          ActiveRecord::Base.transaction do
            Host.lock.where(id: host.id).pluck(:id)
            yield if block_given?
            locked.count_down
            sleep seconds
          end
        end
      end
      locked.wait(5)
      thread
    end

    it "skips a host whose decision is being recorded under its lock, and the next run sees the decision and keeps the finding" do
      row = setup_rows
      @operator = create(:operator)
      thread = holding_host(@hosts.first, seconds: 0.3) do
        FindingDecision.create!(host: @hosts.first, advisory: @advisories.first, kind: "accepted", reason: "Mitigated by the firewall rule.",
                                expires_on: Date.current + 30, created_by: @operator, evidence: { "severity" => "high" })
      end

      expect(described_class.prune!(now:)).to have_attributes(deleted: 0, skipped: 1)
      thread.join
      expect(described_class.prune!(now:)).to have_attributes(deleted: 0, skipped: 0)
      expect(VulnerabilityFinding.exists?(row.id)).to be(true)
    end

    it "never waits for a busy host: it deletes the other hosts' rows and leaves that host's for the next run (review of #330, S2)" do
      row = setup_rows
      other = create(:host)
      @hosts << other
      other_row = finding(other, advisory: @advisories.first, days: 300)
      thread = holding_host(@hosts.first, seconds: 2)

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      expect(described_class.prune!(now:)).to have_attributes(deleted: 1, batches: 1, skipped: 1)
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 1 # not the 2 s the host is held
      expect(VulnerabilityFinding.exists?(other_row.id)).to be(false)
      thread.join
      expect(VulnerabilityFinding.exists?(row.id)).to be(true)
      expect(described_class.prune!(now:).deleted).to eq(1) # the checkpoint stayed before it
    end
  end
end
