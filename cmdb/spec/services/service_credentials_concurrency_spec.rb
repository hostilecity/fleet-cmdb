require "rails_helper"

# Replace against operator API writes (OP-CREDS #346, "Lock order"; threat model K10), with the lineage id (owner,
# 2026-12-04, re-check of #349). Every operator API write runs in OperatorApi::Write (the transaction
# OperatorApi::V1::BaseController wraps each write action in), which locks the credential's row FOR SHARE before any host,
# and finds hosts through ServiceCredential#managed_hosts (its lineage's). Replace locks the old row FOR UPDATE in a short
# transaction that touches no host. So:
# - a write by the old credential that holds its share lock first commits, and the successor manages its host;
# - one that arrives while the replace holds the row waits, then finds the credential revoked (401) and writes nothing;
# - from the replace's commit the successor acts on every host, and the old secret on none.
# The writes have the shape of OP-HOSTS's three (pre-register, re-enroll, retire), through the dashboard's own services
# with the credential as actor. Runs outside the test transaction, so each thread commits on its own connection.
RSpec.describe ServiceCredentials::Replace, "against operator API writes" do
  self.use_transactional_tests = false

  SHAPES = %i[preregister reenroll retire].freeze

  before do
    @old = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:preregister hosts:reenroll hosts:retire], expiry: "90d", actor: Audit::SYSTEM).record
    # An active host the old credential pre-registered (its creator is set at insert; the guard refuses it later).
    @host = Host.register!(attributes_for(:host).merge(hostname: "race-#{SecureRandom.hex(4)}.example.lan"), actor: Audit::SYSTEM, created_by_service_credential: @old)
    Enrollment::Redeem.call(token: Enrollment::IssueToken.call(host: @host, actor: Audit::SYSTEM), machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    @hostname = "new-#{SecureRandom.hex(4)}.example.lan"
  end

  after do
    connection = ActiveRecord::Base.connection
    connection.execute("SET session_replication_role = replica") # audit entries and hosts are protected
    credentials = ServiceCredential.where(id: @old.id).pluck(:id)
    credentials << ServiceCredential.where(replaced_from_id: credentials.last).pick(:id) while ServiceCredential.exists?(replaced_from_id: credentials.last)
    hosts = Host.where(id: @host.id).or(Host.where(hostname: @hostname)).pluck(:id)
    AuditEntry.where(target_type: "Host", target_id: hosts).or(AuditEntry.where(target_type: "ServiceCredential", target_id: credentials)).delete_all
    [ AgentCredential, EnrollmentToken, HostStatusEvent, HostLiveness, HostComplianceSummary ].each { |model| model.where(host_id: hosts).delete_all }
    Host.where(id: hosts).delete_all
    ServiceCredential.where(id: credentials).order(id: :desc).each(&:delete)
  ensure
    connection.execute("SET session_replication_role = DEFAULT")
  end

  # One operator API write of the given shape by a credential, as OP-HOSTS will run it: in OperatorApi::Write, the
  # credential first, then the host lock (or a new host). hold runs inside the transaction, after the write.
  def write(shape, as: @old, host: @host, hold: nil)
    OperatorApi::Write.run(as.id) do |credential|
      result =
        case shape
        when :preregister
          Host.register!({ name: "new", hostname: @hostname }, actor: credential, created_by_service_credential: credential)
            .tap { |created| Enrollment::IssueToken.call(host: created, actor: credential) }
        when :reenroll then credential.managed_hosts.lock.find(host.id).tap { |own| Enrollment::IssueToken.call(host: own, actor: credential) }
        when :retire then credential.managed_hosts.lock.find(host.id).tap { |own| own.retire!(actor: credential) }
        end
      hold&.call
      result
    end
  end

  def replace = [ described_class.call(@old, expiry: "90d", actor: Audit::SYSTEM) ]

  def in_thread(&block)
    Thread.new do
      ActiveRecord::Base.connection_pool.with_connection(&block)
    rescue StandardError => e
      e
    end
  end

  # Waits until another session in this test database is blocked on a lock, so the order is the one the example wants.
  def wait_for_lock_wait
    session = ActiveRecord::ConnectionAdapters::PostgreSQLAdapter.new(ApplicationRecord.connection_db_config.configuration_hash)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10
    until session.select_value("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").positive?
      raise "no session started waiting for a lock" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.02
    end
  ensure
    session&.disconnect!
  end

  SHAPES.each do |shape|
    it "#{shape}: an old credential's write that holds its share lock first commits, and the successor manages its host" do
      written = Concurrent::CountDownLatch.new(1)
      release = Concurrent::CountDownLatch.new(1)
      writer = in_thread { write(shape, hold: -> { written.count_down && release.wait(10) }) }
      expect(written.wait(10)).to be(true)
      replacer = in_thread { replace }
      wait_for_lock_wait # the replace waits for the write's share lock
      release.count_down
      host = writer.value
      result = replacer.value
      expect(host).to be_a(Host)
      expect(result).to be_an(Array), -> { result.inspect }
      issued = result.first
      expect(issued.record.managed_hosts).to include(host.reload)
      expect(host.created_by_lineage_id).to eq(@old.lineage_id)
      expect(@old.reload.revoked?).to be(true)
      expect(AuditEntry.where(actor_type: "service_credential", actor_id: @old.id).count).to be_positive # the write's entries name the old credential
    end

    it "#{shape}: an old credential's write that arrives while the replace holds the row waits, then gets 401 and writes nothing" do
      locked = Concurrent::CountDownLatch.new(1)
      release = Concurrent::CountDownLatch.new(1)
      allow(ServiceCredential).to receive(:issue!).and_wrap_original do |original, **options|
        locked.count_down
        release.wait(10)
        original.call(**options)
      end
      state = -> { [ @host.reload.enrollment_state, @host.enrollment_tokens.count, Host.where(hostname: @hostname).count ] }
      before = state.()
      replacer = in_thread { replace }
      expect(locked.wait(10)).to be(true) # the replace holds the old credential FOR UPDATE
      writer = in_thread { write(shape) }
      wait_for_lock_wait # the write waits for it
      release.count_down
      result = replacer.value
      expect(result).to be_an(Array), -> { result.inspect }
      expect(writer.value).to be_a(AgentApi::Unauthorized)
      expect(state.()).to eq(before) # nothing written
      expect(result.first.record.managed_hosts).to eq([ @host ])
      expect(AuditEntry.where(actor_type: "service_credential", actor_id: @old.id).count).to eq(0)
    end

    it "#{shape}: after the replace, the successor acts on the old credential's host at once, and the old credential is refused" do
      successor = replace.first.record
      expect { write(shape, as: @old) }.to raise_error(AgentApi::Unauthorized)
      result = write(shape, as: successor)
      expect(result).to be_a(Host)
      expect(result.created_by_lineage_id).to eq(@old.lineage_id)
      expect(successor.managed_hosts).to include(@host)
    end
  end

  it "two replaces of one credential at once: one succeeds, the other is refused, and the lineage has one live credential" do
    gate = Concurrent::CountDownLatch.new(1)
    results = Array.new(2) do
      in_thread do
        gate.wait(10)
        described_class.call(@old, expiry: "90d", actor: Audit::SYSTEM).record.id
      end
    end
    gate.count_down
    outcomes = results.map(&:value)
    expect(outcomes.grep(Integer).size).to eq(1)
    expect(outcomes.grep(ServiceCredentials::ReplaceRefused).size).to eq(1)
    expect(ServiceCredential.where(lineage_id: @old.lineage_id, revoked_at: nil).pluck(:id)).to eq(outcomes.grep(Integer))
    expect(ServiceCredential.where(replaced_from_id: @old.id).count).to eq(1)
  end
end
