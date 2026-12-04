require "rails_helper"

# Replace against a write by the old credential that is in flight (OP-CREDS #346, "Lock order"; threat model K10). Every
# operator API write runs in OperatorApi::Write (the transaction OperatorApi::V1::BaseController wraps each write action
# in), which locks the credential's row FOR SHARE before any host; Replace locks it FOR UPDATE first. So:
# - a write that holds its share lock first commits, and the replace that waited moves the host it created or changed;
# - a write that arrives while the replace holds the row waits, then finds the credential revoked (401) and writes nothing.
# Either way no host is left on the revoked credential and nothing deadlocks. The writes here have the shape of
# OP-HOSTS's three (pre-register, re-enroll, retire), through the dashboard's own services with the credential as actor.
# Runs outside the test transaction, so each thread commits on its own connection.
RSpec.describe ServiceCredentials::Replace, "against an in-flight write" do
  self.use_transactional_tests = false

  SHAPES = %i[preregister reenroll retire].freeze

  before do
    @old = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:preregister hosts:reenroll hosts:retire], expiry: "90d", actor: Audit::SYSTEM).record
    @host, = enrolled_host(hostname: "race-#{SecureRandom.hex(4)}.example.lan")
    @host.update_column(:created_by_service_credential_id, @old.id)
    @hostname = "new-#{SecureRandom.hex(4)}.example.lan"
  end

  after do
    connection = ActiveRecord::Base.connection
    connection.execute("SET session_replication_role = replica") # audit entries and hosts are protected
    credentials = ServiceCredential.where(id: @old.id).or(ServiceCredential.where(replaced_from_id: @old.id)).pluck(:id)
    hosts = Host.where(id: @host.id).or(Host.where(hostname: @hostname)).pluck(:id)
    AuditEntry.where(target_type: "Host", target_id: hosts).or(AuditEntry.where(target_type: "ServiceCredential", target_id: credentials)).delete_all
    [ AgentCredential, EnrollmentToken, HostStatusEvent, HostLiveness, HostComplianceSummary ].each { |model| model.where(host_id: hosts).delete_all }
    Host.where(id: hosts).delete_all
    ServiceCredential.where(id: credentials).order(id: :desc).each(&:delete)
  ensure
    connection.execute("SET session_replication_role = DEFAULT")
  end

  # One operator API write of the given shape, as OP-HOSTS will run it: in OperatorApi::Write, credential first, then
  # the host lock (or a new host). hold runs inside the transaction, after the write.
  def write(shape, hold: nil)
    OperatorApi::Write.run(@old.id) do |credential|
      host =
        case shape
        when :preregister
          Host.register!({ name: "new", hostname: @hostname }, actor: credential, created_by_service_credential: credential)
            .tap { |created| Enrollment::IssueToken.call(host: created, actor: credential) }
        when :reenroll then credential.created_hosts.lock.find(@host.id).tap { |own| Enrollment::IssueToken.call(host: own, actor: credential) }
        when :retire then credential.created_hosts.lock.find(@host.id).tap { |own| own.retire!(actor: credential) }
        end
      hold&.call
      host
    end
  end

  def replace = described_class.new(@old, expiry: "90d", actor: Audit::SYSTEM).then { |r| [ r.call, r.hosts_moved ] }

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
    it "#{shape}: a write that holds its share lock first commits, and the replace then moves its host" do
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
      (issued, moved) = result
      expect(host.reload.created_by_service_credential_id).to eq(issued.record.id)
      expect(moved).to eq(shape == :preregister ? 2 : 1)
      expect(Host.where(created_by_service_credential_id: @old.id).count).to eq(0)
      expect(@old.reload.revoked?).to be(true)
      expect(AuditEntry.where(actor_type: "service_credential", actor_id: @old.id).count).to be_positive # the write's entries name the old credential
    end

    it "#{shape}: a write that arrives while the replace holds the row waits, then gets 401 and writes nothing" do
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
      expect(@host.reload.created_by_service_credential_id).to eq(result.first.record.id)
      expect(Host.where(created_by_service_credential_id: @old.id).count).to eq(0)
      expect(AuditEntry.where(actor_type: "service_credential", actor_id: @old.id).count).to eq(0)
    end
  end
end
