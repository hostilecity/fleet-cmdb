require "rails_helper"

# Replace against operator API writes (OP-CREDS #346, "Lock order"; threat model K10), with the batched move (owner,
# 2026-12-04, review of #349). Every operator API write runs in OperatorApi::Write (the transaction
# OperatorApi::V1::BaseController wraps each write action in), which locks the credential's row FOR SHARE before any host,
# and finds hosts through ServiceCredential#managed_hosts (the credential's lineage). Replace locks the old row FOR UPDATE
# in a short transaction that locks no host; HostMove's batches lock the target's row FOR SHARE, then their hosts in id
# order. So:
# - a write by the old credential that holds its share lock first commits, and its host moves with the rest;
# - one that arrives while the replace holds the row waits, then finds the credential revoked (401) and writes nothing;
# - mid-move, the successor manages every host, moved or not, and the old secret none;
# - a batch and a successor's write on the same host wait for each other, never deadlock, and the host ends moved.
# The writes have the shape of OP-HOSTS's three (pre-register, re-enroll, retire), through the dashboard's own services
# with the credential as actor. Runs outside the test transaction, so each thread commits on its own connection.
RSpec.describe ServiceCredentials::Replace, "against operator API writes" do
  self.use_transactional_tests = false

  SHAPES = %i[preregister reenroll retire].freeze

  before do
    @old = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:preregister hosts:reenroll hosts:retire], expiry: "90d", actor: Audit::SYSTEM).record
    @host, = enrolled_host(hostname: "race-#{SecureRandom.hex(4)}.example.lan")
    @host.update_column(:created_by_service_credential_id, @old.id)
    @hostname = "new-#{SecureRandom.hex(4)}.example.lan"
    @extra = []
  end

  after do
    connection = ActiveRecord::Base.connection
    connection.execute("SET session_replication_role = replica") # audit entries and hosts are protected
    credentials = ServiceCredential.where(id: @old.id).pluck(:id)
    credentials << ServiceCredential.where(replaced_from_id: credentials.last).pick(:id) while ServiceCredential.exists?(replaced_from_id: credentials.last)
    hosts = Host.where(id: [ @host.id, *@extra.map(&:id) ]).or(Host.where(hostname: @hostname)).pluck(:id)
    AuditEntry.where(target_type: "Host", target_id: hosts).or(AuditEntry.where(target_type: "ServiceCredential", target_id: credentials)).delete_all
    [ AgentCredential, EnrollmentToken, HostStatusEvent, HostLiveness, HostComplianceSummary ].each { |model| model.where(host_id: hosts).delete_all }
    Host.where(id: hosts).delete_all
    ServiceCredential.where(id: credentials).update_all(replaced_by_id: nil)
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

  def replace(budget: nil) = described_class.new(@old, expiry: "90d", actor: Audit::SYSTEM, budget:).then { |r| [ r.call, r.hosts_to_move ] }

  def successor = ServiceCredential.find_by!(replaced_from_id: @old.id)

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
    it "#{shape}: an old credential's write that holds its share lock first commits, and its host then moves" do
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
      issued, to_move = result
      expect(host.reload.created_by_service_credential_id).to eq(issued.record.id)
      expect(to_move).to eq(shape == :preregister ? 2 : 1)
      expect(Host.where(created_by_service_credential_id: @old.id).count).to eq(0)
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
      expect(@host.reload.created_by_service_credential_id).to eq(result.first.record.id)
      expect(AuditEntry.where(actor_type: "service_credential", actor_id: @old.id).count).to eq(0)
    end

    it "#{shape}: mid-move, the successor acts on a host not moved yet, and the old credential is refused" do
      stub_const("ServiceCredentials::HostMove::BATCH_SIZE", 1)
      @extra = Array.new(2) { enrolled_host(hostname: "unmoved-#{SecureRandom.hex(4)}.example.lan").first.tap { |h| h.update_column(:created_by_service_credential_id, @old.id) } }
      replace(budget: 0) # one batch of one host, then the request's budget is spent
      unmoved = [ @host, *@extra ].find { |host| host.reload.created_by_service_credential_id == @old.id }
      expect(successor.moving_hosts?).to be(true)
      expect { write(shape, as: @old, host: unmoved) }.to raise_error(AgentApi::Unauthorized)
      expect(@old.reload.managed_hosts).to be_empty
      result = write(shape, as: successor, host: unmoved)
      expect(result).to be_a(Host)
      expect(result.created_by_service_credential_id).to eq(shape == :preregister ? successor.id : @old.id) # managed through the lineage
      ServiceCredentialHostMoveJob.perform_now(successor.id)
      expect(Host.where(created_by_service_credential_id: @old.id).count).to eq(0)
      expect(successor.reload.host_move_finished_at).to be_present
    end
  end

  it "a batch and a successor's write on the same host wait for each other and never deadlock; the host ends moved" do
    replace(budget: 0) # the request moves at most one batch
    target = successor
    Host.where(id: @host.id).update_all(created_by_service_credential_id: @old.id) # as if this host had not moved yet
    written = Concurrent::CountDownLatch.new(1)
    release = Concurrent::CountDownLatch.new(1)
    writer = in_thread { write(:reenroll, as: target, hold: -> { written.count_down && release.wait(10) }) }
    expect(written.wait(10)).to be(true) # the write holds the credential FOR SHARE and the host FOR UPDATE
    mover = in_thread { ServiceCredentials::HostMove.new(target, actor: Audit::SYSTEM).run }
    wait_for_lock_wait # the batch waits for the host
    release.count_down
    expect(writer.value).to be_a(Host)
    expect(mover.value).to have_attributes(finished: true)
    expect(@host.reload.attributes.values_at("created_by_service_credential_id", "enrollment_state")).to eq([ target.id, "pending" ])
  end
end
