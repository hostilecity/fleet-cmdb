require "rails_helper"

# The concurrency criteria of OP-HOSTS (#347; threat model K2, K4, K10), through the endpoints themselves, as the owner
# asked on #349 (item 2: OP-CREDS proved them on OperatorApi::Write, OP-HOSTS repeats them through its endpoints). Each
# request goes through the whole Rails stack in its own thread, on its own connection, so each commits on its own:
# - two pre-registrations of one hostname create one host; the other gets 409 host_exists with its id;
# - the pending-host cap holds under concurrent pre-registrations;
# - a host whose state changes while the request waits for its row lock (its token redeemed, an operator revoking,
#   re-enrolling, or retiring it) is refused with 409 and nothing is written;
# - a replace and a write by the old credential: the write commits first and the successor manages its host, or it waits
#   and gets 401 with nothing written.
RSpec.describe "Operator API hosts under concurrency", type: :request do
  self.use_transactional_tests = false

  before do
    @tag = SecureRandom.hex(4)
    @issued = ServiceCredentials.create!(name: "Race #{@tag}", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM)
    @operator = create(:operator, email: "race-#{@tag}@example.com")
  end

  after do
    connection = ActiveRecord::Base.connection
    connection.execute("SET session_replication_role = replica") # audit entries, hosts, and credentials are protected
    credentials = ServiceCredential.where("name LIKE ?", "Race #{@tag}%").pluck(:id)
    hosts = Host.where("hostname LIKE ?", "%#{@tag}%").pluck(:id)
    AuditEntry.where(target_type: "Host", target_id: hosts).or(AuditEntry.where(target_type: "ServiceCredential", target_id: credentials)).delete_all
    AuditEntry.where(actor_type: "operator", actor_id: @operator.id).delete_all
    [ AgentCredential, EnrollmentToken, HostStatusEvent, HostLiveness, HostComplianceSummary ].each { |model| model.where(host_id: hosts).delete_all }
    Host.where(id: hosts).delete_all
    ServiceCredential.where(id: credentials).order(id: :desc).each(&:delete)
    @operator.delete
  ensure
    connection.execute("SET session_replication_role = DEFAULT")
  end

  def hostname(name = "vm") = "#{name}-#{@tag}.example.lan"

  # One request through the whole stack, as an operator API client sends it. Returns [status, parsed body].
  def call_api(method, path, body = nil, as: @issued.plaintext)
    env = Rack::MockRequest.env_for("/api/operator/v1#{path}", method:, input: body ? body.to_json : "", "CONTENT_TYPE" => "application/json",
                                                                 "HTTP_HOST" => HostSeparation.agent_host, "REMOTE_ADDR" => "192.0.2.20",
                                                                 "HTTP_AUTHORIZATION" => "Bearer #{as}")
    status, _headers, response = Rails.application.call(env)
    text = +""
    response.each { |chunk| text << chunk }
    response.close if response.respond_to?(:close)
    [ status, JSON.parse(text) ]
  end

  def preregister(name = hostname, as: @issued.plaintext) = call_api("POST", "/hosts", { "name" => "vm", "hostname" => name }, as:)

  def in_thread(&block)
    Thread.new do
      ActiveRecord::Base.connection_pool.with_connection(&block)
    rescue StandardError => e
      e
    end
  end

  # Waits until another session in this test database waits for a lock (a row or an advisory lock).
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

  # Holds the first operator API write open, after its action ran and before it commits, until release.
  def hold_first_write(written, release)
    calls = 0
    allow(OperatorApi::Write).to receive(:run).and_wrap_original do |original, id, **options, &block|
      first = (calls += 1) == 1
      original.call(id, **options) do |credential|
        block.call(credential).tap { (written.count_down && release.wait(10)) if first }
      end
    end
  end

  # A host this credential pre-registered, enrolled: [host, agent credential].
  def own_active_host
    status, body = preregister
    expect(status).to eq(201)
    host = Host.find(body.dig("host", "id"))
    agent = Enrollment::Redeem.call(token: body.dig("enrollment_token", "token"), machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    [ host.reload, agent ]
  end

  # Everything a refused write could have changed.
  def footprint(host)
    host.reload
    [ host.enrollment_state, host.enrollment_tokens.order(:id).pluck(:id, :expires_at, :redeemed_at), host.agent_credentials.order(:id).pluck(:id, :revoked_at),
      AuditEntry.where(actor_type: "service_credential").count ]
  end

  describe "one host per hostname" do
    { "two credentials" => true, "one credential" => false }.each do |label, two|
      it "with #{label}: two concurrent POST /hosts with one hostname create one host; the other gets 409 host_exists with its id" do
        second = two ? ServiceCredentials.create!(name: "Race #{@tag} 2", scopes: %w[hosts:preregister], expiry: "90d", actor: Audit::SYSTEM).plaintext : @issued.plaintext
        written = Concurrent::CountDownLatch.new(1)
        release = Concurrent::CountDownLatch.new(1)
        hold_first_write(written, release)
        first = in_thread { preregister }
        expect(written.wait(10)).to be(true) # the first has created its host and holds the locks
        other = in_thread { preregister(as: second) }
        wait_for_lock_wait # the second waits for the hostname lock (or the lineage's)
        release.count_down
        results = [ first.value, other.value ]
        expect(results.map(&:first)).to eq([ 201, 409 ])
        created = Host.where(hostname: hostname).sole
        expect(results.first.last.dig("host", "id")).to eq(created.id)
        expect(results.last.last["error"]).to include("code" => "host_exists", "host_id" => created.id)
        refusal = AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_PREREGISTRATION_REFUSED).sole # kept, after the rollback
        expect(refusal.changeset).to include("hostname" => hostname, "code" => "host_exists", "host_id" => created.id, "managed" => !two)
      end
    end

    it "keeps the pending-host cap exact under concurrent pre-registrations" do
      allow(OperatorApi.config).to receive(:max_pending_hosts).and_return(1)
      written = Concurrent::CountDownLatch.new(1)
      release = Concurrent::CountDownLatch.new(1)
      hold_first_write(written, release)
      first = in_thread { preregister(hostname("a")) }
      expect(written.wait(10)).to be(true)
      other = in_thread { preregister(hostname("b")) }
      wait_for_lock_wait # the lineage's lock
      release.count_down
      expect(first.value.first).to eq(201)
      expect(other.value.first).to eq(409)
      expect(other.value.last.dig("error", "code")).to eq("too_many_pending_hosts")
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_PREREGISTRATION_REFUSED).sole.changeset)
        .to include("hostname" => hostname("b"), "code" => "too_many_pending_hosts")
      expect(Host.where("hostname LIKE ?", "%#{@tag}%").count).to eq(1)
    end
  end

  describe "state checks under the host row lock (K4)" do
    # Locks the host row in another session, runs change there while the request waits for the lock, and commits.
    def while_locked(host, change)
      locked = Concurrent::CountDownLatch.new(1)
      release = Concurrent::CountDownLatch.new(1)
      holder = in_thread do
        Host.transaction do
          Host.lock.find(host.id)
          locked.count_down
          release.wait(10)
          change.call(Host.find(host.id))
        end
        :committed
      end
      expect(locked.wait(10)).to be(true)
      request = in_thread { yield }
      wait_for_lock_wait
      release.count_down
      expect(holder.value).to eq(:committed)
      request.value
    end

    it "refuses a new token with 409 host_enrolled when the host's token is redeemed meanwhile: hosts:preregister never re-enrolls" do
      status, body = preregister
      expect(status).to eq(201)
      host = Host.find(body.dig("host", "id"))
      token = body.dig("enrollment_token", "token")
      redeem = ->(_) { Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1) }
      status, body = while_locked(host, redeem) { call_api("POST", "/hosts/#{host.id}/enrollment_token", {}) }
      expect([ status, body.dig("error", "code") ]).to eq([ 409, "host_enrolled" ])
      expect(host.reload.enrollment_state).to eq("active")
      expect(host.enrollment_tokens.count).to eq(1)
      expect(AuditEntry.for_target(host).where(action: Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED).count).to eq(1)
    end

    {
      "an operator revokes it" => [ ->(host, operator) { host.revoke!(actor: operator) }, "host_not_active", "revoked" ],
      "an operator re-enrolls it in the dashboard" => [ ->(host, operator) { Enrollment::IssueToken.call(host:, actor: operator) }, "host_not_active", "pending" ],
      "an operator retires it" => [ ->(host, operator) { host.retire!(actor: operator) }, "host_not_active", "retired" ]
    }.each do |label, (change, code, state)|
      it "refuses a re-enrollment with 409 #{code} when #{label} meanwhile, writing nothing" do
        host, = own_active_host
        before = footprint(host)
        status, body = while_locked(host, ->(locked) { change.call(locked, @operator) }) { call_api("POST", "/hosts/#{host.id}/reenroll", {}) }
        expect([ status, body.dig("error", "code") ]).to eq([ 409, code ])
        expect(host.reload.enrollment_state).to eq(state)
        expect(AuditEntry.where(actor_type: "service_credential").count).to eq(before.last)
        expect(AuditEntry.for_target(host).where(actor_type: "service_credential", action: Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED).count).to eq(1) # pre-registration's only
      end
    end

    it "refuses a retirement with 409 host_retired when an operator retires the host meanwhile" do
      host, = own_active_host
      before = footprint(host)
      status, body = while_locked(host, ->(locked) { locked.retire!(actor: @operator) }) { call_api("POST", "/hosts/#{host.id}/retire", { "hostname" => host.hostname }) }
      expect([ status, body.dig("error", "code") ]).to eq([ 409, "host_retired" ])
      expect(AuditEntry.where(actor_type: "service_credential").count).to eq(before.last)
      expect(AuditEntry.for_target(host).where(action: Audit::Actions::HOST_RETIRED).pluck(:actor_type)).to eq([ "operator" ])
    end
  end

  describe "a replace against the endpoints (K10)" do
    shapes = {
      preregister: ->(spec, _host) { spec.preregister(spec.hostname("new")) },
      reenroll: ->(spec, host) { spec.call_api("POST", "/hosts/#{host.id}/reenroll", {}) },
      retire: ->(spec, host) { spec.call_api("POST", "/hosts/#{host.id}/retire", { "hostname" => host.hostname }) }
    }

    def replace = ServiceCredentials::Replace.call(@issued.record, expiry: "90d", actor: Audit::SYSTEM)

    shapes.each do |shape, request|
      it "#{shape}: an old credential's request that holds its share lock first succeeds, and the successor manages its host" do
        host, = own_active_host
        written = Concurrent::CountDownLatch.new(1)
        release = Concurrent::CountDownLatch.new(1)
        hold_first_write(written, release)
        writer = in_thread { request.call(self, host) }
        expect(written.wait(10)).to be(true)
        replacer = in_thread { replace }
        wait_for_lock_wait # the replace waits for the write's share lock
        release.count_down
        status, body = writer.value
        successor = replacer.value
        expect(status).to be_between(200, 201), -> { body.inspect }
        expect(successor).to be_a(ServiceCredential::Issued), -> { successor.inspect }
        expect(successor.record.managed_hosts).to include(Host.find(body.dig("host", "id")))
        expect(@issued.record.reload.revoked?).to be(true)
      end

      it "#{shape}: an old credential's request that arrives while the replace holds the row waits, then gets 401 and writes nothing" do
        host, = own_active_host
        locked = Concurrent::CountDownLatch.new(1)
        release = Concurrent::CountDownLatch.new(1)
        allow(ServiceCredential).to receive(:issue!).and_wrap_original do |original, **options|
          locked.count_down
          release.wait(10)
          original.call(**options)
        end
        before = [ footprint(host), Host.count ]
        replacer = in_thread { replace }
        expect(locked.wait(10)).to be(true)
        writer = in_thread { request.call(self, host) }
        wait_for_lock_wait # the request waits for the credential's row
        release.count_down
        successor = replacer.value
        status, body = writer.value
        expect([ status, body.dig("error", "code") ]).to eq([ 401, "unauthorized" ])
        expect([ footprint(host), Host.count ]).to eq(before)
        expect(successor.record.managed_hosts).to eq([ host ])
      end
    end
  end
end
