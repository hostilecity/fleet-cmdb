require "rails_helper"

# Pre-register, read, re-enroll, and retire hosts through the operator API (OP-HOSTS #347, ADR 0033, FR-S.6; threat model
# K2 to K7). The concurrency criteria are in hosts_concurrency_spec.rb.
RSpec.describe "Operator API hosts", type: :request do
  let(:address) { "192.0.2.20" }
  let!(:console) { ServiceCredentials.create!(name: "VM console", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM) }
  let(:credential) { console.plaintext }
  let(:other) { ServiceCredentials.create!(name: "Other tool", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM) }
  let(:operator) { create(:operator) }

  def op_post(path, body = {}, as: credential) = post_api("/api/operator/v1#{path}", body, as, headers: { "REMOTE_ADDR" => address })

  def op_get(path, params = {}, as: credential)
    get "/api/operator/v1#{path}", params:, headers: api_headers(as).merge("REMOTE_ADDR" => address)
  end

  def preregister(hostname = "vm-01.example.lan", as: credential, **fields)
    op_post("/hosts", { "name" => hostname.split(".").first, "hostname" => hostname }.merge(fields.stringify_keys), as:)
  end

  # A host this API's credential pre-registered, then enrolled through the real flow. Returns [host, agent credential].
  def own_enrolled_host(hostname = "vm-01.example.lan", as: credential)
    preregister(hostname, as:)
    expect(response).to have_http_status(:created)
    host = Host.find(json.dig("host", "id"))
    [ host, enroll(json.dig("enrollment_token", "token"), hostname) ]
  end

  def enroll(token, hostname = "vm-01.example.lan")
    post_api("/api/v1/enroll", { schema_version: 1, agent_version: "0.1.0", token:, hostname:, machine_id: nil })
    json["credential"]
  end

  def heartbeat(agent_credential)
    post_api("/api/v1/heartbeat", { schema_version: 1, agent_version: "0.1.0", hostname: "vm-01.example.lan", uptime_seconds: 42,
                                    agent_time: "2026-01-01T12:00:00Z" }, agent_credential)
  end

  def expect_operator_error(status, code)
    expect(response).to have_http_status(status)
    expect(json.dig("error", "code")).to eq(code)
    expect(OperatorApi::Schema.errors("error.response", 1, json)).to eq([])
  end

  def expect_contract(name)
    expect(OperatorApi::Schema.errors(name, 1, json)).to eq([]), -> { json.inspect }
  end

  # A host's audit trail, actor aside: each action with its changeset's keys and enrollment state change.
  def trail(host)
    AuditEntry.for_target(host).chronological.map { |entry| [ entry.action, entry.changeset.keys.sort, entry.changeset["enrollment_state"] ] }
  end

  def actors(host) = AuditEntry.for_target(host).distinct.pluck(:actor_type, :actor_id)

  # Everything a refused write could have changed.
  def footprint(host)
    host.reload
    [ host.enrollment_state, host.enrollment_tokens.order(:id).pluck(:id, :expires_at), host.agent_credentials.order(:id).pluck(:id, :revoked_at), AuditEntry.count ]
  end

  describe "POST /hosts (pre-register)" do
    it "creates a pending host and its token, as the dashboard does, with the credential as actor, once and no-store" do
      freeze_time do
        preregister(tags: [ "Web", "lab" ], description: "Built by the console", notes: "Image 2026-12-01")
        expect(response).to have_http_status(:created)
        expect(response.headers["Cache-Control"]).to eq("no-store")
        expect_contract("host-token.response")
        host = Host.find(json.dig("host", "id"))
        expect(json["host"]).to eq("id" => host.id, "name" => "vm-01", "hostname" => "vm-01.example.lan", "enrollment_state" => "pending", "liveness" => nil,
                                   "agent_version" => nil, "first_seen_at" => nil, "last_seen_at" => nil, "tags" => %w[web lab], "managed" => true)
        expect(json["enrollment_token"]["expires_at"]).to eq(Rails.configuration.x.enrollment.token_ttl.from_now.utc.iso8601)
        expect(host).to have_attributes(created_by_service_credential_id: console.record.id, created_by_lineage_id: console.record.lineage_id,
                                        description: "Built by the console", notes: "Image 2026-12-01")
        expect(actors(host)).to eq([ [ "service_credential", console.record.id ] ])

        dashboard, = Enrollment::RegisterHost.call({ name: "vm-02", hostname: "vm-02.example.lan", tags: %w[web lab], description: "Built by the console",
                                                     notes: "Image 2026-12-01" }, actor: operator)
        expect(trail(host)).to eq(trail(dashboard))
        expect(host.enrollment_tokens.sole.expires_at).to eq(dashboard.enrollment_tokens.sole.expires_at)
        expect(response.headers.to_h.values.join).not_to include(json.dig("enrollment_token", "token"))
        expect(AuditEntry.pluck(:changeset).to_json).not_to include(json.dig("enrollment_token", "token"))
      end
    end

    it "gives a token the agent redeems at POST /api/v1/enroll" do
      host, agent_credential = own_enrolled_host
      expect(agent_credential).to start_with("fa_")
      expect(host.reload.enrollment_state).to eq("active")
    end

    it "refuses with 409 host_exists and the host's id when a host that is not retired has the hostname, whoever made it" do
      dashboard = create(:host, hostname: "vm-01.example.lan")
      preregister(" VM-01.Example.LAN. ")
      expect_operator_error(:conflict, "host_exists")
      expect(json.dig("error", "host_id")).to eq(dashboard.id)
      preregister("vm-02.example.lan", as: other.plaintext)
      preregister("vm-02.example.lan")
      expect_operator_error(:conflict, "host_exists")
      expect(json.dig("error", "host_id")).to eq(Host.find_by(hostname: "vm-02.example.lan").id)
      expect(Host.count).to eq(2)
    end

    it "allows a hostname that only retired hosts have" do
      retired = create(:host, :retired, hostname: "vm-01.example.lan")
      preregister
      expect(response).to have_http_status(:created)
      expect(json.dig("host", "id")).not_to eq(retired.id)
    end

    it "answers a retry after a lost response with the host's id, then a new token for it (the retry story)" do
      preregister
      first = json.dig("enrollment_token", "token")
      preregister
      expect_operator_error(:conflict, "host_exists")
      op_post("/hosts/#{json.dig('error', 'host_id')}/enrollment_token")
      expect(response).to have_http_status(:created)
      second = json.dig("enrollment_token", "token")
      expect(enroll(first)).to be_nil
      expect(enroll(second)).to start_with("fa_")
    end

    it "caps never-enrolled pending hosts per lineage with 409 too_many_pending_hosts; enrolled and retired ones do not count" do
      allow(OperatorApi.config).to receive(:max_pending_hosts).and_return(2)
      preregister("vm-01.example.lan")
      preregister("vm-02.example.lan")
      preregister("vm-03.example.lan")
      expect_operator_error(:conflict, "too_many_pending_hosts")
      expect(Host.where(hostname: "vm-03.example.lan")).to be_empty
      preregister("vm-03.example.lan", as: other.plaintext) # another lineage has its own count
      expect(response).to have_http_status(:created)
      enroll(Enrollment::IssueToken.call(host: Host.find_by(hostname: "vm-01.example.lan"), actor: Audit::SYSTEM))
      preregister("vm-04.example.lan")
      expect(response).to have_http_status(:created)
      Host.find_by(hostname: "vm-04.example.lan").retire!(actor: Audit::SYSTEM)
      preregister("vm-05.example.lan")
      expect(response).to have_http_status(:created)
      preregister("vm-06.example.lan")
      expect_operator_error(:conflict, "too_many_pending_hosts")
    end

    it "answers a retry at the cap with 409 host_exists and its own host's id, and a new name with the cap (hostname first)" do
      allow(OperatorApi.config).to receive(:max_pending_hosts).and_return(1)
      preregister
      own = json.dig("host", "id")
      preregister # the same request again, as after a timeout, now at the cap
      expect_operator_error(:conflict, "host_exists")
      expect(json.dig("error", "host_id")).to eq(own)
      preregister("vm-02.example.lan")
      expect_operator_error(:conflict, "too_many_pending_hosts")
    end

    describe "refusals are audited (owner, 2026-12-05)" do
      def refusals = AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_PREREGISTRATION_REFUSED).chronological

      it "records each 409 with the credential as actor and target, the hostname and the reason, after the rollback" do
        allow(OperatorApi.config).to receive(:max_pending_hosts).and_return(1)
        taken = create(:host, hostname: "vm-01.example.lan")
        preregister("VM-01.example.lan.")
        expect_operator_error(:conflict, "host_exists")
        preregister("vm-02.example.lan")
        expect(response).to have_http_status(:created)
        token = json.dig("enrollment_token", "token")
        own = json.dig("host", "id")
        preregister("vm-02.example.lan") # the tool's own retry after a timeout, at the cap
        expect_operator_error(:conflict, "host_exists")
        preregister("vm-03.example.lan")
        expect_operator_error(:conflict, "too_many_pending_hosts")
        entries = refusals.to_a
        expect(entries.map { |entry| [ entry.actor_type, entry.actor_id, entry.target_type, entry.target_id ] })
          .to eq([ [ "service_credential", console.record.id, "ServiceCredential", console.record.id ] ] * 3)
        # A probe of a host the credential did not make and a retry of its own read differently; of the other host, only
        # the id the 409 returned (review of #357, N3).
        expect(entries.map(&:changeset)).to eq([
          { "hostname" => "vm-01.example.lan", "code" => "host_exists", "managed" => false, "host_id" => taken.id,
            "reason" => "A host this credential did not pre-register already has this hostname" },
          { "hostname" => "vm-02.example.lan", "code" => "host_exists", "managed" => true, "host_id" => own,
            "reason" => "A host this credential pre-registered already has this hostname (a retry of its own request)" },
          { "hostname" => "vm-03.example.lan", "code" => "too_many_pending_hosts",
            "reason" => "The credential already has the most never-enrolled pending hosts it may have" }
        ])
        expect(entries.to_json).not_to include(token)
        expect(Host.where(hostname: "vm-03.example.lan")).to be_empty # the refusal's entry, not its host, is kept
      end

      it "audits nothing else: a created host, a refused body, or a request over the write limit" do
        preregister
        preregister("not a hostname")
        expect_operator_error(:bad_request, "validation_failed")
        9.times { preregister } # writes 3 to 10 are host_exists refusals, each audited; the 11th is over the limit
        expect(refusals.count).to eq(8)
        preregister
        expect_operator_error(:too_many_requests, "rate_limited")
        expect(refusals.count).to eq(8)
      end
    end

    describe "the advisory locks" do
      # Another session, holding a transaction-level advisory lock until the block ends.
      def holding(lock_sql)
        session = ActiveRecord::ConnectionAdapters::PostgreSQLAdapter.new(ApplicationRecord.connection_db_config.configuration_hash)
        session.execute("SET lock_timeout = '5s'") # never wait for this example's own transaction-level locks
        session.execute("BEGIN")
        session.execute("SELECT #{lock_sql}")
        yield
      ensure
        session&.execute("ROLLBACK")
        session&.disconnect!
      end

      # Pre-registers on a thread of its own while the lock is held, so a lost time limit fails the example after 5 s
      # instead of hanging the run: the holder lets go when the block ends, and the request then finishes. Returns
      # whether it finished within 5 s, and how long it took.
      def preregister_while_holding(lock_sql)
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        request = nil
        finished = holding(lock_sql) do
          request = Thread.new { preregister }
          request.join(5)
        end
        request.join
        [ finished.present?, Process.clock_gettime(Process::CLOCK_MONOTONIC) - started ]
      end

      {
        "hostname's" => "pg_advisory_xact_lock(#{OperatorApi::V1::HostsController::HOSTNAME_LOCK_NAMESPACE}, hashtext('vm-01.example.lan'))",
        "lineage's" => "pg_advisory_xact_lock(#{OperatorApi::V1::HostsController::LINEAGE_LOCK_NAMESPACE}, %<lineage>d)"
      }.each do |label, lock_sql|
        it "waits at most the lock timeout (2 s) for the #{label} lock, then answers 503 with Retry-After, writing nothing" do
          finished, elapsed = preregister_while_holding(format(lock_sql, lineage: console.record.lineage_id))
          expect(finished).to be(true), "the request was still waiting after 5 s"
          expect(elapsed).to be_between(1.5, 4) # the 2 s timeout, not a longer one
          expect_operator_error(:service_unavailable, "overloaded")
          expect(response.headers["Retry-After"]).to eq("5")
          expect(Host.count).to eq(0)
          expect(AuditEntry.where(actor_type: "service_credential")).to be_empty
        end
      end

      # The example's own requests keep their transaction-level locks until it ends (transactional tests), so each holder
      # here takes its lock before the request.
      [ "pg_advisory_xact_lock(hashtext('vm-01.example.lan'))", "pg_advisory_xact_lock(hashtext('operator_api:preregister:hostname:vm-01.example.lan'))",
        "pg_advisory_xact_lock(%<lineage>d)", "pg_advisory_xact_lock(196, hashtext('vm-01.example.lan'))" ].each do |lock_sql|
        it "is not held up by another app lock: #{lock_sql}" do
          holding(format(lock_sql, lineage: console.record.lineage_id)) { preregister }
          expect(response).to have_http_status(:created)
        end
      end

      it "takes namespaces no other two-number lock in the app uses, transaction-level or session-level" do
        namespaces = [ OperatorApi::V1::HostsController::LINEAGE_LOCK_NAMESPACE, OperatorApi::V1::HostsController::HOSTNAME_LOCK_NAMESPACE ]
        expect(namespaces.uniq.size).to eq(2)
        # The two-number locks named by constants: VulnerabilityMatcher::Chunks' transaction locks, and the SessionLock
        # keys (ADR 0031).
        others = [ VulnerabilityMatcher::Chunks::LOCK_NAMESPACE, VulnerabilityMatcher::Chunks::SIGNALS_LOCK.first, Rollouts::PREPARE_LOCK_KEY,
                   PackageStoreBackfill::LOCK_KEY, ComplianceKernelRecountJob::LOCK_KEY, Retention::RemovedFindings::LOCK_KEY ]
        expect(others).to eq([ 196, 259, 0x726f6c6c, "196, 3", "263, 1", "320, 1" ])
        expect(others.map { |key| Integer(key.to_s.split(",").first) } & namespaces).to be_empty
        # And any literal namespace anywhere else: in an advisory lock call, or a "n, m" key string for SessionLock.
        sources = Rails.root.glob("{app,lib,db}/**/*.rb").map(&:read)
        literal = sources.flat_map { |text| text.scan(/advisory_(?:xact_|try_)?(?:un)?lock(?:_shared)?\(\s*(\d+)\s*,/).flatten }
        keys = sources.flat_map { |text| text.scan(/["'](\d+)\s*,\s*\d+["']/).flatten }
        expect(keys).to include("196", "263", "320") # the scan sees the session lock keys it guards against
        expect((literal + keys).map(&:to_i) & namespaces).to be_empty
      end
    end

    it "refuses what the dashboard form refuses with 400 naming each field, and an unknown field with 422, creating nothing" do
      preregister("not a hostname", tags: [ "no/slash" ], name: "x\u0001")
      expect_operator_error(:bad_request, "validation_failed")
      expect(json.dig("error", "details").pluck("pointer")).to contain_exactly("/name", "/hostname", "/tags")
      expect(json.to_json).not_to include("no/slash")
      preregister(tag: "web")
      expect_operator_error(:unprocessable_content, "invalid_request")
      op_post("/hosts", { "name" => "vm-01" })
      expect_operator_error(:bad_request, "validation_failed")
      expect(Host.count).to eq(0)
      expect(AuditEntry.where(actor_type: "service_credential")).to be_empty
    end

    it "needs hosts:preregister" do
      reader = ServiceCredentials.create!(name: "Reader", scopes: %w[hosts:read hosts:reenroll hosts:retire], expiry: "90d", actor: Audit::SYSTEM)
      preregister(as: reader.plaintext)
      expect_operator_error(:forbidden, "scope_required")
    end

    describe "the contract examples" do
      root = Rails.root.join("../docs/api/operator/examples/v1/preregister.request")

      root.glob("valid/*.json").each do |path|
        it "accepts #{path.basename}" do
          op_post("/hosts", JSON.parse(path.read))
          expect(response).to have_http_status(:created)
        end
      end

      root.glob("invalid/*.json").each do |path|
        it "refuses #{path.basename}" do
          op_post("/hosts", JSON.parse(path.read))
          expect_operator_error(:bad_request, "validation_failed")
        end
      end
    end
  end

  describe "who may write: own hosts only, 404 for any other" do
    it "answers a dashboard host, another lineage's host, and an unknown id alike, for every write, changing nothing" do
      dashboard = create(:host, :active)
      preregister("vm-09.example.lan", as: other.plaintext)
      theirs = Host.find(json.dig("host", "id"))
      bodies = []
      [ dashboard.id, theirs.id, 999_999_999 ].each do |id|
        [ [ "enrollment_token", {} ], [ "reenroll", {} ], [ "retire", { "hostname" => "vm-09.example.lan" } ] ].each do |action, body|
          before = [ footprint(dashboard), footprint(theirs) ]
          op_post("/hosts/#{id}/#{action}", body)
          expect_operator_error(:not_found, "not_found")
          bodies << json["error"].except("request_id")
          expect([ footprint(dashboard), footprint(theirs) ]).to eq(before)
        end
      end
      expect(bodies.uniq.size).to eq(1)
    end

    it "lets a successor act on its predecessor's hosts at once, and refuses the old secret" do
      host, = own_enrolled_host
      successor = ServiceCredentials::Replace.call(console.record, expiry: "90d", actor: Audit::SYSTEM)
      op_post("/hosts/#{host.id}/reenroll")
      expect_operator_error(:unauthorized, "unauthorized")
      op_post("/hosts/#{host.id}/reenroll", as: successor.plaintext)
      expect(response).to have_http_status(:created)
      expect(json.dig("host", "managed")).to be(true)
      expect(actors(host)).to include([ "service_credential", successor.record.id ])
    end

    it "leaves a revoked lineage's hosts to the dashboard: a new credential gets 404" do
      host, = own_enrolled_host
      ServiceCredentials.revoke!(console.record, actor: Audit::SYSTEM)
      op_post("/hosts/#{host.id}/retire", { "hostname" => host.hostname }, as: other.plaintext)
      expect_operator_error(:not_found, "not_found")
    end
  end

  describe "POST /hosts/:id/enrollment_token" do
    it "issues a new token for its own never-enrolled pending host; the old one fails at POST /api/v1/enroll" do
      preregister
      host = Host.find(json.dig("host", "id"))
      first = json.dig("enrollment_token", "token")
      op_post("/hosts/#{host.id}/enrollment_token")
      expect(response).to have_http_status(:created)
      expect(response.headers["Cache-Control"]).to eq("no-store")
      expect_contract("host-token.response")
      second = json.dig("enrollment_token", "token")
      expect(second).not_to eq(first)
      expect(host.reload.enrollment_state).to eq("pending")
      expect(AuditEntry.for_target(host).chronological.last).to have_attributes(action: Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED, actor_type: "service_credential")
      post_api("/api/v1/enroll", { schema_version: 1, agent_version: "0.1.0", token: first, hostname: "vm-01.example.lan", machine_id: nil })
      expect_error(:gone, "enrollment_token_invalid")
      expect(enroll(second)).to start_with("fa_")
    end

    it "refuses with 409 host_enrolled, naming hosts:reenroll, a host that has ever had an agent credential, changing nothing" do
      active, agent_credential = own_enrolled_host
      revoked, = own_enrolled_host("vm-02.example.lan")
      revoked.revoke!(actor: Audit::SYSTEM)
      reenrolling, = own_enrolled_host("vm-03.example.lan")
      Enrollment::IssueToken.call(host: reenrolling, actor: Audit::SYSTEM) # pending again, mid re-enrollment
      [ active, revoked, reenrolling ].each do |host|
        before = footprint(host)
        op_post("/hosts/#{host.id}/enrollment_token")
        expect_operator_error(:conflict, "host_enrolled")
        expect(json.dig("error", "message")).to include("hosts:reenroll")
        expect(footprint(host)).to eq(before)
      end
      heartbeat(agent_credential)
      expect(response).to have_http_status(:ok) # hosts:preregister never moved the active host to pending
    end

    it "refuses a retired host with 409 host_retired" do
      preregister
      host = Host.find(json.dig("host", "id"))
      host.retire!(actor: Audit::SYSTEM)
      op_post("/hosts/#{host.id}/enrollment_token")
      expect_operator_error(:conflict, "host_retired")
    end

    it "takes no fields and needs hosts:preregister" do
      preregister
      id = json.dig("host", "id")
      op_post("/hosts/#{id}/enrollment_token", { "force" => true })
      expect_operator_error(:unprocessable_content, "invalid_request")
      reenroller = ServiceCredentials.create!(name: "Re", scopes: %w[hosts:reenroll], expiry: "90d", actor: Audit::SYSTEM)
      op_post("/hosts/#{id}/enrollment_token", as: reenroller.plaintext)
      expect_operator_error(:forbidden, "scope_required")
    end
  end

  describe "POST /hosts/:id/reenroll" do
    it "re-enrolls its own active host exactly as the dashboard does, with the credential as actor" do
      freeze_time do
        host, agent_credential = own_enrolled_host
        task = create_task(host.tap { |h| h.update_columns(task_catalog_version: TaskCatalog.current.version, task_types_supported: TaskCatalog.current.types,
                                                            task_types_enabled: TaskCatalog.current.types, task_capabilities_reported_at: Time.current) })
        dashboard, = own_enrolled_host("vm-02.example.lan")
        create_task(dashboard.tap { |h| h.update_columns(task_catalog_version: TaskCatalog.current.version, task_types_supported: TaskCatalog.current.types,
                                                         task_types_enabled: TaskCatalog.current.types, task_capabilities_reported_at: Time.current) })
        op_post("/hosts/#{host.id}/reenroll")
        expect(response).to have_http_status(:created)
        expect(response.headers["Cache-Control"]).to eq("no-store")
        expect_contract("host-token.response")
        expect(json.dig("host", "enrollment_state")).to eq("pending")
        token = json.dig("enrollment_token", "token")
        Enrollment::IssueToken.call(host: dashboard, actor: operator)
        expect(trail(host)).to eq(trail(dashboard))
        entries = AuditEntry.for_target(host).chronological.last(2)
        expect(entries.map { |entry| [ entry.action, entry.actor_type, entry.actor_id ] })
          .to eq([ [ Audit::Actions::HOST_REENROLLMENT_STARTED, "service_credential", console.record.id ],
                   [ Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED, "service_credential", console.record.id ] ])
        expect(task.reload.state).to eq("cancelled")
        expect(AuditEntry.for_target(task).chronological.last).to have_attributes(actor_type: "service_credential", actor_id: console.record.id)

        heartbeat(agent_credential)
        expect_error(:forbidden, "reenrollment_required")
        expect(enroll(token)).to start_with("fa_")
        heartbeat(agent_credential)
        expect_error(:unauthorized, "unauthorized")
        expect(host.reload.enrollment_state).to eq("active")
      end
    end

    it "refuses a pending, revoked, or retired own host with 409 host_not_active, changing nothing" do
      preregister("vm-01.example.lan")
      pending = Host.find(json.dig("host", "id"))
      revoked, = own_enrolled_host("vm-02.example.lan")
      revoked.revoke!(actor: Audit::SYSTEM)
      retired, = own_enrolled_host("vm-03.example.lan")
      retired.retire!(actor: Audit::SYSTEM)
      [ pending, revoked, retired ].each do |host|
        before = footprint(host)
        op_post("/hosts/#{host.id}/reenroll")
        expect_operator_error(:conflict, "host_not_active")
        expect(footprint(host)).to eq(before)
      end
    end

    it "needs hosts:reenroll, which no other scope implies" do
      host, = own_enrolled_host
      others = ServiceCredentials.create!(name: "Adder", scopes: ServiceCredential::SCOPES - %w[hosts:reenroll], expiry: "90d", actor: Audit::SYSTEM)
      op_post("/hosts/#{host.id}/reenroll", as: others.plaintext)
      expect_operator_error(:forbidden, "scope_required")
      expect(host.reload.enrollment_state).to eq("active")
    end
  end

  describe "POST /hosts/:id/retire" do
    it "retires its own host as the dashboard does, revoking the agent credential at once; never returns a credential" do
      host, agent_credential = own_enrolled_host
      dashboard, = own_enrolled_host("vm-02.example.lan")
      op_post("/hosts/#{host.id}/retire", { "hostname" => " VM-01.example.lan. " })
      expect(response).to have_http_status(:ok)
      expect_contract("host.response")
      expect(json.dig("host", "enrollment_state")).to eq("retired")
      expect(json.to_json).not_to include(agent_credential.split(".").first)
      dashboard.retire!(actor: operator)
      expect(trail(host)).to eq(trail(dashboard))
      expect(AuditEntry.for_target(host).chronological.last).to have_attributes(action: Audit::Actions::HOST_RETIRED, actor_type: "service_credential")
      heartbeat(agent_credential)
      expect_error(:unauthorized, "unauthorized")
    end

    it "refuses another hostname with 422 hostname_mismatch, and a retired host with 409 host_retired, changing nothing" do
      host, = own_enrolled_host
      before = footprint(host)
      op_post("/hosts/#{host.id}/retire", { "hostname" => "vm-02.example.lan" })
      expect_operator_error(:unprocessable_content, "hostname_mismatch")
      expect(json.to_json).not_to include("vm-01")
      expect(footprint(host)).to eq(before)
      op_post("/hosts/#{host.id}/retire", {})
      expect_operator_error(:bad_request, "validation_failed")
      host.retire!(actor: Audit::SYSTEM)
      before = footprint(host)
      op_post("/hosts/#{host.id}/retire", { "hostname" => "vm-01.example.lan" })
      expect_operator_error(:conflict, "host_retired")
      expect(footprint(host)).to eq(before)
    end

    it "retires a pending host that never enrolled" do
      preregister
      op_post("/hosts/#{json.dig('host', 'id')}/retire", { "hostname" => "vm-01.example.lan" })
      expect(response).to have_http_status(:ok)
      expect(json.dig("host", "enrollment_state")).to eq("retired")
    end
  end

  describe "reads" do
    it "shows any host, retired included, with managed and without the machine identifier" do
      host, agent_credential = own_enrolled_host
      host.update_columns(reported_machine_id: "0123456789abcdef0123456789abcdef")
      AgentCredential.where(host:).update_all(machine_id: "0123456789abcdef0123456789abcdef")
      heartbeat(agent_credential)
      theirs = create(:host, :retired)
      reader = ServiceCredentials.create!(name: "Reader", scopes: %w[hosts:read], expiry: "90d", actor: Audit::SYSTEM)
      op_get("/hosts/#{host.id}")
      expect(response).to have_http_status(:ok)
      expect_contract("host.response")
      expect(json["host"]).to include("enrollment_state" => "active", "liveness" => "online", "agent_version" => "0.1.0", "managed" => true)
      expect(json["host"]["first_seen_at"]).to be_present
      expect(json["host"]["last_seen_at"]).to be_present
      expect(response.body).not_to include("0123456789abcdef")
      op_get("/hosts/#{host.id}", as: reader.plaintext)
      expect(json.dig("host", "managed")).to be(false)
      op_get("/hosts/#{theirs.id}")
      expect(json["host"]).to include("enrollment_state" => "retired", "managed" => false, "liveness" => nil)
      op_get("/hosts/999999999")
      expect_operator_error(:not_found, "not_found")
      expect(AuditEntry.where(actor_type: "service_credential", action: Audit::Actions::HOST_CREATED).count).to eq(1) # reads write no entry
    end

    it "shows liveness only for an active host: null for a revoked or retired one that kept its heartbeat row" do
      revoked, revoked_agent = own_enrolled_host
      retired, retired_agent = own_enrolled_host("vm-02.example.lan")
      [ revoked_agent, retired_agent ].each { |agent| heartbeat(agent) }
      revoked.revoke!(actor: Audit::SYSTEM)
      retired.retire!(actor: Audit::SYSTEM)
      [ revoked, retired ].each do |host|
        expect(HostLiveness.where(host_id: host.id)).to exist # the row is kept; only the read hides it
        op_get("/hosts/#{host.id}")
        expect(json["host"]["liveness"]).to be_nil
        expect(json["host"]["last_seen_at"]).to be_present
      end
    end

    it "lists by hostname: required, exact after normalisation, without retired hosts unless asked, 50 a page with a cursor" do
      ids = Array.new(52) { create(:host, hostname: "vm-01.example.lan").id }
      retired = create(:host, :retired, hostname: "vm-01.example.lan")
      create(:host, hostname: "vm-011.example.lan")
      op_get("/hosts", { hostname: "VM-01.example.lan." })
      expect(response).to have_http_status(:ok)
      expect_contract("hosts.response")
      expect(json["hosts"].pluck("id")).to eq(ids.first(50))
      expect(json["next_after"]).to eq(ids[49])
      op_get("/hosts", { hostname: "vm-01.example.lan", after: json["next_after"] })
      expect(json["hosts"].pluck("id")).to eq(ids.last(2))
      expect(json["next_after"]).to be_nil
      op_get("/hosts", { hostname: "vm-01.example.lan", after: ids.last, include_retired: "true" })
      expect(json["hosts"].pluck("id")).to eq([ retired.id ])
      op_get("/hosts", { hostname: "vm-01.example.lan", after: ids.last, include_retired: "false" })
      expect(json["hosts"]).to eq([])
      op_get("/hosts", { hostname: "nothing.example.lan" })
      expect(json).to eq("hosts" => [], "next_after" => nil)
    end

    it "refuses a list without hostname or with an unknown parameter (422), and a bad cursor or flag (400)" do
      [ {}, { hostname: " " }, { hostname: [ "a" ] } ].each do |params|
        op_get("/hosts", params)
        expect_operator_error(:unprocessable_content, "invalid_request")
      end
      op_get("/hosts", { hostname: "vm-01.example.lan", include_retire: "true" })
      expect_operator_error(:unprocessable_content, "invalid_request")
      expect(json.dig("error", "message")).to include("include_retire")
      [ { after: "x" }, { after: "-1" }, { include_retired: "yes" } ].each do |params|
        op_get("/hosts", params.merge(hostname: "vm-01.example.lan"))
        expect_operator_error(:bad_request, "validation_failed")
      end
    end

    it "refuses a hostname no host could have with 400, before any query: a NUL, over 253 characters, or not RFC 1123" do
      [ "a\u0000b.example.lan", "#{'a' * 60}.#{'b' * 60}.#{'c' * 60}.#{'d' * 60}.example.lan", "under_score.example.lan" ].each do |hostname|
        statements = []
        callback = ->(*, payload) { statements << payload[:sql] if payload[:sql].include?("FROM \"hosts\"") }
        ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { op_get("/hosts", { hostname: }) }
        expect_operator_error(:bad_request, "validation_failed")
        expect(statements).to be_empty
      end
      op_get("/hosts", { hostname: "a" * 253 }) # the longest a label rule allows is still refused by the label length
      expect_operator_error(:bad_request, "validation_failed")
    end

    it "answers a malformed query string with the JSON 400, and still an empty 404 on the dashboard hostname" do
      [ "hostname=vm-01.example.lan&hostname[]=b", "hostname=%ff", "hostname=%C3%28" ].each do |query|
        get "/api/operator/v1/hosts?#{query}", headers: api_headers(credential)
        expect_operator_error(:bad_request, "validation_failed")
        expect(json.dig("error", "message")).to eq("The query string is malformed.")
        expect(json.dig("error", "request_id")).to eq(response.headers["X-Request-Id"])
      end
      host! dashboard_host
      get "/api/operator/v1/hosts?hostname=%ff", headers: api_headers(credential)
      expect(response).to have_http_status(:not_found)
      expect(response.body).to eq("")
    end

    it "needs hosts:read" do
      writer = ServiceCredentials.create!(name: "Writer", scopes: %w[hosts:preregister], expiry: "90d", actor: Audit::SYSTEM)
      op_get("/hosts", { hostname: "vm-01.example.lan" }, as: writer.plaintext)
      expect_operator_error(:forbidden, "scope_required")
      op_get("/hosts/1", as: writer.plaintext)
      expect_operator_error(:forbidden, "scope_required")
    end
  end

  it "never writes a token or the secret to the log" do
    token = nil
    log = captured_log do
      preregister
      token = json.dig("enrollment_token", "token")
      op_post("/hosts/#{json.dig('host', 'id')}/enrollment_token")
    end
    expect(log).to include("/api/operator/v1/hosts")
    expect(log).not_to include(token)
    expect(log).not_to include(json.dig("enrollment_token", "token"))
    expect(log).not_to include(credential.split(".", 2).last)
  end
end
