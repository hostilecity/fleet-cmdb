require "rails_helper"

# Spec-only endpoints on the real base controller, shaped like OP-HOSTS's: a read that looks a host up, a write that
# pre-registers one and returns its token, and an action that declares no scope. OP-HOSTS adds the real endpoints.
module OperatorApi
  module V1
    class ProbesController < BaseController
      requires_scope "hosts:read", :show
      requires_scope "hosts:preregister", :create, :composed, write: true
      validates_operator_body_with "probe.request", only: :create
      validates_operator_body_with "composed.request", only: :composed

      def show
        host = Host.find_by(id: params[:id]) or raise OperatorApi::NotFound
        render json: { id: host.id, hostname: host.hostname }
      end

      def create
        host = Host.register!(payload.slice("name", "hostname", "tags"), actor: current_credential, created_by_service_credential: current_credential)
        token = Enrollment::IssueToken.call(host:, actor: current_credential)
        render_with_token({ id: host.id, enrollment_token: token }, status: :created)
      end

      def composed = head(:created)

      def unscoped = head(:ok)
    end
  end
end

# The /api/operator/v1 boundary (OP-CREDS #346, OP-S02, ADR 0033; threat model K6 to K8).
RSpec.describe "Operator API boundary", type: :request do
  let!(:issued) { ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:read hosts:preregister], expiry: "90d", actor: Audit::SYSTEM) }
  let(:credential) { issued.plaintext }
  let(:address) { "192.0.2.20" }
  let(:wrong) { "svc_EXAMPLEunknownkey0.#{'x' * 43}" }
  let(:operator_error_schema) { JSONSchemer.schema(JSON.parse(Rails.root.join("../docs/api/operator/schemas/v1/error.response.schema.json").read)) }

  around do |example|
    with_routing do |set|
      set.draw do
        scope "api/operator/v1", module: "operator_api/v1" do
          get "probes/:id", to: "probes#show"
          post "probes", to: "probes#create"
          post "composed", to: "probes#composed"
          get "unscoped", to: "probes#unscoped"
          match "*path", to: "base#not_found", via: :all, format: false
        end
        scope "api/v1", module: "api/v1" do
          post "tasks/poll", to: "tasks#poll"
        end
      end
      example.run
    end
  end

  before { allow(OperatorApi::Schema).to receive(:dir).and_return(Rails.root.join("spec/fixtures/operator_api")) }

  def read(id = 1, as: credential, from: address) = get("/api/operator/v1/probes/#{id}", headers: api_headers(as).merge("REMOTE_ADDR" => from))

  def write(body = { "name" => "vm-01", "hostname" => "vm-01.example.lan" }, as: credential, from: address)
    post_api("/api/operator/v1/probes", body, as, headers: { "REMOTE_ADDR" => from })
  end

  def expect_operator_error(status, code)
    expect(response).to have_http_status(status)
    expect(json.dig("error", "code")).to eq(code)
    expect(operator_error_schema.validate(json).to_a).to eq([])
    expect(json.dig("error", "request_id")).to eq(response.headers["X-Request-Id"])
  end

  describe "authentication" do
    it "accepts a usable credential, and refuses a missing, malformed, unknown, wrong, expired, or revoked one alike" do
      host = create(:host)
      read(host.id)
      expect(response).to have_http_status(:ok)
      expect(json).to eq("id" => host.id, "hostname" => host.hostname)
      key_id, secret = credential.split(".", 2)
      bodies = [ nil, "not-a-credential", wrong, "#{key_id}.#{secret.reverse}" ].map do |as|
        read(host.id, as:)
        expect_operator_error(:unauthorized, "unauthorized")
        json["error"].except("request_id")
      end
      travel_to(issued.record.expires_at + 1.second) { read(host.id) }
      expect_operator_error(:unauthorized, "unauthorized")
      bodies << json["error"].except("request_id")
      ServiceCredentials.revoke!(issued.record, actor: Audit::SYSTEM)
      read(host.id)
      expect_operator_error(:unauthorized, "unauthorized")
      bodies << json["error"].except("request_id")
      expect(bodies.uniq.size).to eq(1) # nothing tells which key ids exist or why
    end

    it "accepts a credential that never expires until it is revoked, and refuses it at once after" do
      never = ServiceCredentials.create!(name: "Lab", scopes: %w[hosts:read], expiry: "never", actor: Audit::SYSTEM)
      host = create(:host)
      travel_to(30.years.from_now) { read(host.id, as: never.plaintext) }
      expect(response).to have_http_status(:ok)
      ServiceCredentials.revoke!(never.record, actor: Audit::SYSTEM)
      read(host.id, as: never.plaintext)
      expect_operator_error(:unauthorized, "unauthorized")
    end
  end

  describe "the scope check" do
    it "refuses an endpoint outside the credential's scopes with 403, before any host lookup" do
      reader = ServiceCredentials.create!(name: "Reader", scopes: %w[compliance:read], expiry: "90d", actor: Audit::SYSTEM).plaintext
      expect(Host).not_to receive(:find_by)
      read(create(:host).id, as: reader)
      expect_operator_error(:forbidden, "scope_required")
      read(0, as: reader) # an unknown id gets the same answer: nothing about which ids exist
      expect_operator_error(:forbidden, "scope_required")
      write(as: reader)
      expect_operator_error(:forbidden, "scope_required")
      expect(Host.count).to eq(1)
    end

    it "refuses an action that declares no scope, whatever the credential holds (fail closed)" do
      all = ServiceCredentials.create!(name: "All", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM).plaintext
      get "/api/operator/v1/unscoped", headers: api_headers(all)
      expect_operator_error(:forbidden, "scope_required")
    end

    it "answers an unknown id with 404 not_found after the scope check" do
      read(0)
      expect_operator_error(:not_found, "not_found")
    end
  end

  describe "writes" do
    it "creates in one transaction under the credential's share lock, and returns the token once, no-store" do
      statements = []
      callback = ->(*, payload) { statements << payload[:sql] unless payload[:name] == "SCHEMA" }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { write }
      expect(response).to have_http_status(:created)
      expect(response.headers["Cache-Control"]).to eq("no-store")
      expect(json["enrollment_token"]).to be_present
      host = Host.find(json["id"])
      expect(host.created_by_service_credential).to eq(issued.record)
      first_write = statements.index { |sql| sql.match?(/\A\s*(INSERT|UPDATE|SELECT .* FOR UPDATE)/i) && !sql.include?("service_credentials") }
      share_lock = statements.index { |sql| sql.include?("service_credentials") && sql.include?("FOR SHARE") }
      expect(share_lock).to be < first_write # the credential before any host
      entry = AuditEntry.where(action: Audit::Actions::HOST_CREATED, target_id: host.id).sole
      expect([ entry.actor_type, entry.actor_id ]).to eq([ "service_credential", issued.record.id ])
    end

    it "refuses an unknown field with 422 naming it, and a wrong type with 400, writing nothing" do
      write({ "name" => "vm-01", "hostname" => "vm-01.example.lan", "tag" => "web" })
      expect_operator_error(:unprocessable_content, "invalid_request")
      expect(json.dig("error", "message")).to eq("Unknown field: /tag.")
      expect(json.dig("error", "details")).to eq([ { "pointer" => "/tag", "problem" => "unknown field" } ])
      write({ "name" => "vm-01", "hostname" => 7 })
      expect_operator_error(:bad_request, "validation_failed")
      write("{not json")
      expect_operator_error(:bad_request, "validation_failed")
      expect(Host.count).to eq(0)
    end

    it "checks the body before the write's transaction: a malformed write takes no lock and opens no transaction" do
      statements = []
      callback = ->(*, payload) { statements << payload[:sql] unless payload[:name] == "SCHEMA" }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { write({ "name" => "vm-01", "hostname" => "vm-01.example.lan", "tag" => "web" }) }
      expect_operator_error(:unprocessable_content, "invalid_request")
      expect(statements.grep(/FOR SHARE/)).to be_empty
      expect(statements.grep(/\A\s*(SAVEPOINT|BEGIN)/)).to be_empty
    end

    it "fails loudly, not open, on a schema whose fields the unknown-field check cannot follow" do
      post_api("/api/operator/v1/composed", { "name" => "x", "anything" => 1 }, credential, headers: { "REMOTE_ADDR" => address })
      expect_operator_error(:internal_server_error, "internal_error")
      expect(OperatorApi::Schema.unfollowed_keywords({ "properties" => { "allOf" => { "type" => "string" }, "x" => { "$ref" => "#/a" } }, "oneOf" => [] }))
        .to contain_exactly("$ref", "oneOf") # a property named allOf is a field, not the keyword
      array = { "type" => "array", "prefixItems" => [ { "type" => "object" } ], "contains" => {}, "unevaluatedItems" => false }
      expect(OperatorApi::Schema.unfollowed_keywords(array)).to contain_exactly("prefixItems", "contains", "unevaluatedItems")
      expect(OperatorApi::Schema.unfollowed_keywords({ "items" => [ { "type" => "object" } ] })).to eq([ "items" ]) # the old tuple form
      expect(OperatorApi::Schema.unfollowed_keywords({ "items" => { "type" => "object", "properties" => {} } })).to eq([])
    end

    it "refuses with 401 and writes nothing when the credential was revoked or replaced after authentication" do
      allow(ServiceCredential).to receive(:lock_for_write).and_wrap_original do |original, id, **options|
        ServiceCredential.where(id:).update_all(revoked_at: Time.current) # as a replace that committed meanwhile
        original.call(id, **options)
      end
      write
      expect_operator_error(:unauthorized, "unauthorized")
      expect(Host.count).to eq(0)
      expect(AuditEntry.where(actor_type: "service_credential").count).to eq(0)
    end
  end

  describe "limits" do
    it "limits writes per credential (10 a minute) apart from reads, with 429 and Retry-After" do
      limit = OperatorApi.config.write_rate_limit[:to]
      expect(limit).to eq(10)
      limit.times { |i| write({ "name" => "vm-#{i}", "hostname" => "vm-#{i}.example.lan" }) }
      expect(response).to have_http_status(:created)
      write({ "name" => "vm-x", "hostname" => "vm-x.example.lan" })
      expect_operator_error(:too_many_requests, "rate_limited")
      expect(response.headers["Retry-After"]).to eq("60")
      expect(Host.count).to eq(limit)
      read(Host.first.id) # reads have their own count
      expect(response).to have_http_status(:ok)
    end

    it "limits reads per credential (120 a minute), apart from any agent credential's" do
      limit = OperatorApi.config.rate_limit[:to]
      expect(limit).to eq(120)
      host = create(:host)
      limit.times { read(host.id) }
      expect(response).to have_http_status(:ok)
      read(host.id)
      expect_operator_error(:too_many_requests, "rate_limited")
      expect(AgentApi.credential_rate_limiter.size).to eq(0)
    end

    it "locks out an address after too many failed authentications, without touching the agent API's counters" do
      limit = AgentApi.config.failed_auth_rate_limit[:to]
      _, agent_credential = enrolled_host
      host = create(:host)
      limit.times { read(host.id, as: wrong) }
      expect_operator_error(:unauthorized, "unauthorized")
      read(host.id) # a valid credential that has not authenticated recently from here waits too
      expect_operator_error(:too_many_requests, "rate_limited")
      expect(response.headers["Retry-After"]).to eq("60")
      expect(AgentApi.failed_auth_rate_limiter.size).to eq(0)
      post_api("/api/v1/tasks/poll", { "schema_version" => 1, "agent_version" => "0.3.0" }, agent_credential, headers: { "REMOTE_ADDR" => address })
      expect(response).to have_http_status(:ok) # the agent at that address is not locked out
      read(host.id, from: "198.51.100.9") # nor is another address
      expect(response).to have_http_status(:ok)
    end

    it "is not locked out by agent API failures from the same address, and a recently used key passes its address's block" do
      limit = AgentApi.config.failed_auth_rate_limit[:to]
      host = create(:host)
      limit.times { post_api("/api/v1/tasks/poll", { "schema_version" => 1, "agent_version" => "0.3.0" }, "fa_EXAMPLEunknownkey000.#{'x' * 43}", headers: { "REMOTE_ADDR" => address }) }
      expect(response).to have_http_status(:too_many_requests).or have_http_status(:unauthorized)
      read(host.id)
      expect(response).to have_http_status(:ok)
      limit.times { read(host.id, as: wrong) } # now this API's own failures from the address
      read(host.id) # the key authenticated here a moment ago, so it still passes
      expect(response).to have_http_status(:ok)
    end

    it "counts a client whose address is not an IP address by what the request gives" do
      allow_any_instance_of(ActionDispatch::Request).to receive(:remote_ip).and_return("unix-socket") # rubocop:disable RSpec/AnyInstance
      AgentApi.config.failed_auth_rate_limit[:to].times { read(1, as: wrong) }
      read(1)
      expect_operator_error(:too_many_requests, "rate_limited")
      expect(OperatorApi.failed_auth_rate_limiter.count("failed-auth:unix-socket")).to eq(AgentApi.config.failed_auth_rate_limit[:to])
    end

    it "counts a recently used key id's own failures, so past the limit it no longer passes its address's block" do
      limit = AgentApi.config.failed_auth_rate_limit[:to]
      host = create(:host)
      read(host.id) # the key id authenticates: recent from now on
      limit.times { read(host.id, as: wrong) } # the address is now locked out
      read(host.id)
      expect(response).to have_http_status(:ok) # the recent key id still passes
      key_id = credential.split(".").first
      limit.times { read(host.id, as: "#{key_id}.#{'y' * 43}") } # its own wrong secrets
      expect(OperatorApi.failed_auth_rate_limiter.count("failed-auth-key:#{key_id}")).to eq(limit)
      read(host.id) # the right secret, from the locked address: refused now
      expect_operator_error(:too_many_requests, "rate_limited")
      read(host.id, from: "198.51.100.40") # from another address, the key id's own count does not refuse it
      expect(response).to have_http_status(:ok)
    end

    it "counts an IPv6 client per /64" do
      limit = AgentApi.config.failed_auth_rate_limit[:to]
      host = create(:host)
      limit.times { |i| read(host.id, as: wrong, from: "2001:db8:1:2::#{i + 1}") }
      read(host.id, from: "2001:db8:1:2::ffff")
      expect_operator_error(:too_many_requests, "rate_limited")
      read(host.id, from: "::ffff:192.0.2.77") # an IPv4-mapped address counts as its IPv4 address
      expect(response).to have_http_status(:ok)
    end
  end

  describe "last use" do
    it "records when and from where after the request and its transaction, even when the scope is refused" do
      baseline = ActiveRecord::Base.connection.open_transactions
      depths = []
      allow_any_instance_of(ServiceCredential).to receive(:record_use!).and_wrap_original do |original, *args| # rubocop:disable RSpec/AnyInstance
        depths << ActiveRecord::Base.connection.open_transactions
        original.call(*args)
      end
      write
      expect(depths).to eq([ baseline ]) # never inside the write's transaction
      expect(issued.record.reload.last_used_from).to eq(address)
      get "/api/operator/v1/unscoped", headers: api_headers(credential).merge("REMOTE_ADDR" => "198.51.100.33")
      expect(issued.record.reload.last_used_from).to eq("198.51.100.33") # a new address shows at once
    end
  end

  describe "logs" do
    it "never writes the secret or a token to the log" do
      token = nil
      log = captured_log do
        write
        token = json.fetch("enrollment_token")
        read(json.fetch("id"))
        read(1, as: wrong)
      end
      expect(log).to include("/api/operator/v1/probes")
      expect(log).not_to include(credential.split(".", 2).last)
      expect(log).not_to include(wrong.split(".").last)
      expect(log).not_to include(token)
      expect(log.lines.grep(/Parameters:/).join).not_to match(/vm-01|enrollment_token|hostname/) # bodies are never logged as parameters
    end
  end
end
