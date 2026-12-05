# Helpers for agent API request specs (P1-API-AUTH).
module AgentApiHelpers
  # An active host with a credential, enrolled through the real flow. Returns [host, plaintext_credential].
  def enrolled_host(**attributes)
    host, token = Enrollment::RegisterHost.call(attributes_for(:host).merge(attributes), actor: Audit::SYSTEM)
    credential = Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    [ host.reload, credential ]
  end

  # Records a heartbeat for an enrolled host through Liveness, as the endpoint does.
  def record_heartbeat(host, agent_time: Time.current, agent_version: "0.1.0")
    Host.transaction do
      Liveness.record_heartbeat!(host_id: host.id, credential_id: host.agent_credentials.active.pick(:id),
                                 agent_version:, agent_schema_version: 1, agent_time:)
    end
  end

  def api_headers(credential = nil)
    { "CONTENT_TYPE" => "application/json" }.tap { |h| h["Authorization"] = "Bearer #{credential}" if credential }
  end

  # POSTs a JSON body (a Hash, or a String sent as it is) to the agent API, with the credential if given.
  def post_api(path, payload, credential = nil, headers: {})
    post path, params: payload.is_a?(String) ? payload : payload.to_json, headers: api_headers(credential).merge(headers)
  end

  def json = response.parsed_body

  def expect_error(status, code)
    expect(response).to have_http_status(status)
    expect(json.dig("error", "code")).to eq(code)
    expect(ApiContract.errors("error.response", "v1", json)).to eq([]), "error body does not match docs/api error.response"
    expect(json.dig("error", "request_id")).to eq(response.headers["X-Request-Id"])
  end

  # Captures everything logged while the block runs.
  def captured_log
    io = StringIO.new
    logger = ActiveSupport::Logger.new(io)
    logger.level = :debug
    Rails.logger.broadcast_to(logger)
    ActiveRecord::Base.logger&.broadcast_to(logger) unless ActiveRecord::Base.logger.equal?(Rails.logger)
    yield
    io.string
  ensure
    Rails.logger.stop_broadcasting_to(logger)
    ActiveRecord::Base.logger&.stop_broadcasting_to(logger) unless ActiveRecord::Base.logger.equal?(Rails.logger)
  end
end

RSpec.configure do |config|
  config.include AgentApiHelpers
  config.include ActiveSupport::Testing::TimeHelpers
  config.before { AgentApi.rate_limit_store.clear }
  config.before { [ AgentApi.credential_rate_limiter, AgentApi.failed_auth_rate_limiter, AgentApi.recent_credentials ].each(&:clear) } # in memory (#191)
  config.before { OperatorApi.limiters.each(&:clear) } # the operator API's own counters (OP-CREDS #346)
  # Per-process state (#189): a test's settings must not reach the next test through the cache.
  config.before { SettingsCache.clear }
end
