module OperatorApi
  module V1
    # Foundation for every /api/operator/v1 endpoint (OP-CREDS #346, OP-S02, ADR 0033). Served on the private agent
    # hostname only: HostSeparation refuses every /api path elsewhere, and the routes are inside the agent-host constraint.
    #
    # In this order, for every request:
    # 1. The failed-authentication lockout per client address (FR-S.2, S-5), with counters of its own (OperatorApi), so a
    #    client probing this API from an agent's address cannot lock that agent out, and the reverse. A key id that
    #    authenticated here recently still passes, so a client sharing the tool's address cannot lock the tool out.
    # 2. Authentication: `Authorization: Bearer <key_id>.<secret>`, compared in constant time (ServiceCredential.authenticate).
    #    Missing, malformed, unknown, wrong, expired, and revoked credentials all get the same 401.
    # 3. The per-credential rate limit: writes and reads apart (FLEET_OPERATOR_API_WRITE_LIMIT_PER_MINUTE, 10;
    #    FLEET_OPERATOR_API_RATE_LIMIT_PER_MINUTE, 120), in this process's memory; over it, 429 with Retry-After.
    # 4. The scope check (403 scope_required), before any lookup, so a credential without the scope learns nothing about
    #    which ids exist. Every action declares its scope; an action that declares none is refused (fail closed).
    # 5. The body of an action that declares a schema (validates_operator_body_with), validated against
    #    docs/api/operator/schemas with unknown fields refused (422 invalid_request, naming the field), before any
    #    transaction: a malformed write never takes a connection or the credential's lock (review of #349).
    # 6. For writes: the action in one transaction that first locks the credential's row FOR SHARE and re-checks it
    #    (OperatorApi::Write) before the action locks any host, so a replace cannot interleave with it (OP-CREDS "Lock
    #    order"). A credential revoked or replaced meanwhile gets 401, nothing written. Hosts are found through
    #    ServiceCredential#managed_hosts, the credential's lineage, so a successor manages its predecessors' hosts.
    # 7. After the request (and after any transaction has committed): the credential's last use, at most every 5 minutes
    #    or at once from a new address, in its own statement.
    #
    # There is no path to tasks, rules, releases, rollouts, settings, operators, or any agent (DEC-14): this API's
    # endpoints are only those its controllers declare with a scope from ServiceCredential::SCOPES.
    class BaseController < Api::V1::BaseController
      self.enforces_minimum_agent_version = false # no agent calls this API

      FAILED_AUTH_KEY = "failed-auth:%s".freeze
      FAILED_AUTH_KEY_ID = "failed-auth-key:%s".freeze
      SCHEMA_VERSION = 1

      # { "action" => "scope" }, the actions that write, and { "action" => "schema name" }; declared by each controller.
      class_attribute :action_scopes, default: {}.freeze
      class_attribute :write_actions, default: [].freeze
      class_attribute :body_schemas, default: {}.freeze

      # Declares the scope the given actions need. write: true makes them writes (the write limit, unknown fields refused,
      # one transaction under the credential's share lock).
      def self.requires_scope(scope, *actions, write: false)
        raise ArgumentError, "unknown scope #{scope.inspect}" unless ServiceCredential::SCOPES.include?(scope)

        self.action_scopes = action_scopes.merge(actions.to_h { |action| [ action.to_s, scope ] }).freeze
        self.write_actions = (write_actions | actions.map(&:to_s)).freeze if write
      end

      # Validates the body of the given actions against docs/api/operator/schemas/v1/<name>.schema.json, refusing unknown
      # fields, and exposes it as #payload. Checked by the base, after the scope check and before the write's transaction.
      def self.validates_operator_body_with(schema_name, only:)
        self.body_schemas = body_schemas.merge(Array(only).to_h { |action| [ action.to_s, schema_name ] }).freeze
      end

      before_action :refuse_after_failed_authentications, except: :not_found
      before_action :authenticate_service_credential!, except: :not_found
      # Wraps everything after it, so the last use is written whatever the outcome once authenticated (a refused scope
      # from a new address shows at once), and after a write's transaction has committed.
      around_action :record_credential_use, except: :not_found
      limits_rate "operator_write", OperatorApi.config.write_rate_limit, by: -> { current_credential.key_id },
                                                                          store: OperatorApi.write_rate_limiter, if: :write_action?, except: :not_found
      limits_rate "operator_read", OperatorApi.config.rate_limit, by: -> { current_credential.key_id },
                                                                  store: OperatorApi.read_rate_limiter, unless: :write_action?, except: :not_found
      before_action :require_scope!, except: :not_found
      before_action :validate_operator_body, except: :not_found
      around_action :in_credential_transaction, if: :write_action?, except: :not_found

      private

      attr_reader :current_credential

      def write_action? = write_actions.include?(action_name)

      def validate_operator_body
        schema = body_schemas[action_name]
        @payload = validated_operator_body(schema) if schema
      end

      # A response that carries a one-time enrollment token (OP-HOSTS): in the body only, once, never cached.
      def render_with_token(body, status:)
        response.headers["Cache-Control"] = "no-store"
        render json: body, status:
      end

      # The agent API's envelope; 409 host_exists also names the existing host (error.host_id, OP-HOSTS #347).
      def render_api_error(error)
        return super unless error.is_a?(OperatorApi::HostExists)

        render json: { error: { code: error.code, message: error.message, request_id: request.request_id, host_id: error.host_id } }, status: error.status
      end

      def authenticate_service_credential!
        @current_credential = ServiceCredential.authenticate(request.authorization) or failed_authentication!
        OperatorApi.recent_credentials.remember(current_credential.key_id, expires_in: AgentApi::RECENT_CREDENTIAL_TTL)
      end

      def require_scope!
        scope = action_scopes[action_name]
        raise OperatorApi::ScopeRequired unless scope && current_credential.scope?(scope)
      end

      # Last use, written after the action and its transaction, even when the request is refused after authentication.
      def record_credential_use
        yield
      ensure
        current_credential&.record_use!(request.remote_ip)
      end

      # The write's transaction (OperatorApi::Write): the credential's row FOR SHARE, re-checked, before the action locks
      # anything else.
      def in_credential_transaction
        OperatorApi::Write.run(current_credential.id) do |credential|
          @current_credential = credential
          yield
        end
      end

      # The body as the agent API reads it (size limit, JSON only, no long numbers), then validated against this API's
      # schema. Unknown fields are refused (422 invalid_request), not ignored as the agent API does (ADR 0033, OP-S02).
      def validated_operator_body(schema_name)
        data = parse_body
        unknown = OperatorApi::Schema.undeclared_pointers(schema_name, SCHEMA_VERSION, data)
        if unknown.any?
          details = unknown.first(64).map { |pointer| { "pointer" => pointer.gsub(/[[:cntrl:]]/, "").truncate(256), "problem" => "unknown field" } }
          raise OperatorApi::InvalidRequest.new("Unknown field: #{details.first['pointer']}.", details:)
        end
        errors = OperatorApi::Schema.errors(schema_name, SCHEMA_VERSION, data)
        raise AgentApi::ValidationFailed.new(details: errors) if errors.any?

        data
      end

      def refuse_after_failed_authentications
        limit = AgentApi.config.failed_auth_rate_limit
        limiter = OperatorApi.failed_auth_rate_limiter
        return if limiter.count(format(FAILED_AUTH_KEY, client_address), touch: true) < limit[:to]
        return if recent_key_id && limiter.count(format(FAILED_AUTH_KEY_ID, recent_key_id)) < limit[:to]

        rate_limited!(limit[:within])
      end

      def failed_authentication!
        within = AgentApi.config.failed_auth_rate_limit[:within]
        OperatorApi.failed_auth_rate_limiter.increment(format(FAILED_AUTH_KEY, client_address), 1, expires_in: within)
        OperatorApi.failed_auth_rate_limiter.increment(format(FAILED_AUTH_KEY_ID, recent_key_id), 1, expires_in: within) if recent_key_id
        raise AgentApi::Unauthorized
      end

      # The header's key id, read without the database, if it authenticated in this process recently; otherwise nil.
      def recent_key_id
        return @recent_key_id if defined?(@recent_key_id)

        key_id = ServiceCredential.key_id_from(request.authorization)
        @recent_key_id = key_id if key_id && OperatorApi.recent_credentials.live?(key_id)
      end

      # The client's IPv4 address, or its IPv6 /64, as the agent API counts it.
      def client_address
        @client_address ||= begin
          ip = IPAddr.new(request.remote_ip)
          ip = ip.native if ip.ipv4_mapped?
          ip.ipv6? ? "#{ip.mask(64)}/64" : ip.to_s
        rescue IPAddr::Error
          request.remote_ip.to_s
        end
      end
    end
  end
end
