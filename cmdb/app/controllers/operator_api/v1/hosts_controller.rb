module OperatorApi
  module V1
    # Pre-register, read, re-enroll, and retire hosts through the operator API (OP-HOSTS #347, ADR 0033, FR-S.6; threat
    # model K2 to K6). The base runs the lockout, authentication, the limits, the scope check, and the body check first,
    # and each write in one transaction under the credential's share lock (OperatorApi::Write).
    #
    # - Writes on an existing host find it only among the credential's managed hosts (its lineage's,
    #   ServiceCredential#managed_hosts). Any other host gets the same 404 as an unknown id.
    # - Every state check is made after the host row is locked, in the transaction that makes the change: for a token,
    #   inside Enrollment::IssueToken (require: :pending_never_enrolled or :active), for retire here, after host.lock!.
    # - The effects are the dashboard's own services (Host.register!, Enrollment::IssueToken, Host#retire!) with the
    #   credential as actor, so the state and audit entries are the dashboard's.
    # - A token is in the response body only, once, with Cache-Control: no-store. No agent credential is ever returned,
    #   and reads never include the machine identifier.
    class HostsController < BaseController
      PAGE_SIZE = 50
      # hostname, include_retired, after: anything else in a list's query is refused, so a typo fails loudly.
      LIST_PARAMETERS = %w[hostname include_retired after].freeze
      CURSOR = /\A\d{1,18}\z/
      # Advisory lock keys, taken only by pre-registration, in this order, after the credential's share lock: the
      # lineage's (so the pending-host cap is exact under concurrent requests) and then the hostname's (so two requests
      # cannot both find it free).
      LINEAGE_LOCK = "operator_api:preregister:lineage:%d".freeze
      HOSTNAME_LOCK = "operator_api:preregister:hostname:%s".freeze
      # A field the model refuses, as the 400's detail says it (fixed text, never the value sent).
      FIELD_RULES = {
        "name" => "must be 1 to 100 characters, without control characters",
        "hostname" => "must be a hostname of RFC 1123 labels, at most 253 characters",
        "description" => "must be at most 1,000 characters, without control characters other than whitespace",
        "notes" => "must be at most 10,000 characters, without control characters other than whitespace",
        "tags" => "must be at most 20 tags, each 1 to 32 lowercase letters, digits, - or _, starting with a letter or digit"
      }.freeze

      requires_scope "hosts:preregister", :create, :enrollment_token, write: true
      requires_scope "hosts:reenroll", :reenroll, write: true
      requires_scope "hosts:retire", :retire, write: true
      requires_scope "hosts:read", :index, :show
      validates_operator_body_with "preregister.request", only: :create
      validates_operator_body_with "enrollment-token.request", only: :enrollment_token
      validates_operator_body_with "reenroll.request", only: :reenroll
      validates_operator_body_with "retire.request", only: :retire

      # POST /hosts: a pending host and its one-time token, as the dashboard's pre-registration (FR-S.1), refused when
      # a host that is not retired has the hostname (409 host_exists, with its id) or the credential is at its cap of
      # never-enrolled pending hosts (409 too_many_pending_hosts).
      def create
        attributes = payload.slice(*Host::EDITABLE_ATTRIBUTES)
        check_host_fields!(attributes)
        hostname = Host.normalize_hostname(attributes["hostname"])
        advisory_lock(format(LINEAGE_LOCK, current_credential.lineage_id))
        advisory_lock(format(HOSTNAME_LOCK, hostname))
        # The hostname first: a client retrying a request that timed out learns its host's id even at the cap.
        existing = Host.in_fleet.where(hostname:).order(:id).pick(:id)
        raise OperatorApi::HostExists.new(existing) if existing
        raise OperatorApi::TooManyPendingHosts if current_credential.pending_host_cap_reached?

        host = Host.register!(attributes, actor: current_credential, created_by_service_credential: current_credential)
        token = Enrollment::IssueToken.call(host:, actor: current_credential)
        render_token(host, token, status: :created)
      end

      # POST /hosts/:id/enrollment_token: a new token for the credential's own pending host that has never enrolled; its
      # earlier tokens expire. A host that has ever had an agent credential is 409 host_enrolled: only hosts:reenroll
      # may hand over an enrolled host's identity.
      def enrollment_token
        host = managed_host
        token = Enrollment::IssueToken.call(host:, actor: current_credential, require: :pending_never_enrolled)
        render_token(host, token, status: :created)
      rescue Enrollment::IssueToken::HostEnrolled
        raise OperatorApi::HostEnrolled
      rescue Enrollment::IssueToken::HostRetired
        raise OperatorApi::HostRetired
      end

      # POST /hosts/:id/reenroll: the dashboard's "Issue one-time token" for the credential's own active host, which
      # starts its re-enrollment (threat model K2). Pending, revoked, and retired hosts are 409 host_not_active.
      def reenroll
        host = managed_host
        token = Enrollment::IssueToken.call(host:, actor: current_credential, require: :active)
        render_token(host, token, status: :created)
      rescue Enrollment::IssueToken::HostNotActive, Enrollment::IssueToken::HostRetired
        raise OperatorApi::HostNotActive
      end

      # POST /hosts/:id/retire: retires the credential's own host and revokes its agent credential, as the dashboard
      # does. The body's hostname must be the host's (threat model K5), checked under the lock with the state.
      def retire
        host = managed_host
        host.lock!
        raise OperatorApi::HostRetired if host.retired?
        raise OperatorApi::HostnameMismatch unless Host.normalize_hostname(payload["hostname"]) == host.hostname

        host.retire!(actor: current_credential)
        render json: { host: host_json(host) }
      end

      # GET /hosts?hostname=: the hosts with that hostname (normalised), by id, PAGE_SIZE at a time after the cursor.
      # Never the fleet: hostname is required. Retired hosts only with include_retired=true.
      def index
        hostname, include_retired, after = list_parameters
        scope = Host.where(hostname:)
        scope = scope.in_fleet unless include_retired
        scope = scope.where(Host.arel_table[:id].gt(after)) if after
        hosts = scope.order(:id).limit(PAGE_SIZE + 1).includes(:liveness).to_a
        page = hosts.first(PAGE_SIZE)
        render json: { hosts: page.map { |host| host_json(host) }, next_after: hosts.size > PAGE_SIZE ? page.last.id : nil }
      end

      # GET /hosts/:id: any host, retired included.
      def show
        host = Host.includes(:liveness).find_by(id: params[:id]) or raise OperatorApi::NotFound
        render json: { host: host_json(host) }
      end

      private

      # The credential's own host, or the 404 an unknown id gets. The lineage never changes (hosts_guard), so the lookup
      # needs no lock; the state is checked after the row lock by the action.
      def managed_host = current_credential.managed_hosts.find_by(id: params[:id]) || raise(OperatorApi::NotFound)

      def render_token(host, token, status:)
        record = host.enrollment_tokens.redeemable.order(id: :desc).first
        render_with_token({ host: host_json(host.reload), enrollment_token: { token:, expires_at: record.expires_at.utc.iso8601 } }, status:)
      end

      # What a tool may read (OP-HOSTS "Read response"): never the machine identifier or anything about a credential.
      # Liveness is an active host's only, null before its first heartbeat.
      def host_json(host)
        {
          id: host.id, name: host.name, hostname: host.hostname, enrollment_state: host.enrollment_state,
          liveness: host.enrollment_state == "active" ? host.liveness_status : nil, agent_version: host.agent_version,
          first_seen_at: host.first_seen_at&.utc&.iso8601, last_seen_at: host.last_seen_at&.utc&.iso8601, tags: host.tags,
          managed: host.created_by_lineage_id.present? && host.created_by_lineage_id == current_credential.lineage_id
        }
      end

      # The model's own validation, before any lock, as a 400 that names each field with a fixed rule.
      def check_host_fields!(attributes)
        probe = Host.new(attributes)
        return if probe.valid?

        details = (probe.errors.attribute_names.map(&:to_s) & FIELD_RULES.keys).map { |field| { "pointer" => "/#{field}", "problem" => FIELD_RULES.fetch(field) } }
        raise AgentApi::ValidationFailed.new(details:)
      end

      def list_parameters
        query = request.query_parameters
        unknown = query.keys - LIST_PARAMETERS
        raise OperatorApi::InvalidRequest.new("Unknown query parameter: #{unknown.first.to_s.gsub(/[[:cntrl:]]/, '').truncate(64)}.") if unknown.any?

        hostname = Host.normalize_hostname(query["hostname"].is_a?(String) ? query["hostname"] : nil)
        raise OperatorApi::InvalidRequest.new("The hostname query parameter is required: this endpoint never lists the fleet.") if hostname.blank?

        include_retired = { nil => false, "false" => false, "true" => true }.fetch(query["include_retired"]) do
          raise AgentApi::ValidationFailed.new("include_retired must be true or false.")
        end
        after = query["after"]
        raise AgentApi::ValidationFailed.new("after must be a host id from next_after.") unless after.nil? || (after.is_a?(String) && after.match?(CURSOR))

        [ hostname, include_retired, after&.to_i ]
      end

      def advisory_lock(key)
        connection = ApplicationRecord.connection
        connection.execute("SELECT pg_advisory_xact_lock(hashtext(#{connection.quote(key)}))")
      end
    end
  end
end
