# Shared pieces of the operator API (/api/operator/v1, ADR 0033, FR-S.6, OP-CREDS #346): settings, the in-memory
# counters, schemas, and the errors only this API has. Its error envelope, body parsing, and digests are the agent API's
# (AgentApi), so both APIs answer alike (DEC-08).
#
# Every counter here is its own: the operator API's failed-authentication lockout never counts against an agent's
# address and the agent API's never against the operator API's, and a service credential's reads and writes are
# limited apart from any agent credential (OP-S02). All of them are per process, like the agent API's (FR-S.2,
# threat model V4, V11).
module OperatorApi
  module_function

  def config = Rails.configuration.x.operator_api

  LIMITERS = Mutex.new
  # Service credentials are few (a tool or two); this bounds the per-credential counters all the same.
  MAX_CREDENTIALS = 1_000

  # Per credential, reads (FLEET_OPERATOR_API_RATE_LIMIT_PER_MINUTE) and writes (FLEET_OPERATOR_API_WRITE_LIMIT_PER_MINUTE).
  def read_rate_limiter
    @read_rate_limiter || LIMITERS.synchronize { @read_rate_limiter ||= AgentApi::RateLimiter.new(max_keys: MAX_CREDENTIALS) }
  end

  def write_rate_limiter
    @write_rate_limiter || LIMITERS.synchronize { @write_rate_limiter ||= AgentApi::RateLimiter.new(max_keys: MAX_CREDENTIALS) }
  end

  # Failed authentications per client address (S-5), apart from the agent API's.
  def failed_auth_rate_limiter
    @failed_auth_rate_limiter || LIMITERS.synchronize { @failed_auth_rate_limiter ||= AgentApi::RateLimiter.new(max_keys: AgentApi::FAILED_AUTH_MAX_ADDRESSES) }
  end

  # The service credential key ids that authenticated in this process within AgentApi::RECENT_CREDENTIAL_TTL, apart from
  # the agent API's: a request carrying one passes its address's lockout (review of #211).
  def recent_credentials
    @recent_credentials || LIMITERS.synchronize { @recent_credentials ||= AgentApi::RateLimiter.new(max_keys: MAX_CREDENTIALS) }
  end

  def limiters = [ read_rate_limiter, write_rate_limiter, failed_auth_rate_limiter, recent_credentials ]

  # Errors only the operator API has, rendered in the agent API's envelope (docs/api/operator/README.md).
  ScopeRequired = AgentApi.error(:forbidden, "scope_required", "This credential does not have the scope this endpoint needs.")
  # An unknown field on a write (the one difference from DEC-08): a typo fails loudly instead of being dropped.
  InvalidRequest = AgentApi.error(:unprocessable_content, "invalid_request", "The request has a field this endpoint does not take.")
  # An unknown id and a host the credential may not act on get this one response, so ids cannot be probed (OP-HOSTS).
  NotFound = AgentApi.error(:not_found, "not_found", "No such resource.")
  TooManyPendingHosts = AgentApi.error(:conflict, "too_many_pending_hosts",
                                       "This credential already has the most never-enrolled pending hosts it may have. Enroll or retire some first.")

  # OP-HOSTS (#347): the host endpoints' state checks, each made after the host row lock (docs/api/operator/README.md).
  HostEnrolled = AgentApi.error(:conflict, "host_enrolled",
                                "This host has enrolled, so a new token would re-enroll it. Only the hosts:reenroll scope can do that, " \
                                "for an active host (POST /hosts/:id/reenroll). Nothing was done.")
  HostNotActive = AgentApi.error(:conflict, "host_not_active",
                                 "Only an active host can be re-enrolled through the API. A pending, revoked, or retired host is handled in the dashboard. " \
                                 "Nothing was done.")
  HostRetired = AgentApi.error(:conflict, "host_retired", "This host is retired. Nothing was done.")
  HostnameMismatch = AgentApi.error(:unprocessable_content, "hostname_mismatch",
                                    "The hostname in the body is not this host's. Check the host id. Nothing was done.")

  # 409 host_exists: a host that is not retired has the hostname (one host per hostname, for the API; owner, 2026-12-04).
  # The body names that host's id (error.host_id), so a client whose request timed out can find its host and, if it is
  # its own and never enrolled, ask for a new token.
  class HostExists < AgentApi::Error
    self.status = :conflict
    self.code = "host_exists"
    self.default_message = "A host that is not retired already has this hostname; host_id names it. Nothing was created."

    attr_reader :host_id

    def initialize(host_id)
      super()
      @host_id = host_id
    end
  end
end
