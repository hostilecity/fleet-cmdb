module Enrollment
  # Issues an enrollment token for a host and returns the plaintext once (DEC-04, P1-S05).
  #
  # For an active or revoked host this starts re-enrollment (FR-1.1: -> pending). An active host's credential
  # keeps working until the new token is redeemed. Any earlier unredeemed token for the host, and any approved
  # but uncollected onboarding re-enrollment of it, is expired, so only the newest path works.
  #
  # require: :pending_never_enrolled refuses, with HostEnrolled, a host that has enrolled (Host#enrolled_before?),
  # checked after the row lock (redemption takes it first too), so a caller that skipped the TOTP step-up because the
  # host had never enrolled cannot re-enroll one that enrolled a moment ago (#344).
  #
  # require: :active refuses, with HostNotActive, a host that is not active (pending, revoked), checked after the same
  # lock: the operator API's hosts:reenroll may start the re-enrollment of its own active host only, never take a token
  # from a host an operator has just revoked or moved to pending (OP-HOSTS #347, ADR 0033, threat model K2, K4).
  class IssueToken
    class HostRetired < StandardError; end
    class HostEnrolled < StandardError; end
    class HostNotActive < StandardError; end

    def self.call(...) = new(...).call

    # When the token #call issued expires (nil before #call), for a caller that shows it, such as the operator API.
    attr_reader :expires_at

    REQUIREMENTS = %i[pending_never_enrolled active].freeze

    def initialize(host:, actor:, ttl: Rails.configuration.x.enrollment.token_ttl, require: nil)
      raise ArgumentError, "unknown requirement #{require.inspect}" unless require.nil? || REQUIREMENTS.include?(require)

      @host = host
      @actor = actor
      @ttl = ttl
      @require = require
    end

    def call
      Host.transaction(requires_new: true) do
        @host.lock!
        raise HostRetired, "retired hosts cannot be enrolled" if @host.retired?
        raise HostEnrolled, "the host has enrolled; a new token needs the step-up" if @require == :pending_never_enrolled && @host.enrolled_before?
        raise HostNotActive, "only an active host can be re-enrolled this way" if @require == :active && @host.enrollment_state != "active"

        transitioning = @host.supersede_enrollment_paths!(actor: @actor)
        issued = EnrollmentToken.issue!(host: @host, ttl: @ttl)
        @expires_at = issued.record.expires_at
        Audit.record(actor: @actor, action: Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED, target: @host,
                     changes: { "expires_at" => [ nil, issued.record.expires_at ] })
        # A new or pending host changes no state here, but open dashboards show its row, counts, and token
        # expiry, so they refresh too (review of #63). A transition above has already asked for that.
        FleetBroadcast.hosts_changed([ @host.id ]) unless transitioning
        issued.plaintext
      end
    end
  end
end
