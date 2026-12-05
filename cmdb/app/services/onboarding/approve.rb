module Onboarding
  # An operator approves an onboarding request (DEC-17, P1-D07 calls this), either as a new host with the
  # fields entered on the approval page, or as the re-enrollment of an existing host the operator chose.
  # Matching an existing host by machine ID or hostname is only ever offered to the operator, never applied
  # here on its own.
  #
  # Nothing is created yet: the host appears, or the target host gets its new credential, when the installer
  # collects (Onboarding::Collect). For a re-enrollment the target moves to pending now, as when a new
  # enrollment token is issued (FR-1.1): its old credential keeps working until collection, and any unused
  # enrollment token for it, and any earlier approved re-enrollment of it, stops working, so only the newest
  # path can enroll it.
  #
  # require: :pending_never_enrolled refuses, with TargetEnrolled, a target that has enrolled (Host#enrolled_before?),
  # checked after the host row lock, so a caller that skipped the TOTP step-up because the target had never enrolled
  # cannot hand over a host that enrolled a moment ago (#344, as Enrollment::IssueToken).
  class Approve
    include Decide

    class TargetRetired < StandardError; end
    class TargetEnrolled < StandardError; end

    REQUIREMENTS = %i[pending_never_enrolled].freeze

    def self.call(...) = new(...).call

    # attributes: name, hostname, tags, description, notes for a new host (hostname defaults to the reported
    # one). Ignored when re-enrolling target_host, which keeps its own fields.
    def initialize(request:, operator:, attributes: {}, target_host: nil, require: nil)
      raise ArgumentError, "unknown requirement #{require.inspect}" unless require.nil? || REQUIREMENTS.include?(require)

      @require = require
      @request = request
      @operator = operator
      @attributes = attributes.to_h.stringify_keys.slice(*Host::EDITABLE_ATTRIBUTES)
      @target = target_host
    end

    def call
      with_request_locked(@request, host: @target) do
        @target ? prepare_reenrollment : validate_new_host!
        @request.update!(state: "approved", decided_by: @operator, decided_at: Time.current,
                         host_attributes: @target ? nil : @host_attributes, reenroll: @target.present?, host: @target)
        Audit.record(actor: @operator, action: Audit::Actions::ONBOARDING_APPROVED, target: @request,
                     changes: { "state" => %w[open approved], "host_id" => [ nil, @target&.id ], "reenroll" => [ nil, @target.present? ] })
        FleetBroadcast.refresh
        @request
      end
    end

    private

    def prepare_reenrollment
      raise TargetRetired, "retired hosts cannot be re-enrolled" if @target.retired?
      raise TargetEnrolled, "the host has enrolled; re-enrolling it needs the step-up" if @require == :pending_never_enrolled && @target.enrolled_before?

      @target.supersede_enrollment_paths!(actor: @operator)
    end

    # Validated now, so the operator sees errors on the approval page rather than the installer failing at
    # collection. The normalised values (squished name, cleaned tags) are what the host is created with.
    def validate_new_host!
      host = Host.new({ "hostname" => @request.hostname }.merge(@attributes.compact_blank))
      host.validate!
      @host_attributes = host.slice(*Host::EDITABLE_ATTRIBUTES)
    end
  end
end
