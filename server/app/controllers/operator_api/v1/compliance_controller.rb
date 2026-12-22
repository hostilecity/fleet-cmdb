module OperatorApi
  module V1
    # GET /hosts/:id/compliance (OP-COMPLIANCE #348, ADR 0033, FR-S.6): a host's CIS-aligned summary and vulnerability
    # bucket counts, each from a named source, with its evaluated flags and caveats (HostComplianceRead). The base runs the
    # lockout, authentication, the read limit, and the scope check first, so a credential without compliance:read learns
    # nothing about which ids exist.
    #
    # Any host, retired included, as GET /hosts/:id reads it (the spec: a read is not limited to the credential's own
    # hosts). A read: not audited, and it locks nothing; the credential's last use is recorded by the base.
    class ComplianceController < BaseController
      requires_scope "compliance:read", :show

      def show
        host = Host.select(:id, :first_seen_at, :enrollment_state).find_by(id: params[:id]) or raise OperatorApi::NotFound
        render json: HostComplianceRead.new(host).as_json
      end
    end
  end
end
