# One version of a CIS-aligned rule, read-only (P2-D06, FR-2.2; approved mockup rule-version.html): its definition,
# what differs in the current version, who created it, when it was current, and whether any host's current result
# still uses it. Versions are never changed or deleted (CisRuleVersion), so there is nothing here to act on.
class RuleVersionsController < ApplicationController
  def show
    @rule = CisRule.includes(:current_version).find(params[:id])
    @version = @rule.versions.find_by!(version: params[:version])
    @current = @rule.current_version
    @next = @rule.versions.find_by(version: @version.version + 1)
    @author = AuditEntry.for_target(@rule).where(action: [ Audit::Actions::RULE_CREATED, Audit::Actions::RULE_EDITED ]).order(:occurred_at, :id)
                        .find { |entry| Array(entry.changeset["version"]).last == @version.version }
    @records = AuditLog::Records.for([ @author ].compact)
    # The hosts whose stored result names this version and, for the current version, those whose result is derived not
    # applicable (UB-CIS-SKIP): the evaluator keeps no row where the rule cannot apply to a host's platform. A host the
    # rule can apply to and has not been evaluated on yet uses no version. Read from the kept per-rule fleet counts, one
    # statement whatever the fleet's size (CisPlatformCounts, UB-CIS-COUNTS #415).
    @results_using = CisPlatformCounts.using_version(@rule, @version)
  end
end
