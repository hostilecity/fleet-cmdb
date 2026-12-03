# The fleet compliance view (P2-D05, FR-2.5; approved mockup compliance.html, owner decisions Q8 to Q10): fleet-wide open
# CIS-aligned check failures by severity, then every active host with its pass rate and its counts, filterable by search,
# tag, distribution, status, and severity and sortable, all in the URL, in keyset pages of 100 (#193). CIS-aligned
# checks only since the owner's decision of 2026-12-03 (#335): an old link's vuln= (a severity) or bucket= (a triage
# bucket) is redirected to the fleet list's Vulnerabilities filter, which has both, keeping q, tag, and the two sorts the
# fleet list has too. Read-only. FleetCompliance builds the page in a fixed number of queries whatever the fleet size.
class ComplianceController < ApplicationController
  reads_from_replica only: %i[index] # a caught-up replica when one is configured (#198)

  # Compliance's old sorts that the fleet list has, as its sort and direction: lowest pass rate first is its CIS column
  # ascending, most open vulnerabilities its open vulnerabilities key descending. Worst first has no fleet list
  # equivalent, so the list opens in its own order, by name.
  FLEET_SORTS = { "pass_rate" => { sort: "cis" }, "vulns" => { sort: "vulns", dir: "desc" } }.freeze

  def index
    return redirect_to(root_path(fleet_list_params)) if vulnerability_link?

    @compliance = FleetCompliance.new(params.permit(:q, :tag, :ecosystem, :status, :cis, :sort, :after, :before))
    @totals = FleetCompliance.cis_totals
    @rows = @totals.hosts.zero? ? [] : @compliance.rows
    @total = @compliance.filtered? ? @compliance.total : @totals.hosts
    @tags = FleetCompliance.tags
    @rules_defined = CisRule.exists?
  end

  private

  # A link from before #335 to a vulnerability view: a bucket or a severity the fleet list's filter has. A value that
  # names neither was ignored before, and still is.
  def vulnerability_link?
    FleetList::BUCKET_FILTERS.key?(old_link[:bucket]) || FleetList::SEVERITY_FILTERS.key?(old_link[:vuln])
  end

  # Both given meant a finding in the bucket and one of the severity on the same host; the fleet list filters by one,
  # so the bucket is kept (the narrower triage view the link came from).
  def fleet_list_params
    vulns = FleetList::BUCKET_FILTERS.key?(old_link[:bucket]) ? old_link[:bucket] : old_link[:vuln]
    { q: old_link[:q].presence, tag: old_link[:tag].presence, vulns:, **FLEET_SORTS.fetch(old_link[:sort], {}) }.compact
  end

  def old_link = @old_link ||= params.permit(:q, :tag, :vuln, :bucket, :sort)
end
