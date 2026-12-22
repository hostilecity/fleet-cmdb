require "rails_helper"

# #430: the dashboard's side of spec/requests/api/operator/reenrolled_compliance_spec.rb. From a re-enrollment until the
# new machine's reports are evaluated, the host's pages and the fleet list say it is not evaluated.
RSpec.describe "A re-enrolled host's pages", :signed_in, type: :request do
  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
  end

  it "say not evaluated on the host's tabs and the fleet list, with the findings listed as from an earlier evaluation" do
    define_cis_rules(cis_rule_hash)
    host = debian_host
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-94001", package: "openssl", fixed: "3.5.1-1"))
    record_config(host, "sshd.permitrootlogin" => ok_fact("yes"))
    VulnerabilityMatcher.match!([ host.id ])
    CisEvaluation.evaluate!([ host.id ])
    token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
    row = -> { get(root_path) && Nokogiri::HTML(response.body).at_css("#row_host_#{host.id}").text }

    get vulnerabilities_host_path(host)
    expect(response.body).to include("Not evaluated now. The open findings below are from an earlier evaluation.", HostEvidence::DETAIL, "DEBIAN-CVE-2026-94001")
    doc = Nokogiri::HTML(response.body)
    expect(doc.at_css("#glance_cis").text).to include("Not evaluated", CisEvaluation::REENROLLED)
    expect(doc.at_css("#glance_exposure").text).to include("Not evaluated", HostEvidence::DETAIL)
    get config_host_path(host, result: "all")
    expect(response.body).to include(CisEvaluation::REENROLLED)
    expect(row.call.scan("Not tracked").size).to eq(3) # pending
    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    expect(row.call.scan(/not evaluated/i).size).to eq(2) # active, its new machine not reported
    # Said to everyone, not only to a screen reader, in the CIS and the Exposure cell.
    get root_path
    expect(Nokogiri::HTML(response.body).css("#row_host_#{host.id} .reason-line").map(&:text)).to eq([ "Re-enrolled, and its new machine has not reported yet" ] * 2)
    # The change is in the history, as not evaluated: never as a pass.
    expect(CisResultChange.where(host:).order(:id).pluck(:from_result, :to_result)).to eq([ [ nil, "fail" ], %w[fail not_evaluated] ])
  end
end
