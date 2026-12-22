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
    # The re-enrollment itself is no entry in the history (spec/services/cis_evaluation_reenrollment_spec.rb).
    expect(CisResultChange.where(host:).pluck(:from_result, :to_result)).to eq([ [ nil, "fail" ] ])
  end

  it "say of a result that differs on the new machine that the one before is the previous machine's, never that a report changed it" do
    rule, = define_cis_rules(cis_rule_hash)
    host = debian_host
    report = lambda do |value|
      record_inventory(host)
      record_config(host, "sshd.permitrootlogin" => ok_fact(value))
      CisEvaluation.evaluate!([ host.id ])
    end
    reenroll = -> { Enrollment::Redeem.call(token: Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM), machine_id: nil, agent_version: "0.1.0", schema_version: 1) }
    causes = -> { get(config_host_path(host)) && Nokogiri::HTML(response.body).css("#result_changes tbody tr").map { |row| row.css("td").drop(2).map { |td| td.text.squish } } }
    words = "Re-enrolled: earlier result is from the old machine"
    report.call("yes")
    reenroll.call
    report.call("no")
    expect(causes.call).to eq([ [ "Fail → Pass", words ], [ "Fail", "First result for this check" ] ])

    # So do the snapshot that flipped it, and the comparison of the two machines' snapshots, in either direction.
    from, to = ConfigSnapshot.where(host:).order(:id).ids
    flip = -> { Nokogiri::HTML(response.body).at_css("#config_snapshot_#{to} td:nth-child(3)").text.squish }
    expect(flip.call).to eq("Fail → Pass: ssh-root-login-off #{words}")
    { [ from, to ] => "Fail → Pass", [ to, from ] => "Pass → Fail" }.each do |(a, b), change|
      get compare_config_host_path(host, from: a, to: b)
      doc = Nokogiri::HTML(response.body)
      expect(doc.at_css("#change_sshd-permitrootlogin td:last-child").text.squish).to eq("ssh-root-login-off#{change}#{words}")
      expect(doc.at_css("#diff_summary").text.squish).to include("1 check changed result: 1 to #{change.last(4)}")
      expect(doc.at_css("#rule_changes")).to be_nil
    end

    # The same config again, judged by a rule edited meanwhile: no new snapshot.
    reenroll.call
    CisRule.transaction { rule.revise!(CisRules::Definition.from_h(cis_rule_hash(condition: { "eq" => "yes" })), actor: Audit::SYSTEM) }
    report.call("no")
    expect(ConfigSnapshot.where(host:).count).to eq(2)
    expect(causes.call.first).to eq([ "Pass → Fail", words ])
  end
end
