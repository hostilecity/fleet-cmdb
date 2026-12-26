require "rails_helper"

# #430 (owner, 2026-12-21): no counter or filter counts a host twice while it is rebuilt, and none hides that it is being
# rebuilt. One VM before, during and after a rebuild, beside two hosts that do not change; the totals must add up at each step.
RSpec.describe "A rebuilt host in the fleet's counts and filters", :signed_in, type: :request do
  include ActiveJob::TestHelper

  let(:console) { ServiceCredentials.create!(name: "VM console", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM).plaintext }
  let!(:rules) { define_cis_rules(cis_rule_hash, cis_rule_hash(key: "ubuntu-only", applies_to: [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ])) }
  let(:old) { [ [ "openssl", "3.5.0-1", "openssl" ] ] }
  let(:fixed) { [ [ "openssl", "3.5.1-1", "openssl" ] ] }
  let!(:vm) { debian_host(packages: old) }
  let!(:other) { debian_host(packages: old) }
  let!(:clean) { debian_host(packages: fixed) }
  let(:hosts) { [ vm, other, clean ] }
  let(:words) { "Re-enrolled, and its new machine has not reported yet" }

  before do
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-94001", package: "openssl", fixed: "3.5.1-1"))
    { vm => "yes", other => "yes", clean => "no" }.each { |host, value| record_config(host, "sshd.permitrootlogin" => ok_fact(value)) }
    evaluate
  end

  def evaluate = perform_enqueued_jobs { [ VulnerabilityMatchJob, CisEvaluationJob ].each { |job| job.perform_later(host_ids: hosts.map(&:id)) } }
  def page(path) = get(path) && Nokogiri::HTML(response.body)
  def listed(**params) = FleetList.new(params).then { |list| [ list.hosts.map(&:id).sort, list.total ] }
  def compliant(**params) = FleetCompliance.new(params).rows.map { |row| row.host.id }

  # active: whether the VM is an active host now; cis and vulns: whether each part of it is evaluated; open: its open
  # findings, kept or current; failed: its failed checks.
  def expect_totals(active:, cis:, vulns:, open:, failed:)
    others = [ other, clean ].map(&:id)
    fleet_active = active ? 3 : 2
    # The status strip: every host once, the VM under pending or as active.
    strip = FleetList.counts
    expect(strip.values.sum).to eq(3)
    expect(strip["pending"]).to eq(active ? 0 : 1)
    expect(listed).to eq([ hosts.map(&:id).sort, 3 ])

    # Active hosts are the evaluated and the not evaluated ones; the open findings are the sum of each active host's.
    totals = FleetCompliance.totals
    expect([ totals.hosts, totals.vulns_evaluated, totals.vulns_not_evaluated ]).to eq([ fleet_active, vulns ? 3 : 2, active && !vulns ? 1 : 0 ])
    expect([ totals.cis_evaluated, totals.cis_failed ]).to eq([ cis ? 3 : 2, 1 + failed ])
    expect(totals.vulns_open).to eq(1 + (active ? open : 0))
    expect(totals.vulns_open).to eq(VulnerabilityFinding.active.joins(:host).where(hosts: { enrollment_state: "active" }).count)
    expect(totals.buckets.values.sum).to eq(totals.vulns_open)
    risk = FleetRisk.new.totals
    expect([ risk.hosts, risk.evaluated, risk.not_evaluated, risk.open ]).to eq([ totals.hosts, totals.vulns_evaluated, totals.vulns_not_evaluated, totals.vulns_open ])
    groups = FleetRisk.new.by_distribution.values
    expect([ groups.sum(&:hosts), groups.sum(&:open), groups.sum(&:not_evaluated) ]).to eq([ risk.hosts, risk.open, risk.not_evaluated ])

    # The filters list it once or not at all, and the parts add up to the whole.
    expect(listed(vulns: "not_evaluated")).to eq(active && !vulns ? [ [ vm.id ], 1 ] : [ [], 0 ])
    with_open = [ other.id, *(vm.id if active && open.positive?) ].sort
    expect(FleetCompliance::BUCKETS.keys.flat_map { |bucket| listed(vulns: bucket).first }.sort).to eq(with_open)
    expect(listed(vulns: "nothing_to_install").first).to eq([ clean.id, *(vm.id if vulns && open.zero?) ].sort)
    by_status = %w[attention clean not_evaluated].index_with { |status| compliant(status:) }
    expect(by_status.values.flatten.sort).to eq([ *others, *(vm.id if active) ].sort)
    expect(by_status["not_evaluated"]).to eq(active && !cis ? [ vm.id ] : [])

    # Each rule counts every host in the fleet once, the VM as not evaluated until its new machine's report.
    CisPlatformCounts.by_rule(CisRule.where(id: rules.map(&:id)).to_a).each_value do |counts|
      expect(counts.values.sum).to eq(3)
      expect(counts["not_evaluated"].to_i).to eq(cis ? 0 : 1)
    end

    # The kept summaries are what the rows say.
    expect(HostComplianceSummary.where(host_id: hosts.map(&:id)).count).to eq(3)
    expect([ HostComplianceSummary.drift.to_a, CisRuleCounts.differences ]).to all(be_empty)
    expect_api(cis:, vulns:)
  end

  # From a session of its own: the operator API is on the private agent hostname.
  def expect_api(cis:, vulns:)
    api = open_session
    api.host!(agent_host)
    api.get "/api/operator/v1/hosts/#{vm.id}/compliance", headers: api_headers(console).merge("REMOTE_ADDR" => "192.0.2.20")
    expect(api.response).to have_http_status(:ok)
    { "cis" => cis, "vulnerabilities" => vulns }.each do |part, evaluated|
      answer = api.response.parsed_body.fetch(part)
      expect(answer["evaluated"]).to eq(evaluated), part
      expect(answer["caveats"].map { |caveat| caveat["code"] }.include?("not_evaluated")).to eq(!evaluated), part
    end
  end

  # The words that say it is being rebuilt, on each page that lists the VM as active and not evaluated.
  def expect_said(cis:, vulns:)
    reasons = page(root_path).css("#row_host_#{vm.id} .reason-line").map(&:text)
    expect(reasons).to eq([ words ] * [ cis, vulns ].count(false))
    expect(page(compliance_path).text.scan(words).size).to eq(cis ? 0 : 1)
    tiles = page(host_path(vm))
    expect(tiles.at_css("#glance_cis").text.include?(CisEvaluation::REENROLLED)).to eq(!cis)
    expect(tiles.at_css("#glance_exposure").text.include?(HostEvidence::DETAIL)).to eq(!vulns)
  end

  it "is counted once at each step, and said to be rebuilt until its new machine is evaluated" do
    expect_totals(active: true, cis: true, vulns: true, open: 1, failed: 1)
    expect_said(cis: true, vulns: true)

    token = Enrollment::IssueToken.call(host: vm, actor: Audit::SYSTEM)
    expect_totals(active: false, cis: false, vulns: false, open: 1, failed: 0)
    row = page(root_path).at_css("#row_host_#{vm.id}").text
    expect(row).to include("Pending enrollment")
    expect(row.scan("Not tracked").size).to eq(3)
    expect(page(compliance_path).at_css("main").text).not_to include(vm.hostname)

    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    expect_totals(active: true, cis: false, vulns: false, open: 1, failed: 0)
    expect_said(cis: false, vulns: false)
    expect(page(risk_path).text.squish).to include("1 host not evaluated now adds only the findings kept")

    # Its config report before its inventory: still waiting, and still said.
    record_config(vm, "sshd.permitrootlogin" => ok_fact("no"))
    evaluate
    expect_totals(active: true, cis: false, vulns: false, open: 1, failed: 0)
    expect_said(cis: false, vulns: false)
  end

  it "is said to be rebuilt while only its config report is missing, and is counted as evaluated for what it sent" do
    Enrollment::Redeem.call(token: Enrollment::IssueToken.call(host: vm, actor: Audit::SYSTEM), machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    # Its inventory and packages, and not yet its config: the vulnerabilities are evaluated, the checks still wait.
    record_inventory(vm)
    report_packages(vm, fixed)
    evaluate
    expect_totals(active: true, cis: false, vulns: true, open: 0, failed: 0)
    expect_said(cis: false, vulns: true)

    record_config(vm, "sshd.permitrootlogin" => ok_fact("no"))
    evaluate
    expect_totals(active: true, cis: true, vulns: true, open: 0, failed: 0)
    expect_said(cis: true, vulns: true)
  end

  # Review of #488: the old machine's release may be why it is rebuilt, and is not why it is not evaluated.
  it "is said to be rebuilt, and counted the same, when the old machine's release is outside the fleet profile" do
    record_inventory(vm, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" })
    evaluate
    expect(page(host_path(vm)).at_css("#glance_exposure").text).to include("Ubuntu 26.10 is not in the fleet profile")

    pages = lambda do
      expect(page(host_path(vm)).css("#glance_exposure, #glance_work").map { |tile| tile.text.include?(HostEvidence::DETAIL) }).to eq([ true, true ])
      notice = page(vulnerabilities_host_path(vm)).at_css("#not_evaluated").text
      expect(notice).to include(HostEvidence::DETAIL, "reenrolled")
      expect(notice).not_to match(/fleet profile|unmapped_distribution|new decision/)
    end
    token = Enrollment::IssueToken.call(host: vm, actor: Audit::SYSTEM)
    pages.call
    expect_totals(active: false, cis: false, vulns: false, open: 1, failed: 0)
    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    pages.call
    expect_totals(active: true, cis: false, vulns: false, open: 1, failed: 0)
    expect_said(cis: false, vulns: false)

    # Its new machine's inventory names such a release too, and its packages have not come: still waiting.
    record_inventory(vm, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" })
    evaluate
    pages.call
    expect_said(cis: false, vulns: false)
    # The CIS, exposure and work cells.
    expect(page(root_path).css("#row_host_#{vm.id} td.wraps").map { |cell| cell.text.squish }).to eq([ "Not evaluated#{words}", "Not evaluated#{words}", "Not known" ])
  end
end
