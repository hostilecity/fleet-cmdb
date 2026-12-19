require "rails_helper"

# Ubuntu's statuses in the triage rules, end to end (UB-TRIAGE-RULES #386, FR-2.6, FR-S.7, AC-4.3; ADR 0036 section 5 and
# Amendments 1 and 3; approved mockups docs/mockups/ubuntu/app-vulns.html and words.html): a fix only Ubuntu Pro
# publishes puts the finding in Needs attention as N3, flags it pro_fix, counts it on the host's summary and draws the
# Pro-only fix line; Ubuntu's own statuses, read from its triage rows, decide the rules; and the tab never says Debian.
# Triage rows are created directly (importing a VEX archive needs xz; spec/requests/ubuntu_triage_views_spec.rb does).
RSpec.describe "Ubuntu's statuses in the triage rules", :signed_in, type: :request do
  include ActiveJob::TestHelper

  def ubuntu_os = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }
  def fixture(name) = JSON.parse(Rails.root.join("spec/fixtures/ubuntu/osv/#{name}.json").read)
  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  let(:host) do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
    enrolled_host.first.tap do |host|
      record_inventory(host, os: ubuntu_os, kernel_version: "7.0.0-44-generic")
      report_packages(host, [ [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ], [ "matanza", "0.13+ds2-2build1", "matanza" ] ])
    end
  end

  def match = VulnerabilityMatcher.match!([ host.id ], now: Time.current)
  def finding(package) = VulnerabilityFinding.where(host:, package:).sole

  before do
    host
    import_advisories(fixture("USN-9386-1"), fixture("UBUNTU-CVE-2009-3560"))
  end

  it "puts a Pro-only fix in Needs attention as N3, counts it, and draws the Pro-only fix line and its filter" do
    match
    postcss = finding("node-postcss")
    expect([ postcss.bucket, VulnerabilityTriage.rule_for(postcss.bucket_rule), postcss.pro_fix, postcss.fixable ]).to eq([ 2, "N3", true, false ])
    expect(finding("matanza").pro_fix).to be(false)
    expect(HostComplianceSummary.find_by(host_id: host.id).pro_fix_count).to eq(1)

    get "/hosts/#{host.id}/vulnerabilities"
    line = page.at_css("#pro_fix_count")
    expect(words(line)).to start_with("Pro-only fix: 1 1 of the")
    expect(words(line)).to include("a security fix only in Ubuntu Pro, which this host does not have. They are counted in Needs attention, never as fixable.")
    expect(line.at_css("a")["href"]).to include("pro_fix=only").and include("bucket=attention")
    expect(page.text).to include("No security fix for this host without Ubuntu Pro (fixed in 8.5.8+~cs9.3.30-1ubuntu0.1~esm1 for Ubuntu Pro).")
    expect(page.text).not_to include("Debian")

    # On a Pro profile (UB-PRO) the line names what the host lacks: the missing ESM service, or none at all.
    { "Ubuntu:26.04:LTS+pro-infra" => "a security fix in esm-apps, which this host does not have enabled",
      "Ubuntu:26.04:LTS+pro" => "a security fix only outside the ESM services this fleet allows" }.each do |profile, says|
      HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: profile)
      get "/hosts/#{host.id}/vulnerabilities"
      expect(words(page.at_css("#pro_fix_count"))).to include(says), profile
    end
    HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS")

    get "/hosts/#{host.id}/vulnerabilities", params: { state: "open", pro_fix: "only", bucket: "attention" }
    expect(page.at_css("#pro_fix_filter")).to be_present
    expect(page.text).to include("node-postcss")
    expect(page.text).not_to include("matanza")
  end

  it "reads Ubuntu's statuses from the host's own pocket, and the daily re-triage follows a change of Ubuntu's triage" do
    statuses = { "ignored" => [ 2, "N3" ], "deferred" => [ 3, "L4" ], "dne" => [ 4, "I3" ], "needed" => [ 3, "L5" ] }
    statuses.each_with_index do |(status, expected), i|
      TriageEntry.where(tracker: "ubuntu").delete_all
      TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "matanza", cve_id: "CVE-2009-3560", status:,
                          reason: ("cmake 3.20.5 and forward uses expat 2.2.10+." if status == "ignored"))
      if i.zero?
        match
      else # as the Ubuntu triage import records it (UB-TRIAGE-SOURCE): only the changed CVE's chunks are re-triaged
        TriageSignalChange.record!(:tracker, cve_ids: %w[CVE-2009-3560], tracker: "ubuntu")
        perform_evaluation_jobs { EvaluationRun.start!("triage", { "reason" => "daily" }) }
      end
      matanza = finding("matanza")
      expect([ matanza.bucket, VulnerabilityTriage.rule_for(matanza.bucket_rule) ]).to eq(expected), status
    end
    # No Ubuntu triage import is recorded here, so the data reads as stale: the rules still use it (B1), and the tab says
    # the host is not checked against Ubuntu's triage.
    get "/hosts/#{host.id}/vulnerabilities"
    expect(page.text.squish).to include("not checked against Ubuntu's triage")
  end

  it "never reads an ESM pocket's row on a host without Ubuntu Pro" do
    TriageEntry.create!(tracker: "ubuntu", release: "esm-apps/resolute", package: "matanza", cve_id: "CVE-2009-3560", status: "not_affected")
    match
    expect(VulnerabilityTriage.rule_for(finding("matanza").bucket_rule)).not_to eq("I3")
  end
end
