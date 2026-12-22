require "rails_helper"

# #430 (FR-S.6, FR-1.1): from a re-enrollment until the new machine's own reports are evaluated, the compliance read and
# the dashboard say the host is not evaluated, never the previous machine's counts, and nothing it had is resolved.
RSpec.describe "A re-enrolled host's compliance", type: :request do
  include ActiveJob::TestHelper

  let(:console) { ServiceCredentials.create!(name: "VM console", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM).plaintext }
  let(:packages) { [ [ "openssl", "3.5.0-1", "openssl" ] ] }
  let!(:rule) { define_cis_rules(cis_rule_hash).first }
  let(:host) { debian_host(packages:) }

  before do
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-94001", package: "openssl", fixed: "3.5.1-1"))
    record_config(host, "sshd.permitrootlogin" => ok_fact("yes"))
    evaluate
  end

  def evaluate = perform_enqueued_jobs { [ VulnerabilityMatchJob, CisEvaluationJob ].each { |job| job.perform_later(host_ids: [ host.id ]) } }

  def compliance
    get "/api/operator/v1/hosts/#{host.id}/compliance", headers: api_headers(console).merge("REMOTE_ADDR" => "192.0.2.20")
    expect(OperatorApi::Schema.errors("compliance.response", 1, json)).to eq([]), -> { json.inspect }
    json
  end

  def reenroll = @token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
  def redeem = Enrollment::Redeem.call(token: @token, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
  def finding = VulnerabilityFinding.find_by!(host:)
  def summary = HostComplianceSummary.find_by!(host_id: host.id)
  def states = compliance.values_at("cis", "vulnerabilities").map { |part| [ part["evaluated"], part["failed"] || part["fix"] ] }

  def expect_not_evaluated
    expect(states).to eq([ [ false, nil ], [ false, nil ] ])
    json.values_at("cis", "vulnerabilities").each { |part| expect(part["caveats"]).to include({ "code" => "not_evaluated", "scope" => "host" }) }
    expect(summary).to have_attributes(vuln_evaluated: false, exposure_tier: nil, work_items: nil, cis_passed: 0, cis_failed: 0)
    expect(finding.state).to eq("open") # kept, not resolved
    expect(HostComplianceSummary.drift).to be_empty
  end

  it "is not evaluated while pending, and after the token is redeemed until the new machine's reports are evaluated" do
    expect(states).to eq([ [ true, 1 ], [ true, 1 ] ])

    reenroll
    expect_not_evaluated
    # An advisory import and a rule change in between do not evaluate the previous machine again.
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-94002", package: "openssl", fixed: "3.5.1-1"))
    evaluate
    expect_not_evaluated
    redeem
    expect_not_evaluated
    evaluate
    expect_not_evaluated
    expect(VulnerabilityFinding.count).to eq(1)

    # The new machine reports: a fixed openssl, and root login off.
    record_inventory(host)
    report_packages(host, [ [ "openssl", "3.5.1-1", "openssl" ] ])
    record_config(host, "sshd.permitrootlogin" => ok_fact("no"))
    expect_not_evaluated # until its jobs have run
    evaluate
    expect(states).to eq([ [ true, 0 ], [ true, 0 ] ])
    expect(finding).to have_attributes(state: "resolved", resolution: "fixed")
  end

  it "evaluates the new machine's first reports even when they say what the previous machine's did, in any order" do
    %i[inventory packages config].permutation.each do |order|
      reenroll
      redeem
      expect_not_evaluated
      perform_enqueued_jobs do
        order.each do |type|
          case type
          when :inventory then record_inventory(host)
          when :packages then report_packages(host, packages)
          when :config then record_config(host, "sshd.permitrootlogin" => ok_fact("yes"))
          end
        end
      end
      expect(states).to eq([ [ true, 1 ], [ true, 1 ] ]), order.inspect
    end
    # The next unchanged reports queue nothing, as on any host.
    expect { report_packages(host, packages) }.not_to have_enqueued_job(VulnerabilityMatchJob)
    expect { record_config(host, "sshd.permitrootlogin" => ok_fact("yes")) }.not_to have_enqueued_job(CisEvaluationJob)
    expect { record_inventory(host) }.not_to have_enqueued_job
  end

  it "waits for the inventory as well as the packages and the config" do
    reenroll
    redeem
    report_packages(host, packages)
    record_config(host, "sshd.permitrootlogin" => ok_fact("yes"))
    evaluate
    expect_not_evaluated
  end

  it "leaves a host enrolled once, never matched or revoked as it was" do
    never = debian_host(packages: nil)
    Enrollment::IssueToken.call(host: never, actor: Audit::SYSTEM)
    expect(HostVulnerabilityEvaluation.where(host: never)).to be_empty
    fresh = Enrollment::RegisterHost.call(attributes_for(:host), actor: Audit::SYSTEM).first
    expect(HostEvidence.superseded_packages([ fresh.id, host.id ]) + HostEvidence.superseded_configs([ fresh.id, host.id ])).to be_empty
    host.revoke!(actor: Audit::SYSTEM)
    expect(states).to eq([ [ true, 1 ], [ true, 1 ] ]) # what its last machine was, and its state says revoked
  end

  # Review of #488: a rule of another distribution keeps no row, so nothing marks it; its result is derived from the os.
  it "does not read a rule of another distribution as not applicable from the previous machine's report, on any page or in the API" do
    CisResult.where(host:).delete_all
    CisRule.where(key: rule.key).find_each { |r| r.disable!(actor: Audit::SYSTEM) }
    other, = define_cis_rules(cis_rule_hash(key: "ubuntu-only", applies_to: [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ]))
    counts = -> { CisPlatformCounts.by_rule([ other.reload ]).fetch(other.id).select { |_, n| n.positive? } }
    results = -> { RuleResults.new(other).then { |r| [ r.rows.sole.result, r.rows.sole.reason, r.without_report ] } }
    expect(compliance["cis"]).to include("evaluated" => true, "not_applicable" => 1)
    expect([ results.call.first, counts.call ]).to eq([ "not_applicable", { "not_applicable" => 1 } ])

    check = lambda do
      expect(compliance["cis"]).to include("evaluated" => false, "not_applicable" => nil)
      expect(CisCompliance.for_host(host.id)).to have_attributes(not_applicable: 0, not_evaluated: 2)
      expect(CisCompliance.tab_rows(host.id).find { |r, _| r == other }.last.reason).to eq(CisEvaluation::REENROLLED)
      expect(results.call).to eq([ "not_evaluated", CisEvaluation::REENROLLED, 1 ])
      expect(counts.call).to eq("not_evaluated" => 1)
      expect(CisRuleCounts.differences).to be_empty
    end
    reenroll
    check.call
    # The daily reconcile finds the same: a key as the function before the upgrade kept it is brought in line, once.
    sync = ->(version) { ApplicationRecord.connection.execute(Rails.root.join("db/functions/cis_rule_counts_sync_v0#{version}.sql").read) }
    sync.call(1)
    HostEvidence.sync_rule_counts!(host.id)
    sync.call(2)
    expect(Array.new(2) { CisRuleCounts.send(:sync_out_of_date!) }).to eq([ [ 1, [] ], [ 0, [] ] ])
    redeem
    check.call
    record_config(host)
    check.call
    record_inventory(host)
    expect(counts.call).to eq("not_applicable" => 1)
    expect(compliance["cis"]).to include("evaluated" => true, "not_applicable" => 1)
    expect(CisRuleCounts.differences).to be_empty
    HostEvidence.superseded_configs([ host.id ]).then { |ids| expect(ids).to be_empty }
  end

  it "previews a rule change without the previous machine's report, as saving it leaves the host" do
    changed = cis_rule_hash(condition: { "eq" => "prohibit-password" })
    expect(CisDryRun.call(changed).preview.counts).to have_attributes(no_report: 0, unchanged: 1)
    reenroll
    redeem
    expect(CisDryRun.call(changed).preview).to have_attributes(changes: [], counts: have_attributes(hosts: 1, no_report: 1, changed: 0))
  end

  it "keeps the kept findings under the profile they are from while only a new distribution's inventory has arrived" do
    reenroll
    redeem
    record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" })
    evaluate
    expect(HostVulnerabilityEvaluation.find_by!(host:)).to have_attributes(state: "not_evaluated", reason: "reenrolled", ecosystem: "Debian:13")
    report_packages(host, [ [ "tar", "1.35", "tar" ] ])
    evaluate
    expect(HostVulnerabilityEvaluation.find_by!(host:).reason).not_to eq("reenrolled")
  end

  it "never takes a host's first credential for a re-enrollment, though a node's clock dates it after the reports" do
    host.agent_credentials.update_all(created_at: 5.minutes.from_now)
    expect(HostEvidence.superseded_packages([ host.id ]) + HostEvidence.superseded_configs([ host.id ])).to be_empty
    evaluate
    expect(states).to eq([ [ true, 1 ], [ true, 1 ] ])
  end

  it "says in the history that the new machine's report changed a result, also when its content is unchanged" do
    reenroll
    redeem
    travel 1.minute
    perform_enqueued_jobs { record_inventory(host) && record_config(host, "sshd.permitrootlogin" => ok_fact("yes")) }
    expect(CisResultHistory.new(host.id).latest(5).first).to have_attributes(cause: :report)
  end
end
