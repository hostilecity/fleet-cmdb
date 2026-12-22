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
end
