require "rails_helper"

# A host's CIS-aligned summary and vulnerability bucket counts through the operator API (OP-COMPLIANCE #348, ADR 0033,
# FR-S.6, FR-2.2, FR-2.6; docs/api/operator/README.md, "Compliance"). The acceptance criteria: the CIS fields match the
# host's Configuration tab and the bucket counts its summary row, for the same fixtures; each part has its own evaluated
# flag, and a part never evaluated has no counts, not zeros. And the honesty rules: caveats name every reason the counts
# may be behind the evidence.
RSpec.describe "Operator API compliance", type: :request do
  let(:address) { "192.0.2.20" }
  let!(:reader) { ServiceCredentials.create!(name: "Image gate", scopes: %w[compliance:read], expiry: "90d", actor: Audit::SYSTEM) }
  let(:credential) { reader.plaintext }
  let(:host) { enrolled_host(name: "vm-01", hostname: "vm-01.example.lan").first.tap { |h| record_heartbeat(h) } }
  let(:rules) { compliance_rules(2).values.flatten } # 8 rules: critical-0, critical-1, high-0, ... low-1

  def compliance(id = host.id, as: credential)
    get "/api/operator/v1/hosts/#{id}/compliance", headers: api_headers(as).merge("REMOTE_ADDR" => address)
  end

  def expect_contract
    expect(response).to have_http_status(:ok)
    expect(OperatorApi::Schema.errors("compliance.response", 1, json)).to eq([]), -> { json.inspect }
  end

  # Every source current: the advisory data for Debian 13, Debian's tracker for trixie, KEV, and EPSS.
  def fresh_sources!(at: 1.hour.ago)
    AdvisoryImport.create!(origin: "feed", source: "example.org/all.zip", full: true, state: "succeeded", ecosystems: [ "Debian:13" ], started_at: at, finished_at: at)
    TriageImport.create!(tracker: "debian", origin: "feed", source: "example.org/json", state: "succeeded", releases: [ "trixie" ], started_at: at, finished_at: at)
    SignalImport.create!(signal: "kev", origin: "feed", source: "example.org/kev", state: "succeeded", version: "2026.12.05", started_at: at, finished_at: at)
    SignalImport.create!(signal: "epss", origin: "feed", source: "example.org/epss", state: "succeeded", version: "v2025.03.14", score_date: at.to_date,
                         started_at: at, finished_at: at)
  end

  # A host with every kind of CIS result and findings in every bucket, its reports an hour old, every source current.
  def evaluated_host!
    cis_results!(host, rules[0] => "pass", rules[1] => "pass", rules[2] => "fail", rules[3] => "not_readable", rules[4] => "not_applicable",
                       rules[5] => "fail", rules[6] => "not_evaluated") # rules[7] has no result yet: not evaluated on the tab
    host_config!(host)
    package_set!(host)
    vulns_evaluated!(host)
    findings!(host, "critical", "high", rule: "F1")
    findings!(host, "high", rule: "N1")
    findings!(host, "low", "low", "medium", rule: "L5")
    findings!(host, "low", rule: "I1")
    findings!(host, "critical", state: "resolved")
    fresh_sources!
    # Defining the rules queued their fleet-wide evaluation run (rule_evaluation_pending): it has run.
    EvaluationRun.where(kind: "cis_rules").update_all(state: "finished", finished_at: Time.current)
    host
  end

  describe "the acceptance criteria" do
    it "matches the host's Configuration tab and its summary row, for the same fixtures" do
      evaluated_host!
      compliance
      expect_contract
      cis, vulns = json.values_at("cis", "vulnerabilities")

      host! dashboard_host
      sign_in_operator
      get "/hosts/#{host.id}/config"
      expect(response).to have_http_status(:ok)
      tab = controller.instance_variable_get(:@checks)
      expect(cis.slice("passed", "failed", "not_readable", "not_applicable", "not_evaluated"))
        .to eq(HostComplianceRead::RESULT_FIELDS.to_h { |result, field| [ field, tab.count { |check| check.result == result } ] })
      expect(cis["failing_rules"]).to eq(tab.select { |check| check.result == "fail" }.map { |check| check.rule.key }.sort)
      expect(cis).to include("evaluated" => true, "passed" => 2, "failed" => 2, "not_readable" => 1, "not_applicable" => 1, "not_evaluated" => 2,
                             "failing_rules" => [ rules[2].key, rules[5].key ].sort, "score" => 2.fdiv(5), "caveats" => [])
      # The pass rate's formula, as the tab's tile and the summary's pass_rate compute it.
      summary = HostComplianceSummary.find(host.id)
      expect(cis["score"]).to be_within(1e-12).of(summary.pass_rate.to_f)
      expect(cis["evaluated_at"]).to eq(CisResult.where(host_id: host.id).where.not(result: "not_evaluated").maximum(:evaluated_at).utc.iso8601)
      expect(cis["config_report_received_at"]).to eq(HostConfig.find_by(host_id: host.id).received_at.utc.iso8601)

      expect(vulns).to eq("evaluated" => true, "fix" => summary.vuln_fix, "attention" => summary.vuln_attention, "low_risk" => summary.vuln_low_risk,
                          "ignorable" => summary.vuln_ignorable, "not_triaged" => 0,
                          "evaluated_at" => HostVulnerabilityEvaluation.find_by(host_id: host.id).evaluated_at.utc.iso8601,
                          "package_report_received_at" => HostPackageSet.find_by(host_id: host.id).received_at.utc.iso8601, "caveats" => [])
      expect(vulns.values_at("fix", "attention", "low_risk", "ignorable")).to eq([ 2, 1, 3, 1 ])
    end

    it "gives each part its own evaluated flag, and a part never evaluated no counts, not zeros" do
      empty = { "evaluated" => false, "passed" => nil, "failed" => nil, "not_readable" => nil, "not_applicable" => nil, "not_evaluated" => nil,
                "score" => nil, "failing_rules" => nil, "evaluated_at" => nil, "config_report_received_at" => nil, "caveats" => [ "not_evaluated" ] }
      none = { "evaluated" => false, "fix" => nil, "attention" => nil, "low_risk" => nil, "ignorable" => nil, "not_triaged" => nil, "evaluated_at" => nil,
               "package_report_received_at" => nil, "caveats" => [ "not_evaluated" ] }
      rules
      compliance
      expect_contract
      expect(json).to eq("host_id" => host.id, "cis" => empty, "vulnerabilities" => none)

      fresh_sources!
      cis_results!(host, rules[0] => "fail")
      compliance
      expect(json["cis"]).to include("evaluated" => true, "failed" => 1, "not_evaluated" => 7, "score" => 0.0)
      expect(json["vulnerabilities"]).to eq(none)

      other = create(:host, :active)
      fresh = package_set!(other)
      vulns_evaluated!(other)
      findings!(other, "high", rule: "F1")
      compliance(other.id)
      expect_contract
      expect(json["cis"]).to eq(empty)
      expect(json["vulnerabilities"]).to include("evaluated" => true, "fix" => 1, "attention" => 0, "low_risk" => 0, "ignorable" => 0,
                                                 "package_report_received_at" => fresh.received_at.utc.iso8601)
    end

    it "gives a host that is not evaluated now no counts, even with findings kept from its last evaluation" do
      evaluated_host!
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(state: "not_evaluated", reason: "unsupported_release")
      expect(HostComplianceSummary.find(host.id).vuln_open).to eq(7) # kept, as the dashboard keeps them
      compliance
      expect_contract
      expect(json["vulnerabilities"]).to include("evaluated" => false, "fix" => nil, "not_triaged" => nil, "evaluated_at" => nil, "caveats" => [ "not_evaluated" ])
      expect(json["vulnerabilities"]["package_report_received_at"]).to be_present
    end

    it "counts rules whose results only an excluded row holds as the tab does: a rule with no current version is not on the tab" do
      evaluated_host!
      rules[0].update_columns(current_version_id: nil)
      compliance
      expect(json["cis"]).to include("passed" => 1, "not_evaluated" => 2)
    end

    it "gives a score of null when nothing counts towards it" do
      fresh_sources!
      cis_results!(host, rules[0] => "not_applicable")
      compliance
      expect(json["cis"]).to include("evaluated" => true, "not_applicable" => 1, "score" => nil, "failing_rules" => [])
    end
  end

  describe "caveats: never safer than the evidence" do
    before { evaluated_host! }

    def caveats(part) = (compliance && json.dig(part, "caveats"))

    it "counts open findings with no bucket apart, never as every finding in the four buckets" do
      findings!(host, "critical", "high") # no rule: the re-triage has not reached them
      compliance
      expect(json["vulnerabilities"]).to include("fix" => 2, "attention" => 1, "low_risk" => 3, "ignorable" => 1, "not_triaged" => 2, "caveats" => [ "not_triaged" ])
    end

    it "says when the package report is older than the badge setting, and when a newer one waits for matching" do
      HostPackageSet.where(host_id: host.id).update_all(received_at: 4.days.ago)
      expect(caveats("vulnerabilities")).to eq([ "package_report_old" ])
      Setting.update_vulnerability_badges!(actor: Audit::SYSTEM, report_max_age: 7)
      SettingsCache.clear
      expect(caveats("vulnerabilities")).to eq([])
      # A new report's package set, which the last matching run did not evaluate (HostSummary#report_pending?).
      set = PackageSet.create!(content_hash: SecureRandom.bytes(32), chunk_ids: Array.new(64, 0), package_count: 0, last_used_at: Time.current)
      HostPackageSet.where(host_id: host.id).update_all(package_set_id: set.id)
      expect(caveats("vulnerabilities")).to eq([ "package_report_pending" ])
    end

    it "says when the advisory, tracker, KEV, or EPSS data is stale or was never imported" do
      travel 8.days
      expect(caveats("vulnerabilities")).to eq(%w[package_report_old advisory_data_stale tracker_data_stale kev_data_stale epss_data_stale])
      travel_back
      SignalImport.delete_all
      expect(caveats("vulnerabilities")).to eq(%w[kev_data_stale epss_data_stale])
    end

    it "leaves the tracker out for a release with no tracker data to read" do
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(ecosystem: "Debian:99")
      expect(caveats("vulnerabilities")).to eq([ "advisory_data_stale" ])
    end

    it "says when a re-triage waits (KEV, EPSS, tracker, advisory changes, or a run) or failed" do
      TriageSignalChange.create!(kind: "epss", cve_id: "CVE-2099-0001", created_at: Time.current)
      expect(caveats("vulnerabilities")).to eq([ "retriage_pending" ])
      TriageSignalChange.delete_all
      TriageSignalChange.create!(kind: "tracker", cve_id: "CVE-2099-0002", created_at: Time.current)
      expect(caveats("vulnerabilities")).to eq([ "retriage_pending" ])
      TriageSignalChange.delete_all
      run = EvaluationRun.create!(kind: "triage", scope: {}, state: "running")
      expect(caveats("vulnerabilities")).to eq([ "retriage_pending" ])
      run.update!(state: "failed")
      expect(caveats("vulnerabilities")).to eq([ "retriage_failed" ])
      expect(json.dig("cis", "caveats")).to eq([]) # a vulnerability run qualifies only the vulnerability counts
    end

    it "says when the summary row waits in the recount queue, or an upgrade's recount has not reached the host" do
      ApplicationRecord.connection.execute("INSERT INTO host_compliance_recounts (host_id) VALUES (#{host.id})")
      expect(caveats("vulnerabilities")).to eq([ "summary_recount_pending" ])
      ApplicationRecord.connection.execute("DELETE FROM host_compliance_recounts")
      ApplicationRecord.connection.execute("CREATE TABLE compliance_kernel_recounts (id smallint PRIMARY KEY, last_host_id bigint NOT NULL)")
      ApplicationRecord.connection.execute("INSERT INTO compliance_kernel_recounts VALUES (1, #{host.id - 1})")
      expect(caveats("vulnerabilities")).to eq([ "upgrade_recount_pending" ])
      ApplicationRecord.connection.execute("UPDATE compliance_kernel_recounts SET last_host_id = #{host.id}")
      expect(caveats("vulnerabilities")).to eq([])
    end

    it "says when the config report is overdue, when a changed one waits for evaluation, and when a rule change's run waits or failed" do
      HostConfig.where(host_id: host.id).update_all(received_at: 3.days.ago)
      expect(caveats("cis")).to eq([ "config_report_overdue" ])
      HostConfig.where(host_id: host.id).update_all(received_at: 1.hour.ago)

      snapshot = ->(at) { ConfigSnapshot.create!(host_id: host.id, facts: {}, content_hash: SecureRandom.hex(32), manifest_version: 1, report_id: SecureRandom.uuid,
                                                 collected_at: at, received_at: at) }
      evaluated_from = snapshot.(2.hours.ago)
      CisResult.where(host_id: host.id).update_all(config_snapshot_id: evaluated_from.id)
      expect(caveats("cis")).to eq([])
      snapshot.(1.hour.ago)
      expect(caveats("cis")).to eq([ "config_report_pending" ])
      ConfigSnapshot.where(host_id: host.id).where.not(id: evaluated_from.id).delete_all

      run = EvaluationRun.create!(kind: "cis_rules", scope: { "rule_ids" => [ rules[0].id ] }, state: "queued")
      expect(caveats("cis")).to eq([ "rule_evaluation_pending" ])
      run.update!(state: "failed")
      expect(caveats("cis")).to eq([ "rule_evaluation_failed" ])
      expect(json.dig("vulnerabilities", "caveats")).to eq([]) # a rule run qualifies only the CIS counts
    end
  end

  describe "who may read, and what is read" do
    it "reads any host, retired, revoked, or another lineage's, with no audit entry, and 404 for an unknown id" do
      console = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:preregister], expiry: "90d", actor: Audit::SYSTEM)
      post_api("/api/operator/v1/hosts", { name: "vm-02", hostname: "vm-02.example.lan" }, console.plaintext)
      theirs = Host.find(json.dig("host", "id"))
      [ create(:host, :retired), create(:host, :revoked), theirs ].each do |other|
        compliance(other.id)
        expect_contract
        expect(json["host_id"]).to eq(other.id)
      end
      entries = host && AuditEntry.count
      compliance
      expect(AuditEntry.count).to eq(entries)
      compliance(999_999_999)
      expect(response).to have_http_status(:not_found)
      expect(json.dig("error", "code")).to eq("not_found")
    end

    it "needs compliance:read, which no other scope implies, checked before any lookup" do
      everything_else = ServiceCredentials.create!(name: "Console", scopes: ServiceCredential::SCOPES - %w[compliance:read], expiry: "90d", actor: Audit::SYSTEM)
      [ host.id, 999_999_999 ].each do |id|
        compliance(id, as: everything_else.plaintext)
        expect(response).to have_http_status(:forbidden)
        expect(json.dig("error", "code")).to eq("scope_required")
      end
      compliance(host.id, as: nil)
      expect(response).to have_http_status(:unauthorized)
    end

    it "never shows the machine identifier, a rule's text, or anything about a credential, and records the credential's last use" do
      evaluated_host!
      host.update_columns(reported_machine_id: "0123456789abcdef0123456789abcdef")
      compliance
      expect(response.body).not_to include("0123456789abcdef")
      expect(response.body).not_to include(rules[2].current_version.title)
      expect(response.body).not_to include(host.agent_credentials.first.key_id)
      expect(reader.record.reload).to have_attributes(last_used_from: address, last_used_at: be_present)
    end

    it "reads the summary row, never the host's findings, in a fixed number of statements however many there are" do
      evaluated_host!
      statements = []
      callback = ->(*, payload) { statements << payload[:sql] unless payload[:name].in?(%w[SCHEMA TRANSACTION]) }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { compliance }
      expect_contract
      expect(statements.grep(/vulnerability_findings/)).to eq([])
      few = statements.size
      findings!(host, *Array.new(50, "low"), rule: "I1")
      statements.clear
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { compliance }
      expect(statements.size).to eq(few)
    end
  end
end
