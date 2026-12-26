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
  # A Debian 13 host that has reported its inventory, so it is in the fleet profile (no distribution_not_in_profile).
  let(:host) { enrolled_host(name: "vm-01", hostname: "vm-01.example.lan").first.tap { |h| record_heartbeat(h) && record_inventory(h) } }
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
    host.agent_credentials.update_all(created_at: 1.day.ago) # its reports are this machine's
    host_config!(host)
    package_set!(host)
    vulns_evaluated!(host)
    findings!(host, "critical", "high", rule: "F1")
    findings!(host, "high", rule: "N1")
    findings!(host, "low", "low", "medium", rule: "L5")
    findings!(host, "low", rule: "I1")
    findings!(host, "critical", state: "resolved")
    # Current listener evidence (rule N5 can apply): a library scan received an hour ago.
    HostApplicability.create!(host:, in_use_reported: true, library_scan: "ran", loaded_by_listeners: [], library_scan_received_at: 1.hour.ago)
    fresh_sources!
    # Defining the rules queued their fleet-wide evaluation run (rule_evaluation_pending): it has run.
    EvaluationRun.where(kind: "cis_rules").update_all(state: "finished", finished_at: Time.current)
    host
  end

  # UB-CIS-SKIP (#406, review of #412): rules that cannot apply to the host's os have no stored result and count as
  # not applicable from its os, but never make a host that was never evaluated read as evaluated.
  describe "rules for other systems" do
    let(:ubuntu_rules) { define_cis_rules(cis_rule_hash(key: "ubuntu-a", applies_to: [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ])) }

    before do
      allow(CisEvaluationJob).to receive(:perform_later)
      record_inventory(host) # Debian 13
    end

    it "keeps a host that reported but was never evaluated not evaluated, with null counts, as before" do
      rules
      ubuntu_rules
      host_config!(host)
      compliance
      expect_contract
      expect(json["cis"]).to include("evaluated" => false, "passed" => nil, "failed" => nil, "not_applicable" => nil, "not_evaluated" => nil,
                                     "score" => nil, "failing_rules" => nil, "evaluated_at" => nil)
    end

    # Re-review of #412: every new host is evaluated before its first config report (its first inventory changes its os),
    # which stores not_evaluated rows. Once it reports, until its evaluation runs (or after that job failed), it must not
    # read as evaluated just because the other distribution's rules are derived not applicable.
    it "keeps a host evaluated before its first report, then reported, not evaluated until it is evaluated again" do
      debian_rule, = define_cis_rules(cis_rule_hash(key: "deb-a"))
      ubuntu_rules
      CisEvaluation.evaluate!([ host.id ]) # before the first config report
      expect(CisResult.where(host:).pluck(:result)).to eq([ "not_evaluated" ])
      # Its re-evaluation is enqueued once the report commits; here enqueuing it fails, so it never runs.
      allow(CisEvaluationJob).to receive(:perform_later).and_raise(StandardError, "the job failed")
      expect { record_config(host) }.to raise_error(StandardError, "the job failed")
      expect(HostConfig.where(host:)).to exist # the report itself is stored
      compliance
      expect_contract
      expect(json["cis"]).to include("evaluated" => false, "passed" => nil, "failed" => nil, "not_applicable" => nil, "not_evaluated" => nil,
                                     "score" => nil, "failing_rules" => nil, "evaluated_at" => nil)

      CisEvaluation.evaluate!([ host.id ])
      compliance
      expect(json["cis"]).to include("evaluated" => true, "not_applicable" => 1, "not_evaluated" => 0)
      expect(json["cis"]["passed"] + json["cis"]["failed"]).to eq(1)
      expect(debian_rule.reload).to be_enabled
    end

    it "counts them as not applicable once the host is evaluated, with the latest stored evaluation as evaluated_at" do
      rules
      ubuntu_rules
      cis_results!(host, rules.to_h { |rule| [ rule, "pass" ] })
      host_config!(host)
      compliance
      expect_contract
      expect(json["cis"]).to include("evaluated" => true, "passed" => rules.size, "not_applicable" => 1, "not_evaluated" => 0, "failing_rules" => [],
                                     "evaluated_at" => CisResult.where(host:).maximum(:evaluated_at).utc.iso8601)
    end

    it "reads a host none of whose rules can apply as evaluated once it has reported, with its config report's time" do
      ubuntu_rules
      host_config!(host, at: 2.hours.ago)
      compliance
      expect_contract
      expect(json["cis"]).to include("evaluated" => true, "passed" => 0, "not_applicable" => 1, "score" => nil, "failing_rules" => [],
                                     "evaluated_at" => HostConfig.find_by!(host:).received_at.utc.iso8601)
    end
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
                "score" => nil, "failing_rules" => nil, "evaluated_at" => nil, "config_report_received_at" => nil, "caveats" => [ { "code" => "not_evaluated", "scope" => "host" } ] }
      none = { "evaluated" => false, "fix" => nil, "attention" => nil, "low_risk" => nil, "ignorable" => nil, "not_triaged" => nil, "evaluated_at" => nil,
               "package_report_received_at" => nil,
               "caveats" => [ { "code" => "not_evaluated", "scope" => "host" }, { "code" => "baseline_unknown", "scope" => "host" } ] } # no config report (UB-DEVIATIONS)
      rules
      compliance
      expect_contract
      expect(json).to eq("host_id" => host.id, "distribution" => { "id" => "debian", "version_id" => "13", "in_fleet_profile" => true }, "cis" => empty,
                         "vulnerabilities" => none)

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
      # No inventory: its distribution is not known, so both parts say it may be outside the fleet profile.
      unknown = [ { "code" => "not_evaluated", "scope" => "host" }, { "code" => "distribution_not_in_profile", "scope" => "host" } ]
      expect(json["cis"]).to eq(empty.merge("caveats" => unknown))
      expect(json["vulnerabilities"]).to include("evaluated" => true, "fix" => 1, "attention" => 0, "low_risk" => 0, "ignorable" => 0,
                                                 "package_report_received_at" => fresh.received_at.utc.iso8601)
    end

    it "gives a host with no config report no CIS counts: CisEvaluation's not evaluated row for every rule is not an evaluation" do
      rules
      CisEvaluation.evaluate!([ host.id ])
      expect(CisResult.where(host_id: host.id).distinct.pluck(:result, :reason)).to eq([ [ "not_evaluated", CisEvaluation::NO_REPORT ] ])
      expect(CisResult.where(host_id: host.id).count).to eq(rules.size)
      compliance
      expect_contract
      expect(json["cis"]).to include("evaluated" => false, "not_evaluated" => nil, "passed" => nil, "evaluated_at" => nil)
    end

    it "takes evaluated_at from the evaluated results only: a newer not evaluated row (a rule disabled) does not make it newer" do
      evaluated_host!
      CisResult.where(host_id: host.id).update_all(evaluated_at: 2.hours.ago)
      newest = 1.hour.ago.change(usec: 0) # one fixed time, so a second ticking over between two reads can't fail it (#369)
      CisResult.where(host_id: host.id, result: "pass").limit(1).update_all(evaluated_at: newest)
      CisResult.where(host_id: host.id, result: "not_evaluated").update_all(evaluated_at: 1.minute.ago)
      compliance
      expect(json.dig("cis", "evaluated_at")).to eq(newest.utc.iso8601)
    end

    it "gives a host that is not evaluated now no counts, even with findings kept from its last evaluation" do
      evaluated_host!
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(state: "not_evaluated", reason: "unsupported_release")
      expect(HostComplianceSummary.find(host.id).vuln_open).to eq(7) # kept, as the dashboard keeps them
      compliance
      expect_contract
      expect(json["vulnerabilities"]).to include("evaluated" => false, "fix" => nil, "not_triaged" => nil, "evaluated_at" => nil, "caveats" => [ { "code" => "not_evaluated", "scope" => "host" } ])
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

    def caveats(part) = (compliance && json.dig(part, "caveats").map { |caveat| caveat["code"] })

    it "counts open findings with no bucket apart, never as every finding in the four buckets" do
      findings!(host, "critical", "high") # no rule: the re-triage has not reached them
      compliance
      expect(json["vulnerabilities"]).to include("fix" => 2, "attention" => 1, "low_risk" => 3, "ignorable" => 1, "not_triaged" => 2,
                                                 "caveats" => [ { "code" => "not_triaged", "scope" => "host" } ])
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
      # The listener evidence turned more than 24 hours old too (LISTENER_FRESH).
      expect(caveats("vulnerabilities")).to eq(%w[baseline_unknown listener_evidence_unknown package_report_old advisory_data_stale tracker_data_stale kev_data_stale epss_data_stale])
      travel_back
      SignalImport.delete_all
      expect(caveats("vulnerabilities")).to eq(%w[kev_data_stale epss_data_stale])
    end

    # ADR 0036 section 3 and honesty rule 8 (UB-PROFILE): a profile's advisory freshness is its verdicts ecosystem's.
    # UB-TRACKERS: tracker_data_stale is the host's own tracker's, so a Ubuntu host with no Ubuntu triage carries it
    # (not available is never fresh), and Debian's fresh tracker says nothing about it.
    it "never takes Debian's advisory data as fresh for a Ubuntu host, and reads a Pro profile's from Ubuntu:26.04:LTS" do
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(ecosystem: "Ubuntu:26.04:LTS")
      expect(caveats("vulnerabilities")).to eq(%w[advisory_data_stale tracker_data_stale]) # Debian:13's import is fresh, and says nothing about Ubuntu
      at = 1.hour.ago
      AdvisoryImport.create!(origin: "file", source: "ubuntu.zip", full: true, state: "succeeded", ecosystems: %w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS],
                             started_at: at, finished_at: at)
      expect(caveats("vulnerabilities")).to eq([ "tracker_data_stale" ])
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(ecosystem: "Ubuntu:26.04:LTS+pro")
      expect(caveats("vulnerabilities")).to eq([ "tracker_data_stale" ])
      AdvisoryImport.where(source: "ubuntu.zip").update_all(ecosystems: %w[Ubuntu:Pro:26.04:LTS]) # Pro data alone covers no profile
      expect(caveats("vulnerabilities")).to eq(%w[advisory_data_stale tracker_data_stale])
    end

    it "leaves the tracker out for a release with no tracker data to read" do
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(ecosystem: "Debian:99")
      expect(caveats("vulnerabilities")).to eq([ "advisory_data_stale" ])
    end

    it "says when a re-triage waits (KEV, EPSS, tracker, advisory changes, or a run) or failed" do
      TriageSignalChange.create!(kind: "epss", cve_id: "CVE-2099-0001", created_at: Time.current)
      expect(caveats("vulnerabilities")).to eq([ "retriage_pending" ])
      TriageSignalChange.delete_all
      TriageSignalChange.create!(kind: "tracker", tracker: "debian", cve_id: "CVE-2099-0002", created_at: Time.current)
      expect(caveats("vulnerabilities")).to eq([ "retriage_pending" ])
      TriageSignalChange.delete_all
      run = EvaluationRun.create!(kind: "triage", scope: {}, state: "running")
      expect(caveats("vulnerabilities")).to eq([ "retriage_pending" ])
      run.update!(state: "failed")
      expect(caveats("vulnerabilities")).to eq([ "retriage_failed" ])
      expect(json.dig("cis", "caveats")).to eq([]) # a vulnerability run qualifies only the vulnerability counts
    end

    it "says when the summary row waits in the recount queue, or an upgrade's recount of a column it reads has not reached the host" do
      ApplicationRecord.connection.execute("INSERT INTO host_compliance_recounts (host_id) VALUES (#{host.id})")
      expect(caveats("vulnerabilities")).to eq([ "summary_recount_pending" ])
      ApplicationRecord.connection.execute("DELETE FROM host_compliance_recounts")
      ApplicationRecord.connection.execute("CREATE TABLE compliance_kernel_recounts (id smallint PRIMARY KEY, last_host_id bigint NOT NULL)")
      ApplicationRecord.connection.execute("INSERT INTO compliance_kernel_recounts VALUES (1, #{host.id - 1})")
      # The kernel recount changes vuln_kernel_not_running, which this read does not return (review of #360, N5).
      expect(caveats("vulnerabilities")).to eq([])
      stub_const("HostComplianceRead::RECOUNTS", %w[compliance_kernel_recounts]) # as an upgrade recounting the buckets would list it
      expect(caveats("vulnerabilities")).to eq([ "upgrade_recount_pending" ])
      ApplicationRecord.connection.execute("UPDATE compliance_kernel_recounts SET last_host_id = #{host.id}")
      expect(caveats("vulnerabilities")).to eq([])
    end

    # #364, owner decision 2026-12-06: a report that changes the host's kernel or listener evidence queues its re-triage
    # and stamps the marker; the caveat holds until the host's transitions clear it, in the same statements.
    it "says when the host's re-triage after a kernel or listener evidence change has not run, in the same statements" do
      statements = lambda do
        list = []
        callback = ->(*, payload) { list << payload[:sql] unless payload[:name].in?(%w[SCHEMA TRANSACTION]) }
        ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { compliance }
        list.size
      end
      quiet = statements.()
      expect(quiet).to eq(15) # the marker is a column of the host statement's evaluation row, as the config report that waits is (#529; and UB-OSV's refused counts are not read here)
      expect(json["distribution"]).to eq("id" => "debian", "version_id" => "13", "in_fleet_profile" => true)
      expect(caveats("vulnerabilities")).to eq([])
      allow(VulnerabilityMatchJob).to receive(:perform_later)
      HostVulnerabilityEvaluation.transaction { VulnerabilityTriage::HostFacts.changed!(host.id) }
      expect(VulnerabilityMatchJob).to have_received(:perform_later).with(having_attributes(arguments: [ { host_ids: [ host.id ] } ]))
      expect(statements.()).to eq(quiet)
      expect(json.dig("vulnerabilities", "caveats")).to eq([ { "code" => "retriage_queued", "scope" => "host" } ])
      expect(json["vulnerabilities"]).to include("fix" => 2, "attention" => 1) # the counts are their source's, the caveat beside them
      expect(json.dig("cis", "caveats")).to eq([]) # no CIS marker (owner, 2026-12-06)
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(retriage_requested_at: nil) # what the host's transitions write
      expect(caveats("vulnerabilities")).to eq([])
    end

    it "says when the last matching run could not check some package and advisory pairs (the tab's unchecked packages)" do
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(not_evaluated_count: 40)
      expect(caveats("vulnerabilities")).to eq([ "packages_not_checked" ])
    end

    it "says when a control is past its last day: its findings stay in Low risk until FindingDecisionExpiryJob ends it" do
      operator = create(:operator)
      # A decision on a new critical KEV finding of its own advisory (decisions are never deleted, one active per advisory).
      decide = lambda do |kind, expires_on|
        finding = findings!(host, "critical", rule: kind == "control" ? "O1" : "N1", kev: true).first
        FindingDecision.insert!({ host_id: host.id, advisory_id: finding.advisory_id, kind:, reason: "Blocked at the firewall.", expires_on:,
                                  created_by_id: operator.id, confirmed: kind == "control", evidence: {} })
      end
      decide.("control", Date.current) # in force through today
      expect(caveats("vulnerabilities")).to eq([])
      decide.("accepted", Date.yesterday) # an accepted risk keeps its findings in Needs attention
      expect(caveats("vulnerabilities")).to eq([ "summary_recount_pending" ]) # its decisions due wait for the recount job
      HostComplianceSummary.drain_recounts!
      expect(caveats("vulnerabilities")).to eq([])
      decide.("control", Date.yesterday)
      compliance
      expect(json["vulnerabilities"]).to include("low_risk" => 5, "attention" => 2) # the lapsed control's critical KEV finding still in Low risk
      expect(json.dig("vulnerabilities", "caveats")).to eq([ { "code" => "control_lapsed", "scope" => "host" } ])
    end

    it "says when the listener evidence is not known (rule N5 cannot apply), as the tab's listeners note does" do
      HostApplicability.where(host_id: host.id).update_all(library_scan: "off", loaded_by_listeners: nil)
      expect(caveats("vulnerabilities")).to eq([ "listener_evidence_unknown" ])
      HostApplicability.where(host_id: host.id).delete_all
      expect(caveats("vulnerabilities")).to eq([ "listener_evidence_unknown" ])
    end

    it "says the package report is old when there is none" do
      HostPackageSet.where(host_id: host.id).delete_all
      expect(caveats("vulnerabilities")).to eq([ "package_report_old" ])
      expect(json.dig("vulnerabilities", "package_report_received_at")).to be_nil
    end

    # UB-DEVIATIONS (#388): each code of the host's baseline, in the statements the read already sent.
    it "lists the host's baseline codes, evaluated or not, in the same statements" do
      statements = []
      count = lambda do
        statements.clear
        ActiveSupport::Notifications.subscribed(->(*, payload) { statements << payload[:sql] unless payload[:name].in?(%w[SCHEMA TRANSACTION]) }, "sql.active_record") { compliance }
        expect_contract
        json.dig("vulnerabilities", "caveats").map { |caveat| caveat["code"] } & BaselineEvaluation::CODES
      end
      expect(count.()).to eq([])
      clean = statements.size
      record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" })
      facts = ubuntu_baseline_facts("snaps.count" => 1, "apt.sources" => [ "x.example.lan s main", "security.ubuntu.com resolute-security main" ], "apt.vendor_packages" => [ "docker-ce amd64 1 download.docker.com" ],
                                    "pro.attached" => true, "livepatch.state" => "applied", "auto_updates.enabled" => false, "needrestart.mode" => "ubuntu_auto",
                                    "kernel.metapackage" => [ "linux-generic-hwe-26.04" ]).except("pro.contract_expires")
      record_config(host, facts, Time.current)
      kernel_checked!(host, true)
      expect(count.()).to eq(BaselineEvaluation::CODES - [ "pro_contract_expired", "security_source_missing" ])
      expect(statements.size).to eq(clean)
      expect(json.dig("cis", "caveats").map { |caveat| caveat["code"] } & BaselineEvaluation::CODES).to eq([])
      record_config(host, facts.merge("pro.contract_expires" => ok_fact("2020-01-31")), Time.current)
      expect(count.()).to eq(BaselineEvaluation::CODES - %w[pro_services_incomplete security_source_missing baseline_unknown])
      HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "no_advisory_data")
      expect(count.()).to include("snaps_installed", "pro_contract_expired")
      expect(json.dig("vulnerabilities", "evaluated")).to be(false)
    end

    it "gives no baseline code beside distribution_not_in_profile, and says when a report is the previous machine's" do
      HostConfig.where(host:).update_all(facts: baseline_facts("apt.sources" => [ "x.example.lan s main" ]))
      expect(caveats("vulnerabilities")).to eq(%w[apt_sources_outside_baseline security_source_missing])
      # Installed again: until the new machine's inventory, its distribution is not known.
      host.agent_credentials.update_all(created_at: 1.second.from_now)
      expect(caveats("vulnerabilities") & [ "distribution_not_in_profile", *BaselineEvaluation::CODES ]).to eq([ "distribution_not_in_profile" ])
      # Installed again since the config report; the inventory is the new machine's.
      HostConfig.where(host:).update_all(received_at: 2.hours.ago)
      host.agent_credentials.update_all(created_at: 1.hour.ago)
      record_inventory(host)
      expect(caveats("vulnerabilities")).to include("baseline_unknown").and(satisfy { |codes| codes.exclude?("apt_sources_outside_baseline") })
      record_inventory(host, os: { "id" => "debian", "version_id" => "14", "pretty_name" => "x" })
      expect(caveats("vulnerabilities") & BaselineEvaluation::CODES).to eq([])
    end

    it "gives every caveat its scope, and lists exactly the codes and scopes the contract allows" do
      schema = JSON.parse(OperatorApi.config.schemas_dir.join("v1/compliance.response.schema.json").read)
      { "cis" => HostComplianceRead::CIS_CAVEATS, "vulnerabilities" => HostComplianceRead::VULNERABILITY_CAVEATS }.each do |part, table|
        items = schema.dig("properties", part, "properties", "caveats", "items", "properties")
        expect(items.dig("code", "enum")).to eq(table.keys)
        expect(table.values.uniq - items.dig("scope", "enum")).to eq([])
      end
      travel 8.days
      compliance
      expect(json.dig("vulnerabilities", "caveats")).to include({ "code" => "package_report_old", "scope" => "host" }, { "code" => "kev_data_stale", "scope" => "fleet" })
    end

    it "reads every fleet-wide reason before the host's rows, so a commit between them never leaves an older count beside an older reason" do
      statements = []
      callback = ->(*, payload) { statements << payload[:sql] unless payload[:name].in?(%w[SCHEMA TRANSACTION]) }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { compliance }
      first_host_row = statements.index { |sql| sql.include?("host_compliance_summaries") }
      fleet = %w[signal_imports evaluation_runs advisory_imports triage_imports settings].map do |table|
        [ table, statements.rindex { |sql| sql.include?(table) } ]
      end
      expect(fleet.to_h.values).to all(be_present)
      expect(fleet.select { |_, i| i > first_host_row }).to eq([])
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
      newer = snapshot.(1.hour.ago)
      expect(caveats("cis")).to eq([ "config_report_pending" ])
      # A rule change's run re-evaluated one rule on the newer snapshot; the others still come from the older one (N2).
      CisResult.where(host_id: host.id, cis_rule_id: rules[0].id).update_all(config_snapshot_id: newer.id)
      expect(caveats("cis")).to eq([ "config_report_pending" ])
      CisResult.where(host_id: host.id).update_all(config_snapshot_id: newer.id) # the host evaluated in full
      expect(caveats("cis")).to eq([])
      ConfigSnapshot.where(host_id: host.id).delete_all
      CisResult.where(host_id: host.id).update_all(config_snapshot_id: evaluated_from.id)
      # A newer snapshot among the rows set aside for a partition move, which CisEvaluation reads too.
      moving = Partitions.set_aside_name("config_snapshots")
      ApplicationRecord.connection.execute("CREATE TABLE #{moving} (LIKE config_snapshots INCLUDING DEFAULTS)")
      ApplicationRecord.connection.execute(<<~SQL.squish)
        INSERT INTO #{moving} (id, host_id, facts, content_hash, manifest_version, report_id, collected_at, received_at, stored_at)
        VALUES (#{newer.id + 1}, #{host.id}, '{}', '#{SecureRandom.hex(32)}', 1, '#{SecureRandom.uuid}', now(), now(), now())
      SQL
      expect(caveats("cis")).to eq([ "config_report_pending" ])
      ApplicationRecord.connection.execute("DROP TABLE #{moving}")

      run = EvaluationRun.create!(kind: "cis_rules", scope: { "rule_ids" => [ rules[0].id ] }, state: "queued")
      expect(caveats("cis")).to eq([ "rule_evaluation_pending" ])
      run.update!(state: "running")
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
