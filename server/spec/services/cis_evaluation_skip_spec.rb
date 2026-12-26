require "rails_helper"

# UB-CIS-SKIP (#406, ADR 0036 section 7): the evaluator stores no result or history row for a rule whose applies_to
# cannot match the host's os, and every reader derives what it would have stored. The readers are checked against the
# old state itself: the old evaluator's storage is reproduced (old_rows!: the evaluator run with every rule stored, as
# before this change), every page and read is taken with those rows and without them, and the two must be the same.
# Hosts the rule can apply to that have not been evaluated yet are checked on their own (review of #412): never not
# applicable, never "passes on all".
RSpec.describe "CIS results only for rules that can apply (UB-CIS-SKIP)", :signed_in, type: :request do
  debian_text = Rails.root.join("config/rules/debian-13.yml").read
  ubuntu_text = Rails.root.join("config/rules/ubuntu-26.04.yml").read
  debian_fixtures = YAML.safe_load_file(Rails.root.join("spec/fixtures/cis_rules/debian-13.yml"))
  ubuntu_fixtures = YAML.safe_load_file(Rails.root.join("spec/fixtures/cis_rules/ubuntu-26.04.yml"))
  debian_count = CisRules::RuleFile.parse(debian_text).rules.size
  ubuntu_count = CisRules::RuleFile.parse(ubuntu_text).rules.size
  ubuntu_os = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  def import(text) = expect(CisRules::Import.call(text, actor: Audit::SYSTEM)).to(be_ok)

  def evaluate(hosts = Host.in_fleet) = CisEvaluation.evaluate!(Array(hosts).map(&:id))

  # Facts that pass half the rules and fail the other half, so pass rates are neither 0 nor 1.
  def facts_for(fixtures, keys)
    rules = CisRule.where(key: keys).includes(:current_version).order(:key)
    rules.each_with_index.to_h { |rule, i| [ rule.current_version.fact, ok_fact(fixtures.fetch(rule.key.delete_prefix("ubuntu-2604-").then { |k| fixtures.key?(rule.key) ? rule.key : k }).fetch(i.even? ? "pass" : "fail")) ] }
  end

  def host(name, os: nil, facts: nil)
    host = enrolled_host(name:, hostname: "#{name}.example.lan").first
    record_inventory(host, **(os ? { os: } : {})) unless os == :none
    record_config(host, facts) if facts
    host
  end

  def rows(host) = CisResult.where(host:).joins(:cis_rule).pluck("cis_rules.key", :result).sort

  let!(:fleet) do
    import(debian_text)
    import(ubuntu_text)
    CisRule.transaction { CisRule.find_by!(key: "ubuntu-2604-cups-not-in-use").disable!(actor: Audit::SYSTEM) }
    debian_keys = CisRule.where.not("key LIKE 'ubuntu-2604-%'").pluck(:key)
    ubuntu_keys = CisRule.where("key LIKE 'ubuntu-2604-%'").pluck(:key)
    hosts = {
      debian: host("deb-01", facts: facts_for(debian_fixtures, debian_keys)),
      ubuntu: host("ubu-01", os: ubuntu_os, facts: facts_for(ubuntu_fixtures, ubuntu_keys)),
      interim: host("ubu-02", os: ubuntu_os.merge("version_id" => "26.10", "pretty_name" => "Ubuntu 26.10"), facts: {}),
      silent: host("deb-02"),                       # no config report
      bare: host("bare-01", os: :none, facts: {})   # no inventory: its os is unknown
    }
    evaluate
    hosts
  end

  # The rows the evaluator stored before UB-CIS-SKIP, made by the old evaluator's own rule rather than by the readers'
  # derivation: every rule is stored on every host (stored? true), so the evaluator writes what it wrote then, dated as
  # the run it repeats. Returns how many rows it added.
  def old_rows!(now: CisResult.maximum(:evaluated_at) || Time.current)
    before = CisResult.count
    allow(CisEvaluation).to receive(:stored?).and_return(true)
    CisEvaluation.evaluate!(Host.in_fleet.ids, now:)
    allow(CisEvaluation).to receive(:stored?).and_call_original
    CisResult.count - before
  end

  describe "the evaluator" do
    it "stores rows only for the rules that can apply: none for Ubuntu rules on Debian, none for Debian rules on Ubuntu, none on 26.10" do
      expect(rows(fleet[:debian]).map(&:first)).to all(satisfy { |key| !key.start_with?("ubuntu-2604-") })
      expect(rows(fleet[:debian]).size).to eq(debian_count)
      expect(rows(fleet[:ubuntu]).map(&:first)).to all(start_with("ubuntu-2604-"))
      expect(rows(fleet[:ubuntu]).size).to eq(ubuntu_count)
      expect(rows(fleet[:interim])).to eq([])
      expect(rows(fleet[:bare]).size).to eq(debian_count + ubuntu_count) # os unknown: every rule, not_readable or not_evaluated
      expect(rows(fleet[:silent]).map(&:last).uniq).to eq([ "not_evaluated" ])
      expect(rows(fleet[:silent]).size).to eq(debian_count)
      expect(CisResultChange.where(host_id: fleet.values_at(:debian, :ubuntu, :interim)).where(to_result: "not_applicable")).to be_empty
      expect(CisResult.where(result: "not_applicable")).to be_empty
    end

    it "sizes chunks by the rules one platform can have, not by every rule, and counts the rows it wrote" do
      expect(CisEvaluation.send(:rules_per_host, nil)).to eq(ubuntu_count) # 73 > 71, never 144
      expect(CisEvaluation.send(:chunk_cap, CisEvaluation.send(:rules_per_host, nil))).to eq(13)
      expect(CisEvaluation.send(:rules_per_host, CisRule.where(key: %w[ssh-root-login-off ubuntu-2604-ssh-root-login-off]).ids)).to eq(1)
      expect(CisEvaluation.send(:rules_per_host, [])).to eq(0)
      outcome = evaluate(fleet.values_at(:debian, :interim))
      expect(outcome).to have_attributes(hosts: 2, results: debian_count, changes: 0)
    end

    it "runs a fleet-wide rule change on the hosts the rule cannot apply to without writing a row" do
      rule = CisRule.find_by!(key: "ubuntu-2604-ssh-root-login-off")
      before = [ CisResult.count, CisResultChange.count ]
      outcome = CisEvaluation.evaluate!(fleet.values.map(&:id), rule_ids: [ rule.id ])
      expect(outcome.results).to eq(2) # the Ubuntu host and the host with no os
      expect([ CisResult.count, CisResultChange.count ]).to eq(before)
    end

    describe "when a host's os changes" do
      it "deletes the rows that no longer apply, keeping a change to not_applicable for each real result only" do
        debian = fleet[:debian]
        real = CisResult.where(host: debian, result: %w[pass fail not_readable]).count
        expect(real).to eq(debian_count)
        record_inventory(debian, os: ubuntu_os)
        outcome = travel(1.minute) { evaluate([ debian ]) }
        expect(outcome.changed_host_ids).to eq([ debian.id ]) # its counted results went: the live refresh redraws it
        expect(rows(debian).map(&:first)).to all(start_with("ubuntu-2604-"))
        dropped = CisResultChange.where(host: debian, to_result: "not_applicable")
        expect(dropped.count).to eq(real)
        expect(dropped.pluck(:from_result).uniq).to match_array(%w[pass fail not_readable] & CisResultChange.where(host: debian).pluck(:from_result))
        expect(dropped.pluck(:reason).uniq).to eq([ "Applies to debian 13; this host runs ubuntu 26.04." ])
        expect(CisCompliance.for_host(debian.id)).to have_attributes(not_applicable: debian_count)
      end

      it "deletes a stored not_applicable or not_evaluated row with no history row" do
        old_rows!
        silent = fleet[:silent]
        record_inventory(silent, os: ubuntu_os)
        expect { evaluate([ silent ]) }.not_to change(CisResultChange, :count)
        expect(rows(silent).map(&:first)).to all(start_with("ubuntu-2604-"))
        expect(rows(silent).size).to eq(ubuntu_count)
      end

      it "treats an applies_to edit the same way" do
        rule = CisRule.find_by!(key: "ssh-root-login-off")
        stored = CisResult.find_by!(host: fleet[:debian], cis_rule: rule)
        definition = rule.current_version.definition.to_h.merge(applies_to: [ { "distribution" => "debian", "versions" => [ "12" ] } ])
        CisRule.transaction { CisRule.define!(CisRules::Definition.new(**definition), actor: Audit::SYSTEM) }
        outcome = CisEvaluation.evaluate!(Host.in_fleet.ids, rule_ids: [ rule.id ])
        expect(outcome.changed_host_ids).to eq([ fleet[:debian].id ]) # only its dropped real result changes what it shows
        expect(CisResult.where(cis_rule: rule, host: fleet.values_at(:debian, :silent))).to be_empty
        expect(CisResultChange.where(cis_rule: rule, to_result: "not_applicable").pluck(:host_id, :from_result)).to eq([ [ fleet[:debian].id, stored.result ] ])
        expect(CisResult.where(cis_rule: rule, host: fleet[:bare]).pluck(:result)).to eq([ "not_readable" ]) # os unknown: kept
      end
    end
  end

  describe "every reader shows the same with the old rows stored and with them derived" do
    def views(fleet)
      rules = CisRule.where(key: %w[ssh-root-login-off ubuntu-2604-ssh-root-login-off ubuntu-2604-cups-not-in-use ubuntu-2604-firewall-ufw]).includes(:current_version)
      section = ->(path, css) { get(path) && Nokogiri::HTML(response.body).css(css).map { |node| node.text.squish } }
      out = {}
      fleet.each do |name, host|
        out["summary #{name}"] = CisCompliance.for_host(host.id).to_h
        out["tab_rows #{name}"] = CisCompliance.tab_rows(host.id).map { |rule, result| [ rule.key, result&.result, result&.reason, result&.cis_rule_version_id ] }
        read = HostComplianceRead.new(host).as_json["cis"]
        out["operator api #{name}"] = name == :interim ? read.except("evaluated_at") : read # asserted on its own below
        out["config tab #{name}"] = section.("/hosts/#{host.id}/config?result=all&other=1", "#results_section .chips, #results_section tr.check, #results_section p")
        out["host page #{name}"] = section.("/hosts/#{host.id}", ".tiles, .glance")
      end
      out["rules list"] = RuleList.new.all_rows.map { |row| [ row.rule.key, row.fleet.counts.sort.to_h ] }
      out["rules page"] = section.("/rules?q=ufw", "table tbody tr")
      rules.each do |rule|
        out["rule #{rule.key}"] = RuleResults.new(rule).rows.map { |row| [ row.host.id, row.result, row.reason, row.version&.id ] }
        # The page, apart from the "Changed" column: a derived result has no time it was stored.
        get "/rules/#{rule.id}"
        page = Nokogiri::HTML(response.body)
        out["rule page #{rule.key}"] = page.css("table tbody tr").map { |tr| tr.css("td").map { |td| td.text.squish }.first(4) } + page.css(".intro").map { |p| p.text.squish }
        out["version page #{rule.key}"] = section.("/rules/#{rule.id}/versions/1", ".tail")
        out["dry run #{rule.key}"] = CisDryRun.call(rule.current_version.definition).preview.counts.to_h
      end
      out["compliance"] = section.("/compliance", "table tbody tr, #fleet_pass_rate")
      out
    end

    it "keeps listing a stale real result on the Configuration tab until the evaluator drops it" do
      debian = fleet[:debian]
      record_inventory(debian, os: ubuntu_os) # evaluation not run yet: its Debian results are still stored
      get "/hosts/#{debian.id}/config", params: { result: "fail" }
      failing = CisResult.where(host: debian, result: "fail").joins(:cis_rule).pluck("cis_rules.key").map { |key| "check_#{key}" }
      expect(failing).not_to be_empty
      expect(Nokogiri::HTML(response.body).css("tr.check").map { |row| row["id"] }).to match_array(failing)
    end

    it "derives what the evaluator used to store, on every page and read" do
      fleet # set up before the clock stops
      # The clock stops so both reads show the same ages ("seen a minute ago"), however slow the machine.
      derived, added, stored = freeze_time do
        before = views(fleet)
        rows = old_rows!(now: CisResult.maximum(:evaluated_at)) # as stored by the same run
        [ before, rows, views(fleet) ]
      end
      # Ubuntu rules on the two Debian hosts, Debian rules on the Ubuntu host, and both on the 26.10 host.
      expect(added).to eq(ubuntu_count * 2 + debian_count + debian_count + ubuntu_count)
      derived.each_key { |key| expect(stored[key]).to eq(derived[key]), key }
      expect(CisResultChange.where(to_result: "not_applicable").count).to eq(CisResult.where(result: "not_applicable").count) # and its history
      expect(derived["summary debian"]).to include(not_applicable: ubuntu_count - 1, not_evaluated: 1) # the disabled Ubuntu rule
      expect(derived["summary interim"]).to include(not_applicable: debian_count + ubuntu_count - 1, not_evaluated: 1, passed: 0)
      expect(derived["summary silent"]).to include(not_evaluated: debian_count + ubuntu_count, not_applicable: 0)
    end

    # The two things a stored row said that a derived one cannot, asserted on their own rather than left out above.
    it "shows no stored time for a derived result, and gives an all-derived host its config report's time as evaluated_at" do
      rule = CisRule.find_by!(key: "ubuntu-2604-ssh-root-login-off")
      get "/rules/#{rule.id}"
      row = Nokogiri::HTML(response.body).css("table tbody tr").find { |tr| tr.text.include?("deb-01") }
      expect(row.css("td").map { |td| td.text.squish }.values_at(1, 4)).to eq([ "Not applicable", "—" ])
      read = HostComplianceRead.new(fleet[:interim]).as_json["cis"]
      expect(read).to include("evaluated" => true, "evaluated_at" => HostConfig.find_by!(host: fleet[:interim]).received_at.utc.iso8601,
                              "not_applicable" => debian_count + ubuntu_count - 1, "not_evaluated" => 1)
      old_rows!
      get "/rules/#{rule.id}"
      row = Nokogiri::HTML(response.body).css("table tbody tr").find { |tr| tr.text.include?("deb-01") }
      expect(row.css("td")[4].text.squish).not_to eq("—") # a stored row has the time it changed
    end

    it "is cleaned up by CisEvaluation::StaleRows, which deletes exactly those rows and no real result" do
      before = CisResult.pluck(:id).to_set
      added = old_rows!
      result = CisEvaluation::StaleRows.run!(pause: 0)
      expect(result).to have_attributes(deleted: added, skipped: 0, done: true)
      expect(CisResult.pluck(:id).to_set).to eq(before)
    end
  end

  describe "hosts a rule can apply to that are not evaluated for it yet (review of #412)" do
    # The rule's "Fleet result" lamps on the rules list (its status lamp, Enabled, left out).
    def lamp(rule)
      get "/rules", params: { q: rule.key }
      row = Nokogiri::HTML(response.body).css("tbody tr").find { |tr| tr.text.include?(rule.key) }
      row.css(".lamp").map { |l| l.text.squish } - [ "Enabled" ]
    end

    def fleet_counts(rule) = RuleList.new.all_rows.find { |row| row.rule.id == rule.id }.fleet

    def version_uses(rule) = (get("/rules/#{rule.id}/versions/#{rule.current_version.version}") && Nokogiri::HTML(response.body).at_css(".tail").text.squish)

    let(:new_rule) do
      # Passes wherever it is evaluated, so a half-finished run would read "passes on all" if hosts left were not counted.
      define_cis_rules(cis_rule_hash(key: "debian-new-rule", title: "A new Debian rule", fact: "sshd.permitrootlogin", condition: { "ne" => "never-this-value" })).first
    end

    it "a new rule before its run: the Debian hosts wait, only the Ubuntu hosts are not applicable" do
      new_rule
      counts = fleet_counts(new_rule)
      expect(counts.counts).to include("not_applicable" => 2, "awaiting" => 2) # ubu-01 and ubu-02; deb-01 and bare-01
      expect(lamp(new_rule)).to eq([ "Not evaluated yet on 2 hosts" ])
      expect(version_uses(new_rule)).to start_with("2 hosts' current results use it.") # the two derived not applicable
    end

    it "a half-finished run: one Debian host evaluated, so it does not pass on all hosts it applies to" do
      CisEvaluation.evaluate!([ fleet[:debian].id ], rule_ids: [ new_rule.id ])
      counts = fleet_counts(new_rule)
      expect(counts.counts).to include("not_applicable" => 2, "awaiting" => 1)
      expect(counts["pass"]).to eq(1)
      expect(lamp(new_rule).join(" ")).not_to match(/on all|Passes on all|Not applicable on all/)
      expect(lamp(new_rule)).to include("Not evaluated yet on 1 host")
      expect(RuleList.new(result: "pass").matching.map(&:rule)).not_to include(new_rule)
    end

    it "a version page counts derived results only under the current version" do
      new_rule
      definition = new_rule.current_version.definition.to_h.merge(title: "A new Debian rule, renamed")
      CisRule.transaction { CisRule.define!(CisRules::Definition.new(**definition), actor: Audit::SYSTEM) }
      get "/rules/#{new_rule.id}/versions/1"
      expect(Nokogiri::HTML(response.body).at_css(".tail").text.squish).to start_with("No host's current result uses it now.")
      expect(version_uses(new_rule.reload)).to start_with("2 hosts' current results use it.")
    end

    it "a failed run: the hosts it did not reach still wait, with no end" do
      run = EvaluationRun.start!("cis_rules", "rule_ids" => [ new_rule.id ])
      run.update!(state: "failed", finished_at: Time.current)
      CisEvaluation.evaluate!([ fleet[:bare].id ], rule_ids: [ new_rule.id ]) # one batch got through
      expect(fleet_counts(new_rule).counts).to include("not_readable" => 1, "not_applicable" => 2, "awaiting" => 1)
      expect(lamp(new_rule)).to eq([ "Not readable on 1 of 3 hosts", "Not evaluated yet on 1 host" ])
    end

    it "a widened applies_to before its run: the Ubuntu hosts wait instead of reading not applicable" do
      rule = CisRule.find_by!(key: "ssh-root-login-off")
      definition = rule.current_version.definition.to_h.merge(applies_to: [ { "distribution" => "debian", "versions" => [ "13" ] }, { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ])
      CisRule.transaction { CisRule.define!(CisRules::Definition.new(**definition), actor: Audit::SYSTEM) }
      counts = fleet_counts(rule.reload)
      expect(counts.counts).to include("not_applicable" => 1, "awaiting" => 1) # ubu-02 (26.10) still cannot; ubu-01 waits
      expect(lamp(rule)).to include("Not evaluated yet on 1 host")
      expect(CisCompliance.tab_rows(fleet[:ubuntu].id).find { |r, _| r.id == rule.id }.last).to be_nil # shown as not evaluated yet
    end

    it "a host evaluated before its first config report, then reported: waiting on the rules list and in the API until evaluated" do
      fresh = host("deb-04") # inventory, no config report yet
      CisEvaluation.evaluate!([ fresh.id ]) # as its first inventory's os change makes InventoryRecorder do
      expect(CisResult.where(host: fresh).distinct.pluck(:result)).to eq([ "not_evaluated" ])
      record_config(fresh, facts_for(debian_fixtures, [ "ssh-root-login-off" ])) # CisEvaluationJob not run (stubbed)
      rule = CisRule.find_by!(key: "ssh-root-login-off")
      counts = fleet_counts(rule)
      expect(counts.counts).to include("awaiting" => 1, "not_evaluated" => 1) # deb-04 waits; deb-02 has never reported
      expect(lamp(rule)).to include("Not evaluated yet on 1 host")
      expect(lamp(rule).join(" ")).not_to match(/on all/)
      read = HostComplianceRead.new(fresh).as_json["cis"]
      expect(read).to include("evaluated" => false, "passed" => nil, "failed" => nil, "not_applicable" => nil, "failing_rules" => nil, "evaluated_at" => nil)

      evaluate([ fresh ])
      expect(fleet_counts(rule).counts).not_to include("awaiting")
      expect(HostComplianceRead.new(fresh).as_json["cis"]).to include("evaluated" => true, "not_applicable" => ubuntu_count - 1)
    end

    it "the operator API: a host that reported but was never evaluated is not evaluated, with nulls, as before" do
      pending = host("deb-03", facts: {})
      read = HostComplianceRead.new(pending).as_json["cis"]
      expect(read).to include("evaluated" => false, "passed" => nil, "failed" => nil, "not_applicable" => nil, "failing_rules" => nil, "evaluated_at" => nil, "score" => nil)
      evaluate([ pending ])
      expect(HostComplianceRead.new(pending).as_json["cis"]).to include("evaluated" => true, "not_applicable" => ubuntu_count - 1)
    end
  end

  describe "statements" do
    def statements
      seen = []
      callback = ->(*, payload) { seen << payload[:sql] unless payload[:name].in?(%w[SCHEMA TRANSACTION]) || payload[:cached] }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { yield }
      seen.size
    end

    it "reads each reader in a fixed number of statements, whatever the hosts and rules" do
      ubuntu_rule = CisRule.find_by!(key: "ubuntu-2604-ssh-root-login-off")
      definition = CisRule.find_by!(key: "ssh-root-login-off").current_version.definition
      counts = -> do
        {
          tab_rows: statements { CisCompliance.tab_rows(fleet[:debian].id) },
          for_host: statements { CisCompliance.for_host(fleet[:debian].id) },
          rule_list: statements { RuleList.new.all_rows },
          rule_results: statements { RuleResults.new(ubuntu_rule).rows },
          version_derived: statements { CisPlatformCounts.derived_not_applicable(ubuntu_rule) },
          dry_run: statements { CisDryRun.call(definition) },
          operator_api: statements { HostComplianceRead.new(fleet[:debian]).as_json }
        }
      end
      counts.() # the first read of a partition check is not cached yet
      few = counts.()
      # Before UB-CIS-SKIP: tab_rows 4, for_host 2, rule_list 3, rule_results 5, dry_run 7, operator_api 14 (the host os is
      # read once more by tab_rows and for_host; RuleResults reads it with the hosts, the operator API in its host
      # statement; the rules list counts the platforms in its one counting statement; a version page adds one). The operator
      # API's 15 in its own spec count the request's statements too; this counts the read alone (14 until #529 moved whether
      # a config report waits into its host statement).
      expect(few).to eq(tab_rows: 5, for_host: 3, rule_list: 3, rule_results: 5, version_derived: 1, dry_run: 7, operator_api: 12)
      3.times { |i| host("more-#{i}", os: ubuntu_os, facts: {}) }
      host("more-debian", facts: {})
      define_cis_rules(*Array.new(3) { |i| cis_rule_hash(key: "debian-more-#{i}") },
                       *Array.new(3) { |i| cis_rule_hash(key: "ubuntu-more-#{i}", applies_to: [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ]) })
      evaluate
      expect(counts.()).to eq(few)
    end
  end
end
