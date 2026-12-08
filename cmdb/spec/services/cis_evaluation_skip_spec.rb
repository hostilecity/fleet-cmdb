require "rails_helper"

# UB-CIS-SKIP (#406, ADR 0036 section 7): the evaluator stores no result or history row for a rule whose applies_to
# cannot match the host's os, and every reader derives what it would have stored. The readers are checked against the
# old state itself: the rows the evaluator used to store are written back (old_rows!), every page and read is taken
# with them and without them, and the two must be the same.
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

  # The rows the evaluator stored before UB-CIS-SKIP: for every host in the fleet and rule that cannot apply to it,
  # what CisEvaluation.outcome gave, naming the current version and latest snapshot when it was evaluated.
  def old_rows!(now: Time.current)
    hosts = Host.in_fleet.includes(:inventory).to_a
    snapshots = ConfigSnapshot.where(host_id: hosts.map(&:id)).order(:host_id, received_at: :desc).group_by(&:host_id).transform_values { |s| s.first.id }
    rows = CisRule.includes(:current_version).flat_map do |rule|
      hosts.filter_map do |host|
        derived = CisEvaluation.derived(rule.current_version, enabled: rule.enabled, reported: snapshots.key?(host.id), os: host.inventory&.stable&.dig("os"))
        next unless derived

        evaluated = derived.result != "not_evaluated"
        { host_id: host.id, cis_rule_id: rule.id, cis_rule_version_id: (rule.current_version_id if evaluated), config_snapshot_id: (snapshots[host.id] if evaluated),
          result: derived.result, observed: nil, reason: derived.reason, evaluated_at: now, changed_at: now }
      end
    end
    CisResult.insert_all!(rows, record_timestamps: false)
    rows.size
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
        out["operator api #{name}"] = name == :interim ? read.except("evaluated_at") : read # see "evaluated_at" below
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
      expect(derived["summary debian"]).to include(not_applicable: ubuntu_count - 1, not_evaluated: 1) # the disabled Ubuntu rule
      expect(derived["summary interim"]).to include(not_applicable: debian_count + ubuntu_count - 1, not_evaluated: 1, passed: 0)
      expect(derived["summary silent"]).to include(not_evaluated: debian_count + ubuntu_count, not_applicable: 0)
    end

    it "is cleaned up by CisEvaluation::StaleRows, which deletes exactly those rows and no real result" do
      before = CisResult.pluck(:id).to_set
      added = old_rows!
      expect(CisEvaluation::StaleRows.count).to eq(added)
      result = CisEvaluation::StaleRows.run!(pause: 0)
      expect(result).to have_attributes(deleted: added, skipped: 0, done: true)
      expect(CisResult.pluck(:id).to_set).to eq(before)
      expect(CisEvaluation::StaleRows.count).to eq(0)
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
          dry_run: statements { CisDryRun.call(definition) }
        }
      end
      counts.() # the first read of a partition check is not cached yet
      few = counts.()
      # Before UB-CIS-SKIP: tab_rows 4, for_host 2, rule_list 3, rule_results 5, dry_run 7 (the host os is read once more
      # by tab_rows and for_host; RuleResults reads it with the hosts, the rules list folds the reporting hosts into its count).
      expect(few).to eq(tab_rows: 5, for_host: 3, rule_list: 3, rule_results: 5, dry_run: 7)
      3.times { |i| host("more-#{i}", os: ubuntu_os, facts: {}) }
      evaluate
      expect(counts.()).to eq(few)
    end
  end
end
