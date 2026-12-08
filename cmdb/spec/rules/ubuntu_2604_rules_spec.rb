require "rails_helper"

# The starter CIS-aligned rule set for Ubuntu 26.04 LTS (UB-CIS, UB-S19, FR-S.7, FR-2.2, DEC-10, DEC-36): the same
# four checks as debian_13_rules_spec.rb (it validates and imports, its fixtures are valid values, every rule passes
# and fails on them, and the wording rules), and that it never changes what a Debian host gets.
RSpec.describe "Starter rules: config/rules/ubuntu-26.04.yml" do
  path = Rails.root.join("config/rules/ubuntu-26.04.yml")
  debian_path = Rails.root.join("config/rules/debian-13.yml")
  file = CisRules::RuleFile.parse(path.read)
  debian_file = CisRules::RuleFile.parse(debian_path.read)
  fixtures = YAML.safe_load_file(Rails.root.join("spec/fixtures/cis_rules/ubuntu-26.04.yml"), permitted_classes: [], aliases: false)
  debian_fixtures = YAML.safe_load_file(Rails.root.join("spec/fixtures/cis_rules/debian-13.yml"), permitted_classes: [], aliases: false)
  ubuntu2604 = { "id" => "ubuntu", "version_id" => "26.04" }
  debian13 = { "id" => "debian", "version_id" => "13" }
  definitions = file.rules.map(&:definition)

  def facts(rule, value) = { rule.fact => { "state" => "ok", "value" => value, "reason" => nil } }

  it "validates as a whole, and covers Ubuntu 26.04 only" do
    expect(file.errors).to eq([])
    expect(file.rules.size).to eq(73)
    expect(file.platforms).to eq([ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ])
    expect(definitions.map(&:applies_to).uniq).to eq([ [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ] ])
    expect(definitions.map(&:key)).to all(start_with("ubuntu-2604-"))
  end

  it "has a rule for every Debian 13 rule, on the same fact, plus the ufw rules" do
    ubuntu = definitions.to_h { |rule| [ rule.key.delete_prefix("ubuntu-2604-"), rule.fact ] }
    debian = debian_file.rules.map(&:definition).to_h { |rule| [ rule.key, rule.fact ] }
    expect(ubuntu.slice(*debian.keys)).to eq(debian)
    expect(ubuntu.except(*debian.keys)).to eq("firewall-ufw" => "firewall.backend", "ufw-service" => "service:ufw.service")
  end

  it "imports, enabled, and imports again with no new version" do
    first = CisRules::Import.call(path.read, actor: Audit::SYSTEM)
    expect(first).to have_attributes(ok?: true, created: definitions.map(&:key))
    expect(CisRule.enabled.count).to eq(file.rules.size)
    expect(CisRules::Import.call(path.read, actor: Audit::SYSTEM)).to have_attributes(ok?: true, changed?: false)
  end

  it "has fixtures for exactly its rules, and every fixture value is one the manifest accepts for the fact" do
    expect(fixtures.keys).to match_array(definitions.map(&:key))
    definitions.each do |rule|
      fact = ConfigManifest.current.fact(rule.fact)
      values = fixtures.fetch(rule.key, {}).values_at("pass", "fail") + fixtures.fetch(rule.key, {}).values_at("also_pass", "also_fail").compact.flatten(1)
      values.each { |value| expect(fact.value_errors(value)).to eq([]), "#{rule.key}: #{value.inspect} #{fact.value_errors(value).join(', ')}" }
    end
  end

  definitions.each do |rule|
    cases = fixtures.fetch(rule.key, {})
    it "#{rule.key} passes and fails on its fixtures" do
      expect(cases.keys).to include("pass", "fail")
      { "pass" => [ cases["pass"], *cases["also_pass"] ], "fail" => [ cases["fail"], *cases["also_fail"] ] }.each do |expected, values|
        values.each do |value|
          outcome = CisRules::Evaluator.call(rule, facts(rule, value), ubuntu2604)
          expect(outcome.result).to eq(expected), "#{rule.key} with #{value.inspect}: #{outcome.result} (#{outcome.reason})"
        end
      end
    end
  end

  it "fails the MAC rule on OpenSSH's stock list, which offers UMAC algorithms" do
    rule = definitions.find { |definition| definition.key == "ubuntu-2604-ssh-macs-strong" }
    stock = %w[umac-64-etm@openssh.com umac-128-etm@openssh.com hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com hmac-sha1-etm@openssh.com
               umac-64@openssh.com umac-128@openssh.com hmac-sha2-256 hmac-sha2-512 hmac-sha1]
    expect(CisRules::Evaluator.call(rule, facts(rule, stock), ubuntu2604).result).to eq("fail")
  end

  it "is not_readable when a fact cannot be read" do
    rule = definitions.first
    unreadable = { rule.fact => { "state" => "unreadable", "value" => nil, "reason" => "Permission denied." } }
    expect(CisRules::Evaluator.call(rule, unreadable, ubuntu2604)).to have_attributes(result: "not_readable", reason: "Permission denied.")
  end

  describe "the two distributions apart (UB-S19)" do
    it "is not_applicable for every Ubuntu rule on Debian 13 (and other Ubuntu releases), and every Debian rule on Ubuntu 26.04" do
      definitions.each do |rule|
        [ debian13, { "id" => "ubuntu", "version_id" => "24.04" }, { "id" => "ubuntu", "version_id" => "26.10" } ].each do |os|
          expect(CisRules::Evaluator.call(rule, facts(rule, fixtures.dig(rule.key, "pass")), os).result).to eq("not_applicable"), "#{rule.key} on #{os}"
        end
      end
      debian_file.rules.map(&:definition).each do |rule|
        expect(CisRules::Evaluator.call(rule, facts(rule, debian_fixtures.dig(rule.key, "pass")), ubuntu2604).result).to eq("not_applicable"), rule.key
      end
    end

    it "leaves a Debian host's pass rate as it was, and evaluates pass, fail, and not readable on an Ubuntu host (AC-4.4)" do
      allow(CisEvaluationJob).to receive(:perform_later)
      debian_host = enrolled_host.first
      ubuntu_host = enrolled_host.first
      record_inventory(debian_host)
      record_inventory(ubuntu_host, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" })
      # Half the Debian facts pass, half fail, so the rate is neither 0 nor 1. The Ubuntu host passes every rule but the MAC
      # rule, which fails, and cannot read the root login setting.
      debian_facts = debian_file.rules.map(&:definition).each_with_index.to_h { |rule, index| [ rule.fact, ok_fact(debian_fixtures.dig(rule.key, index.even? ? "pass" : "fail")) ] }
      ubuntu_facts = definitions.to_h { |rule| [ rule.fact, ok_fact(fixtures.dig(rule.key, rule.key == "ubuntu-2604-ssh-macs-strong" ? "fail" : "pass")) ] }
      ubuntu_facts["sshd.permitrootlogin"] = { "state" => "unreadable", "value" => nil, "reason" => "sshd -T failed." }
      record_config(debian_host, debian_facts)
      record_config(ubuntu_host, ubuntu_facts)

      expect(CisRules::Import.call(debian_path.read, actor: Audit::SYSTEM)).to be_ok
      CisEvaluation.evaluate!([ debian_host.id, ubuntu_host.id ])
      before = CisCompliance.for_host(debian_host.id)
      expect(before.pass_rate).to be_between(0.1, 0.9)

      expect(CisRules::Import.call(path.read, actor: Audit::SYSTEM)).to be_ok
      CisEvaluation.evaluate!([ debian_host.id, ubuntu_host.id ])
      after = CisCompliance.for_host(debian_host.id)
      expect(after).to have_attributes(passed: before.passed, failed: before.failed, not_readable: before.not_readable, not_applicable: before.not_applicable + file.rules.size)
      expect(after.pass_rate).to eq(before.pass_rate)
      expect(CisCompliance.for_host(ubuntu_host.id)).to have_attributes(passed: file.rules.size - 2, failed: 1, not_readable: 1, not_applicable: debian_file.rules.size)
      expect(CisResult.where(host: ubuntu_host).joins(:cis_rule).where(result: %w[fail not_readable]).pluck("cis_rules.key", :result))
        .to contain_exactly([ "ubuntu-2604-ssh-macs-strong", "fail" ], [ "ubuntu-2604-ssh-root-login-off", "not_readable" ])
    end
  end

  describe "wording (DEC-10)" do
    it "references a CIS Ubuntu Linux 26.04 LTS v1.0.0 section number only, as a pointer" do
      expect(definitions.map(&:reference)).to all(match(/\ACIS Ubuntu Linux 26\.04 LTS v1\.0\.0 \d+(\.\d+)*\z/))
    end

    # These cite a section, not a recommendation, as docs/operations/cis-rules.md lists them (review of #395): five
    # checks the benchmark does not make, and two that read less than their recommendation asks.
    it "cites a section heading for exactly the rules the docs list as ours or partial" do
      headings = { "4" => true, "1.2.2" => true, "2.1" => true, "5.1" => true, "5.2" => true }
      cited = definitions.select { |rule| headings.key?(rule.reference.split.last) }.map { |rule| rule.key.delete_prefix("ubuntu-2604-") }
      expect(cited).to match_array(%w[ssh-password-login-off firewall-enabled automatic-updates sudoers-access rsh-not-in-use dhcp-server-not-in-use telnet-not-in-use])
    end

    it "gives every rule its own title, in short sentences of our own, never claiming compliance" do
      titles = definitions.map(&:title)
      expect(titles.uniq.size).to eq(titles.size)
      expect(titles).to all(satisfy { |title| title.length.between?(10, 80) && !title.start_with?("Ensure") })
      texts = definitions.flat_map { |rule| [ rule.title, rule.remediation ] }
      expect(texts.grep(/complian/i)).to eq([])
      expect(texts.grep(/Debian/)).to eq([])
    end
  end
end
