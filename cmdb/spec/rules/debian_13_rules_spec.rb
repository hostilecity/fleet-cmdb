require "rails_helper"

# The starter CIS-aligned rule set for Debian 13 (P2-CIS-RULES, FR-2.2, DEC-10): it validates and imports, and
# every rule passes and fails on hand-chosen values (spec/fixtures/cis_rules/debian-13.yml).
RSpec.describe "Starter rules: config/rules/debian-13.yml" do
  path = Rails.root.join("config/rules/debian-13.yml")
  file = CisRules::RuleFile.parse(path.read)
  fixtures = YAML.safe_load_file(Rails.root.join("spec/fixtures/cis_rules/debian-13.yml"), permitted_classes: [], aliases: false)
  debian13 = { "id" => "debian", "version_id" => "13" }

  def facts(rule, value) = { rule.fact => { "state" => "ok", "value" => value, "reason" => nil } }

  it "validates as a whole" do
    expect(file.errors).to eq([])
    expect(file.rules.size).to be >= 60
  end

  it "imports, enabled, and imports again with no new version" do
    first = CisRules::Import.call(path.read, actor: Audit::SYSTEM)
    expect(first).to have_attributes(ok?: true, created: file.rules.map { |rule| rule.definition.key })
    expect(CisRule.enabled.count).to eq(file.rules.size)
    expect(CisRules::Import.call(path.read, actor: Audit::SYSTEM)).to have_attributes(ok?: true, changed?: false)
  end

  it "has fixtures for exactly its rules, and every fixture value is one the manifest accepts for the fact" do
    expect(fixtures.keys).to match_array(file.rules.map { |rule| rule.definition.key })
    file.rules.map(&:definition).each do |rule|
      fact = ConfigManifest.current.fact(rule.fact)
      values = fixtures.fetch(rule.key, {}).values_at("pass", "fail") + fixtures.fetch(rule.key, {}).values_at("also_pass", "also_fail").compact.flatten(1)
      values.each { |value| expect(fact.value_errors(value)).to eq([]), "#{rule.key}: #{value.inspect} #{fact.value_errors(value).join(', ')}" }
    end
  end

  file.rules.map(&:definition).each do |rule|
    cases = fixtures.fetch(rule.key, {})
    it "#{rule.key} passes and fails on its fixtures" do
      expect(cases.keys).to include("pass", "fail")
      { "pass" => [ cases["pass"], *cases["also_pass"] ], "fail" => [ cases["fail"], *cases["also_fail"] ] }.each do |expected, values|
        values.each do |value|
          outcome = CisRules::Evaluator.call(rule, facts(rule, value), debian13)
          expect(outcome.result).to eq(expected), "#{rule.key} with #{value.inspect}: #{outcome.result} (#{outcome.reason})"
        end
      end
    end
  end

  it "applies to Debian 13 only, and is not_readable when a fact cannot be read" do
    rule = file.rules.first.definition
    expect(CisRules::Evaluator.call(rule, facts(rule, fixtures.dig(rule.key, "pass")), { "id" => "debian", "version_id" => "12" }).result).to eq("not_applicable")
    unreadable = { rule.fact => { "state" => "unreadable", "value" => nil, "reason" => "Permission denied." } }
    expect(CisRules::Evaluator.call(rule, unreadable, debian13)).to have_attributes(result: "not_readable", reason: "Permission denied.")
  end

  describe "wording (DEC-10)" do
    definitions = file.rules.map(&:definition)

    it "references a CIS Debian Linux 13 v1.0.0 section number only, as a pointer" do
      expect(definitions.map(&:reference)).to all(match(/\ACIS Debian Linux 13 v1\.0\.0 \d+(\.\d+)*\z/))
    end

    it "gives every rule its own title, in short sentences of our own, never claiming compliance" do
      titles = definitions.map(&:title)
      expect(titles.uniq.size).to eq(titles.size)
      expect(titles).to all(satisfy { |title| title.length.between?(10, 80) && !title.start_with?("Ensure") })
      texts = definitions.flat_map { |rule| [ rule.title, rule.remediation ] }
      expect(texts.grep(/complian/i)).to eq([])
    end

    it "says DisableForwarding yes alone does not pass the forwarding rules, which read what sshd -T reports (DEB-CIS-WORDING)" do
      { "ssh-x11-forwarding-off" => "X11Forwarding", "ssh-tcp-forwarding-off" => "AllowTcpForwarding" }.each do |key, setting|
        remediation = definitions.find { |rule| rule.key == key }.remediation
        expect(remediation).not_to match(/\(or DisableForwarding yes\)/), key
        expect(remediation).to include("Set #{setting} no", "sshd -T still reports #{setting}, which is what this rule reads, so set both")
      end
    end

    it "names in the DHCP, telnet, rsh, FTP, print and SNMP titles the one unit each rule reads, and says what it does not see (DEB-CIS-WORDING, DEB-CIS-SERVICE-TITLES)" do
      { "ftp-server-not-in-use" => [ "vsftpd.service", "another FTP server, such as ProFTPD or Pure-FTPd, is not seen" ],
        "cups-not-in-use" => [ "cups.service", "cups.socket, which starts CUPS on demand, and another print server are not seen" ],
        "snmp-not-in-use" => [ "snmpd.service", "another SNMP agent is not seen" ],
        "dhcp-server-not-in-use" => [ "isc-dhcp-server.service", "another DHCP server" ],
        "telnet-not-in-use" => [ "telnet.socket", "started by inetd is not seen" ],
        "rsh-not-in-use" => [ "rsh.socket", "started by inetd is not seen" ] }.each do |key, (unit, unseen)|
        rule = definitions.find { |definition| definition.key == key }
        expect(rule.fact).to eq("service:#{unit}"), key
        expect(rule.title).to include(unit)
        expect(rule.remediation).to include("reads #{unit} only", unseen)
      end
    end
  end

  # The changes of wording made since the file was first imported: { rule key => { field => its old text } }, and what each
  # reworded rule still checks. DEB-CIS-WORDING (#397) and DEB-CIS-SERVICE-TITLES (#411) changed nothing else.
  service = { "any" => [ { "absent" => true }, { "all" => [ { "field" => "active", "ne" => "active" }, { "field" => "enabled", "not_in" => %w[enabled enabled-runtime] } ] } ] }
  {
    "DEB-CIS-WORDING" => [
      { "ssh-x11-forwarding-off" => { "remediation" => "Set X11Forwarding no (or DisableForwarding yes) for sshd, then reload ssh." },
        "ssh-tcp-forwarding-off" => { "remediation" => "Set AllowTcpForwarding no (or DisableForwarding yes) for sshd, then reload ssh, unless the host is meant to be a jump host." },
        "dhcp-server-not-in-use" => { "title" => "No DHCP server is running",
                                      "remediation" => "Run apt purge isc-dhcp-server unless this host serves DHCP; then disable this rule for it." },
        "telnet-not-in-use" => { "title" => "No telnet server is running",
                                 "remediation" => "Remove the telnet server package (for example apt purge inetutils-telnetd telnetd) and use SSH." },
        "rsh-not-in-use" => { "title" => "No rsh server is running",
                              "remediation" => "Remove the rsh server package (for example apt purge rsh-server) and use SSH." } },
      { "ssh-x11-forwarding-off" => [ "sshd.x11forwarding", { "eq" => false }, "low" ],
        "ssh-tcp-forwarding-off" => [ "sshd.allowtcpforwarding", { "eq" => "no" }, "low" ],
        "dhcp-server-not-in-use" => [ "service:isc-dhcp-server.service", service, "medium" ],
        "telnet-not-in-use" => [ "service:telnet.socket", service, "critical" ],
        "rsh-not-in-use" => [ "service:rsh.socket", service, "critical" ] }
    ],
    "DEB-CIS-SERVICE-TITLES" => [
      { "ftp-server-not-in-use" => { "title" => "No FTP server is running", "remediation" => "Run apt purge vsftpd and use SFTP over SSH instead." },
        "cups-not-in-use" => { "title" => "No print server is running", "remediation" => "Run apt purge cups, or systemctl disable --now cups.service cups.socket." },
        "snmp-not-in-use" => { "title" => "No SNMP agent is running",
                               "remediation" => "Run apt purge snmpd unless the host is monitored over SNMP; then keep it and disable this rule." } },
      { "ftp-server-not-in-use" => [ "service:vsftpd.service", service, "high" ],
        "cups-not-in-use" => [ "service:cups.service", service, "medium" ],
        "snmp-not-in-use" => [ "service:snmpd.service", service, "medium" ] }
    ]
  }.each do |issue, (before_text, checks)|
    describe "#{issue}: #{before_text.size} rules reworded, in title or remediation only" do
      current = file.rules.map(&:definition).index_by(&:key)

      # The file with the reworded rules' old text put back. Built in a let, so a reformatted line fails only the example
      # that needs it.
      let(:previous) do
        before_text.reduce(path.read) do |text, (key, fields)|
          fields.reduce(text) do |result, (field, old)|
            line = %(#{field}: #{current.fetch(key).public_send(field).to_json})
            expect(result.scan(line).size).to eq(1), "#{key}: #{field} is no longer on one line of its own in config/rules/debian-13.yml"
            result.sub(line) { %(#{field}: #{old.to_json}) }
          end
        end
      end

      it "keeps the reworded rules' fact, condition and severity" do
        expect(checks.keys).to eq(before_text.keys)
        checks.each do |key, expected|
          rule = current.fetch(key)
          expect([ rule.fact, rule.condition, rule.severity ]).to eq(expected), "#{key}: fact, condition or severity changed"
        end
      end

      it "gives exactly those rules a new version on import, audits only their title and remediation, and re-evaluates only them" do
        expect(CisRules::Import.call(previous, actor: Audit::SYSTEM)).to have_attributes(ok?: true)
        EvaluationRun.delete_all
        result = CisRules::Import.call(path.read, actor: Audit::SYSTEM)
        expect(result).to have_attributes(ok?: true, created: [], enabled: [], disabled: [])
        expect(result.versioned).to match_array(before_text.keys)

        edits = AuditEntry.where(action: Audit::Actions::RULE_EDITED).to_h { |entry| [ CisRule.find(entry.target_id).key, entry.changeset ] }
        expect(edits.transform_values { |changes| changes.keys.sort }).to eq(before_text.transform_values { |fields| [ *fields.keys, "version" ].sort })
        before_text.each do |key, fields|
          expect(edits[key]).to eq(fields.to_h { |field, old| [ field, [ old, current[key].public_send(field) ] ] }.merge("version" => [ 1, 2 ]))
        end
        expect(EvaluationRun.sole.scope["rule_ids"]).to match_array(CisRule.where(key: before_text.keys).ids)
      end
    end
  end
end

# The product says "CIS-aligned", never "CIS compliant" (DEC-10): any line in the docs, the dashboard, or the rule
# files that names CIS compliance must be saying that it is not. A "compliance view" is a page, not a claim.
RSpec.describe "CIS wording across the repository (DEC-10)" do
  CLAIM = /\bCIS[- ]complian(t|ce)\b|\bcomplian(t|ce) (with|to) (the )?CIS\b/i
  root = Rails.root.join("..")
  globs = %w[docs/**/*.md docs/**/*.html cmdb/app/**/*.{rb,erb} cmdb/config/rules/**/*.yml cmdb/README.md README.md]

  it "never claims CIS compliance" do
    offenders = globs.flat_map { |glob| Dir.glob(root.join(glob).to_s) }.uniq.flat_map do |name|
      File.readlines(name).each_with_index.filter_map do |line, index|
        next unless line.match?(CLAIM)
        next if line.match?(/\b(never|not)\b/i)

        "#{Pathname(name).relative_path_from(root)}:#{index + 1}: #{line.strip}"
      end
    end
    expect(offenders).to eq([])
  end

  it "recognises a claim, and a denial of one" do
    expect([ "The fleet is CIS compliant.", "CIS-compliance report", "compliant with the CIS benchmark" ]).to all(match(CLAIM))
    expect([ "A fleet compliance view lists every host with its CIS pass rate.", "CIS-aligned checks" ].grep(CLAIM)).to eq([])
  end
end
