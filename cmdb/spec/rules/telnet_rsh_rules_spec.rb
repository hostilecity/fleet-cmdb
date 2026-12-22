require "rails_helper"

# The telnet and rsh rules of both starter files read which server packages are installed, and whether telnet.socket or
# rsh.socket is active or enabled (#496). They read those two units only before, which no package of Debian 13 or Ubuntu
# 26.04 has: an inetd starts these servers, so the rules passed on a host that ran one.
RSpec.describe "Telnet and rsh rules (#496)" do
  fact = "services.telnet_rsh_servers"
  # The names each file looks for, and what each rests on: docs/operations/cis-rules.md, "Telnet and rsh servers".
  telnet = %w[inetutils-telnetd telnetd telnetd-ssl telnet.socket]
  rsh = %w[rsh-redone-server rsh-server rsh.socket]

  it "looks only for names the agent looks for, so an empty list never passes a name nobody looked for" do
    source = Rails.root.join("../agent/src/facts/remote_login.rs").read
    watched = %w[PACKAGES SOCKETS].flat_map { |list| source[/pub const #{list}: &\[&str\] = &\[(.*?)\];/m, 1].scan(/"([^"]+)"/).flatten }
    # Released with the key: a name added later would need a new key (docs/operations/config-facts.md).
    expect(watched).to match_array(telnet + rsh)
    rules = Rails.root.glob("config/rules/*.yml").flat_map { |path| CisRules::RuleFile.parse(path.read).rules.map(&:definition) }.select { |rule| rule.fact == fact }
    expect(rules.size).to eq(4)
    expect(rules.flat_map { |rule| rule.condition.fetch("not_in") } - watched).to eq([])
  end

  {
    "debian-13" => { prefix: "", os: { "id" => "debian", "version_id" => "13" } },
    "ubuntu-26.04" => { prefix: "ubuntu-2604-", os: { "id" => "ubuntu", "version_id" => "26.04" } }
  }.each do |name, system|
    describe name do
      path = Rails.root.join("config/rules/#{name}.yml")
      keys = { "telnet" => "#{system[:prefix]}telnet-not-in-use", "rsh" => "#{system[:prefix]}rsh-not-in-use" }
      old_condition = { "any" => [ { "absent" => true }, { "all" => [ { "field" => "active", "ne" => "active" }, { "field" => "enabled", "not_in" => %w[enabled enabled-runtime] } ] } ] }

      # The file as it was: the two rules on their socket units, everything else as it is now.
      let(:previous) do
        YAML.safe_load(path.read).tap do |file|
          keys.each { |server, key| file["rules"].find { |rule| rule["key"] == key }.merge!("fact" => "service:#{server}.socket", "condition" => old_condition) }
        end.to_json
      end
      let(:host) { enrolled_host.first.tap { |host| record_inventory(host, os: system[:os]) } }

      def import(text) = CisRules::Import.call(text, actor: Audit::SYSTEM)

      def results(host, keys)
        CisEvaluation.evaluate!([ host.id ])
        CisResult.where(host:).joins(:cis_rule).where(cis_rules: { key: keys.values }).order("cis_rules.key DESC").pluck("cis_rules.key", :result).to_h.transform_keys(&keys.invert)
      end

      it "looks for this system's packages and the socket units" do
        rules = CisRules::RuleFile.parse(path.read).rules.map(&:definition).index_by(&:key)
        expect(rules.fetch(keys["telnet"])).to have_attributes(fact:, severity: "critical", condition: { "not_in" => telnet })
        expect(rules.fetch(keys["rsh"])).to have_attributes(fact:, severity: "critical", condition: { "not_in" => rsh })
      end

      it "gives exactly these two rules a new version on import, under the same keys, and re-evaluates only them" do
        expect(import(previous)).to be_ok
        ids = CisRule.where(key: keys.values).ids
        EvaluationRun.delete_all
        expect(import(path.read)).to have_attributes(ok?: true, created: [], enabled: [], disabled: [], versioned: match_array(keys.values))
        expect(CisRule.where(key: keys.values).ids).to match_array(ids)
        expect(EvaluationRun.sole.scope["rule_ids"]).to match_array(ids)
      end

      it "turns an old pass into not readable until the host reports the fact, then passes or fails, and keeps the history" do
        import(previous)
        record_config(host, { "service:telnet.socket" => ok_fact(nil), "service:rsh.socket" => ok_fact(nil) })
        expect(results(host, keys)).to eq("telnet" => "pass", "rsh" => "pass")

        import(path.read)
        expect(results(host, keys)).to eq("telnet" => "not_readable", "rsh" => "not_readable")

        record_config(host, { fact => { "state" => "unsupported", "value" => nil, "reason" => "this agent version has no reader for this fact" } })
        expect(results(host, keys)).to eq("telnet" => "not_readable", "rsh" => "not_readable")

        record_config(host, { fact => ok_fact([ "telnetd-ssl" ]) })
        expect(results(host, keys)).to eq("telnet" => "fail", "rsh" => "pass")

        record_config(host, { fact => ok_fact([ "rsh.socket" ]) }) # as the old rule did
        expect(results(host, keys)).to eq("telnet" => "pass", "rsh" => "fail")

        record_config(host, { fact => ok_fact([]) })
        expect(results(host, keys)).to eq("telnet" => "pass", "rsh" => "pass")

        changes = CisResultChange.where(host:, cis_rule: CisRule.find_by!(key: keys["telnet"])).chronological
        expect(changes.pluck(:to_result)).to eq(%w[pass not_readable fail pass])
      end
    end
  end
end
