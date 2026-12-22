require "rails_helper"

# The Ubuntu 26.04 LTS rules over what a real, stock 26.04 server reports (UB-FACTS, FR-S.7, FR-2.2): the facts the
# agent's readers give for the fixtures UB-SPIKE captured from Ubuntu's own cloud image (not op-works' hardened image).
# The agent's facts/ubuntu_tests.rs writes and checks the file, so a reader and a rule cannot drift apart.
RSpec.describe "Ubuntu 26.04 LTS rules on a stock server" do
  definitions = CisRules::RuleFile.parse(Rails.root.join("config/rules/ubuntu-26.04.yml").read).rules.map(&:definition)
  facts = JSON.parse(Rails.root.join("spec/fixtures/cis_rules/ubuntu-26.04-stock-facts.json").read)
  results = definitions.to_h do |rule|
    outcome = CisRules::Evaluator.call(rule, facts, { "id" => "ubuntu", "version_id" => "26.04" })
    [ rule.key.delete_prefix("ubuntu-2604-"), outcome ]
  end

  def self.keys(text) = text.split

  failing = keys(<<~KEYS)
    ssh-root-login-off ssh-max-auth-tries ssh-login-grace-time ssh-banner ssh-client-alive-interval ssh-macs-strong
    ssh-x11-forwarding-off ssh-tcp-forwarding-off sshd-config-access password-max-age password-min-age
    inactive-account-lock firewall-enabled crontab-access cron-hourly-access cron-daily-access cron-weekly-access
    cron-monthly-access cron-d-access auditd-running
  KEYS
  # The host states nothing: login.defs has no UMASK line, and libpam-pwquality is not installed.
  not_readable = keys(<<~KEYS)
    default-umask password-min-length password-digit-credit password-upper-credit password-lower-credit
    password-other-credit password-complexity password-repeats
  KEYS

  it "fails exactly the rules a stock server does not meet" do
    expect(results.select { |_, outcome| outcome.result == "fail" }.keys).to match_array(failing)
  end

  it "says not_readable, with the agent's reason, where the host states nothing" do
    unread = results.select { |_, outcome| outcome.result == "not_readable" }
    expect(unread.keys).to match_array(not_readable)
    expect(unread["default-umask"].reason).to eq("UMASK is not set in /etc/login.defs")
    expect(unread.except("default-umask").values.map(&:reason)).to all(start_with("pwquality is not set up on this host"))
  end

  it "passes the rest" do
    expect(results.except(*failing, *not_readable).values.map(&:result).tally).to eq("pass" => 45)
  end

  it "passes the ufw service rule with ufw off, and the firewall rule beside it fails (cis-rules.md)" do
    expect(facts.dig("service:ufw.service", "value")).to eq("active" => "active", "enabled" => "enabled")
    expect(facts.dig("firewall.enabled", "value")).to be(false)
    expect(results.values_at("ufw-service", "firewall-enabled").map(&:result)).to eq(%w[pass fail])
    # So it claims no more than it reads: the section, not the recommendation it does not meet.
    rule = definitions.find { |definition| definition.key == "ubuntu-2604-ufw-service" }
    expect(rule).to have_attributes(reference: "CIS Ubuntu Linux 26.04 LTS v1.0.0 4.1", title: end_with("(this does not show that ufw is on)"))
  end
end
