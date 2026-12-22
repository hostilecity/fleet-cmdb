# Helpers for CIS rule specs (P2-S04 to P2-S06).
module CisHelpers
  def cis_rule_hash(**overrides)
    { "key" => "ssh-root-login-off", "reference" => "CIS Debian 13 5.1.20", "title" => "SSH does not let root log in", "severity" => "high",
      "applies_to" => [ { "distribution" => "debian", "versions" => [ "13" ] } ], "fact" => "sshd.permitrootlogin",
      "condition" => { "eq" => "no" }, "remediation" => "Set PermitRootLogin to no." }.merge(overrides.transform_keys(&:to_s))
  end

  # Defines the rules directly, as an import does, and returns them.
  def define_cis_rules(*rules)
    CisRule.transaction { rules.each { |rule| CisRule.define!(CisRules::Definition.from_h(rule), actor: Audit::SYSTEM) } }
    CisRule.where(key: rules.map { |rule| rule["key"] }).order(:id).to_a
  end

  # Stores a config report for an enrolled host through ConfigRecorder, as the endpoint does. facts are merged
  # over the typical docs/api example; collected_at (the agent's clock) defaults to the example's.
  def record_config(host, facts = {}, collected_at = nil)
    example = ApiContract.example("config.request", "typical")
    payload = example.merge("report_id" => SecureRandom.uuid, "facts" => example["facts"].merge(facts))
    payload["collected_at"] = collected_at.utc.iso8601 if collected_at
    Host.transaction do
      ConfigRecorder.record!(host_id: host.id, credential_id: host.agent_credentials.active.pick(:id), report: AgentApi::ConfigReport.new(payload))
    end
  end

  # Facts of a host that matches its baseline (UB-DEVIATIONS), Debian 13 here and Ubuntu 26.04 LTS
  # below. changes: { fact => value }.
  def baseline_facts(changes = {})
    { "apt.sources" => [ "deb.debian.org trixie main", "security.debian.org trixie-security main contrib" ], "apt.vendor_packages" => [] }.merge(changes).transform_values { |value| ok_fact(value) }
  end

  def ubuntu_baseline_facts(changes = {})
    baseline_facts({ "apt.sources" => [ "archive.ubuntu.com resolute main restricted universe", "security.ubuntu.com resolute-security main" ],
                     "pro.attached" => false, "pro.services" => [], "pro.contract_expires" => "not_present", "livepatch.state" => "absent", "snaps.count" => 0,
                     "needrestart.mode" => "l", "kernel.metapackage" => [ "linux-generic" ], "auto_updates.enabled" => true }.merge(changes))
  end

  # A matching run's kernel check of the machine the host is now: of the kernel its inventory names, on a package report of
  # its own (BaselineEvaluation.kernel_sql). not_matched: nil when the run checked none.
  def kernel_checked!(host, not_matched, at: Time.current)
    release = HostInventory.where(host:).pick(Arel.sql("stable ->> 'kernel_version'")) unless not_matched.nil?
    set = HostPackageSet.find_or_initialize_by(host:)
    set.update!(manager: "dpkg", package_count: 0, content_hash: SecureRandom.hex(32), report_id: SecureRandom.uuid, schema_version: 1, collected_at: at, received_at: at) if set.new_record? || set.received_at < at - 1.day
    HostVulnerabilityEvaluation.find_or_initialize_by(host:).tap { |row| row.ecosystem ||= "Ubuntu:26.04:LTS" }
                               .update!(state: "evaluated", reason: nil, detail: nil, evaluated_at: at, kernel_not_matched: not_matched, kernel_release: release)
  end

  def ok_fact(value) = { "state" => "ok", "value" => value, "reason" => nil }
end

RSpec.configure do |config|
  config.include CisHelpers
end
