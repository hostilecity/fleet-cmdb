require "rails_helper"

# #430 (owner, 2026-12-22): a re-enrollment is no entry in the history of CIS results. While the host waits for its new
# machine its results read as not evaluated; afterwards only a check whose result differs from the last recorded one gets
# an entry, which says it follows a re-enrollment, so a failure gone with the machine never reads as fixed on it.
RSpec.describe CisEvaluation, "across a re-enrollment" do
  let!(:root_login) { define_cis_rules(cis_rule_hash).sole } # sshd.permitrootlogin eq "no"
  let!(:max_auth) { define_cis_rules(cis_rule_hash(key: "ssh-max-auth-tries", fact: "sshd.maxauthtries", condition: { "lte" => 4 })).sole }
  let(:host) { debian_host(packages: nil) }
  let(:ubuntu_os) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" } }

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
    config("yes", 9) # both fail
    evaluate
  end

  after { expect([ CisRuleCounts.differences, HostComplianceSummary.drift.to_a ]).to all(be_empty) }

  def evaluate = described_class.evaluate!([ host.id ])
  def config(login, tries) = record_config(host, "sshd.permitrootlogin" => ok_fact(login), "sshd.maxauthtries" => ok_fact(tries))
  def entries = CisResultChange.where(host:).order(:id).map { |c| [ c.cis_rule.key, c.from_result, c.to_result, c.after_reenrollment ] }.drop(@seen || 2)
  def latest_cause = CisResultHistory.new(host.id).latest(1).sole.cause
  def results = CisResult.where(host:).joins(:cis_rule).order("cis_rules.key").pluck("cis_rules.key", :result).to_h

  # A re-enrollment up to the redeemed token, with a run in between, as an advisory import or a rule change queues one.
  def reenroll
    token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
    evaluate
    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    evaluate
    expect(results.values.uniq).to eq([ "not_evaluated" ])
    expect(CisCompliance.for_host(host.id)).to have_attributes(passed: 0, failed: 0)
  end

  def report(login, tries, **inventory)
    record_inventory(host, **inventory)
    evaluate
    config(login, tries)
    evaluate
  end

  it "records nothing for the re-enrollment, and one entry for each check whose result then differs" do
    expect(CisResultChange.where(host:).pluck(:from_result, :to_result)).to eq([ [ nil, "fail" ] ] * 2)
    reenroll
    expect(entries).to eq([])
    report("no", 9)
    expect(entries).to eq([ [ "ssh-root-login-off", "fail", "pass", true ] ])
    expect(CisResultHistory.new(host.id).latest(1).sole).to have_attributes(after_reenrollment?: true, cause: :report)
    expect(results).to eq("ssh-root-login-off" => "pass", "ssh-max-auth-tries" => "fail")
    expect(CisResult.where(host:).pluck(:before_reenrollment)).to eq([ nil, nil ])

    config("yes", 9) # the new machine's own change
    evaluate
    expect(entries.last).to eq([ "ssh-root-login-off", "pass", "fail", false ])
    expect(latest_cause).to eq(:report)
  end

  it "records nothing when the new machine's results are the same" do
    reenroll
    report("yes", 9)
    expect(entries).to eq([])
    expect(results.values).to eq(%w[fail fail])
  end

  it "compares with the last recorded result after several re-enrollments, and after the history was pruned" do
    3.times { reenroll }
    CisResultChange.where(host:).delete_all
    @seen = 0
    expect(entries).to eq([])
    report("no", 9)
    expect(entries).to eq([ [ "ssh-root-login-off", "fail", "pass", true ] ])
    2.times { reenroll }
    report("no", 9)
    expect(entries.size).to eq(1)
  end

  it "judges by the rule as it is then: one edited, and one added while the host waited" do
    reenroll
    CisRule.transaction { max_auth.revise!(CisRules::Definition.from_h(cis_rule_hash(key: "ssh-max-auth-tries", fact: "sshd.maxauthtries", condition: { "lte" => 10 })), actor: Audit::SYSTEM) }
    define_cis_rules(cis_rule_hash(key: "added", condition: { "eq" => "yes" }))
    evaluate
    expect(entries).to eq([])
    report("yes", 9)
    expect(entries).to contain_exactly([ "ssh-max-auth-tries", "fail", "pass", true ], [ "added", nil, "pass", false ])
  end

  it "records a rule disabled while the host waited, as on any host" do
    reenroll
    CisRule.transaction { root_login.disable!(actor: Audit::SYSTEM) }
    evaluate
    expect(entries).to eq([ [ "ssh-root-login-off", "fail", "not_evaluated", false ] ])
    expect(latest_cause).to eq(:rule_disabled)
    CisRule.transaction { root_login.enable!(actor: Audit::SYSTEM) }
    evaluate
    report("no", 9)
    expect(entries.drop(1)).to eq([ [ "ssh-root-login-off", "not_evaluated", "pass", true ] ])
    expect(latest_cause).to eq(:report) # not the enable: the result is the new machine's
  end

  it "marks the new machine's result of a rule disabled before the re-enrollment and enabled while the host waited" do
    CisRule.transaction { root_login.disable!(actor: Audit::SYSTEM) }
    evaluate
    reenroll
    CisRule.transaction { root_login.enable!(actor: Audit::SYSTEM) }
    evaluate
    reenroll
    report("no", 9)
    expect(entries).to eq([ [ "ssh-root-login-off", "fail", "not_evaluated", false ], [ "ssh-root-login-off", "not_evaluated", "pass", true ] ])
  end

  it "leaves the enable as the cause when the rule is enabled after the new machine was evaluated" do
    CisRule.transaction { root_login.disable!(actor: Audit::SYSTEM) }
    evaluate
    reenroll
    report("no", 9)
    CisRule.transaction { root_login.enable!(actor: Audit::SYSTEM) }
    evaluate
    expect(entries.last).to eq([ "ssh-root-login-off", "not_evaluated", "pass", false ])
    expect(latest_cause).to eq(:rule_enabled)
  end

  it "waits for the config report before it records that a new distribution's rules do not apply, or starts others" do
    define_cis_rules(cis_rule_hash(key: "ubuntu-only", applies_to: [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ]))
    reenroll
    record_inventory(host, os: ubuntu_os)
    evaluate
    expect(entries).to eq([])
    expect(results).to eq("ssh-root-login-off" => "not_evaluated", "ssh-max-auth-tries" => "not_evaluated", "ubuntu-only" => "not_evaluated")
    expect(CisCompliance.for_host(host.id)).to have_attributes(not_applicable: 0, not_evaluated: 3)
    config("yes", 9)
    # Between the report and its evaluation, a row kept for a rule that cannot apply counts as one without a row.
    expect(CisPlatformCounts.by_rule([ root_login ]).fetch(root_login.id)).to eq("not_applicable" => 1)
    evaluate
    expect(entries).to contain_exactly([ "ssh-root-login-off", "fail", "not_applicable", true ], [ "ssh-max-auth-tries", "fail", "not_applicable", true ], [ "ubuntu-only", nil, "fail", false ])
    expect(results).to eq("ubuntu-only" => "fail")
  end

  it "still compares with the first machine when a new distribution was abandoned before its config report" do
    reenroll
    record_inventory(host, os: ubuntu_os)
    evaluate
    reenroll
    report("yes", 3)
    expect(entries).to eq([ [ "ssh-max-auth-tries", "fail", "pass", true ] ])
  end

  it "records ordinary changes to and from not evaluated as before" do
    fresh = debian_host(packages: nil)
    described_class.evaluate!([ fresh.id ])
    changes = -> { CisResultChange.where(host: fresh).order(:id).pluck(:from_result, :to_result, :after_reenrollment).uniq }
    expect(changes.call).to eq([ [ nil, "not_evaluated", false ] ])
    token = Enrollment::IssueToken.call(host: fresh, actor: Audit::SYSTEM) # before it ever sent a config report
    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    record_inventory(fresh)
    record_config(fresh, "sshd.permitrootlogin" => ok_fact("no"), "sshd.maxauthtries" => ok_fact(3))
    described_class.evaluate!([ fresh.id ])
    expect(changes.call).to eq([ [ nil, "not_evaluated", false ], [ "not_evaluated", "pass", false ] ])
  end

  it "ignores a value the older code left beside a newer result" do
    CisResult.where(host:).update_all(before_reenrollment: "pass")
    evaluate
    expect(entries).to eq([])
    expect(CisResult.where(host:).pluck(:before_reenrollment)).to eq([ nil, nil ])
  end
end
