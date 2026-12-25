require "rails_helper"

# The Risk page's figures (VT-RISK-PAGE #263, VT-D07). Decisions due: the summaries' vuln_attention_undecided already
# counts the Needs attention advisories with no active decision; the page adds only the active decisions ending within
# 7 days, those past their last day, and the latest decisions that are suspended when their advisory is not in Needs
# attention, never one twice. The fleet's total equals the sum of every active host's tab (HostDecisions). The runs:
# withheld hosts are never counted as having no fixable critical, and the longest run is chosen among those shown.
RSpec.describe FleetRisk do
  include ActiveJob::TestHelper

  let(:operator) { create(:operator) }
  let(:today) { Date.current }

  def scored_host(*severities, rule:, **options)
    enrolled_host.first.tap do |host|
      package_set!(host)
      vulns_evaluated!(host)
      findings!(host, *severities, rule:, **options) if severities.any?
    end
  end

  def decide!(finding, kind: "accepted", expires_on: today + 30, ended_why: nil)
    FindingDecision.create!(host_id: finding.host_id, advisory_id: finding.advisory_id, kind:, reason: "Reviewed by the team", expires_on:, created_by: operator,
                            confirmed: kind == "control", evidence: { "bucket" => "attention" }, created_at: today - 40).tap do |decision|
      next unless ended_why

      decision.update_columns(ended_at: 1.day.ago, ended_why:, ended_evidence: ({ "kev" => [ false, true ] } if ended_why == "suspended"))
    end
  end

  # The decisions due each active host's tab counts, summed.
  def tab_total = Host.active.sum { |host| HostVulnerabilityWork.new(host.id, decisions: HostDecisions.new(host.id)).decisions_due }

  it "adds to the summaries' undecided advisories only what they leave out, so the fleet's total is the sum of the tabs" do
    a = scored_host("high", "high", "high", "high", rule: "N4")
    accepted, ending, undecided, = VulnerabilityFinding.where(host: a).order(:id).to_a
    decide!(accepted) # an accepted risk in force: not due
    decide!(ending, expires_on: today + 3) # ending within 7 days: due
    b = scored_host("medium", rule: "O1")
    decide!(VulnerabilityFinding.find_by!(host: b), kind: "control", expires_on: today - 1) # past its last day, the hourly job not run yet: due
    c = scored_host("high", rule: "N1")
    decide!(VulnerabilityFinding.find_by!(host: c), ended_why: "suspended") # suspended, its advisory in Needs attention: the summary counts it
    d = scored_host("high", rule: "L2")
    decide!(VulnerabilityFinding.find_by!(host: d), kind: "control", ended_why: "suspended") # suspended, its advisory in Low risk now: due
    e = scored_host("high", rule: "L2")
    decide!(VulnerabilityFinding.find_by!(host: e), ended_why: "suspended")
    decide!(VulnerabilityFinding.find_by!(host: e)) # a newer decision replaced the suspended one: not due
    f = scored_host("high", rule: "L2")
    gone = VulnerabilityFinding.find_by!(host: f)
    decide!(gone, ended_why: "suspended")
    gone.update_columns(state: "resolved", resolution: "fixed", resolved_at: Time.current, bucket: nil, bucket_rule: nil, kev: nil) # every finding resolved: not due
    g = scored_host("high", rule: "N4")
    decide!(VulnerabilityFinding.find_by!(host: g), expires_on: today + 2)
    g.retire!(actor: operator) # retired: not on the page
    h = scored_host("low", rule: "O1")
    decide!(VulnerabilityFinding.find_by!(host: h), kind: "control", expires_on: today) # its last day is today: ending, due

    # The summaries as the server leaves them: an accepted risk's change queues its host (ComplianceSummaryRecountJob), a
    # control's re-triages its findings; written directly here, so recounted by hand.
    HostComplianceSummary.rebuild!
    expect(HostComplianceSummary.where(host_id: d.id).pick(:vuln_decisions_suspended)).to eq(1)
    risk = described_class.new(today:)
    expect(risk.due_counts.to_h).to eq(undecided: 3, suspended: 1, lapsed: 1, ending: 2) # a's two undecided, and c's suspended in Needs attention
    expect(risk.due_counts.total).to eq(7)
    expect(risk.due_counts.total).to eq(tab_total)
    expect(risk.due.map { |due| [ due.why, due.decision.host_id ] }).to eq([ [ "suspended", d.id ], [ "lapsed", b.id ], [ "ending", h.id ], [ "ending", a.id ] ])
    expect(risk.due.first.decision.association(:advisory)).to be_loaded
    expect(undecided.advisory_id).not_to be_nil

    stub_const("#{described_class}::DUE_LISTED", 2)
    expect(described_class.new(today:).due.map(&:why)).to eq(%w[suspended lapsed])

    # The suspended decisions are listed from the hosts whose summaries count one, never from the whole suspended history
    # (review of #331, R1).
    listed = statements { described_class.new(today:).due }.grep(/'suspended' AS due/)
    expect(listed.size).to eq(1)
    expect(listed.first).to include("CROSS JOIN LATERAL")
    # With more due than PER_HOST_MAX, the newest-first walk lists the same (the third re-check of #331, S1).
    stub_const("#{described_class}::PER_HOST_MAX", 0)
    walked = nil
    listed = statements { walked = described_class.new(today:).due.map { |due| [ due.why, due.decision.host_id ] } }.grep(/'suspended' AS due/)
    expect(walked).to eq([ [ "suspended", d.id ], [ "lapsed", b.id ] ])
    expect(listed.first).not_to include("LATERAL")
    expect(listed.first).to include("s.vuln_decisions_suspended > 0")

    # While a host's summary has not counted its suspended decisions (after the upgrade), they are read from the decisions.
    HostComplianceSummary.where(host_id: a.id).update_all(vuln_decisions_suspended: nil)
    HostComplianceSummary.where(host_id: d.id).update_all(vuln_decisions_suspended: 0) # the summary is not read then
    uncounted = described_class.new(today:)
    expect(uncounted.due_counts.to_h).to eq(undecided: 3, suspended: 1, lapsed: 1, ending: 2)
    expect(uncounted.due.map { |due| [ due.why, due.decision.host_id ] }).to eq([ [ "suspended", d.id ], [ "lapsed", b.id ] ]) # DUE_LISTED is 2 here
    listed = statements { described_class.new(today:).due }.grep(/'suspended' AS due/)
    expect(listed.size).to eq(1)
    expect(listed.first).not_to include("CROSS JOIN LATERAL") # every suspended decision, newest first, until the recount
  end

  # The SQL statements a block sends.
  def statements
    sent = []
    ActiveSupport::Notifications.subscribed(->(*, payload) { sent << payload[:sql] }, "sql.active_record") { yield }
    sent
  end

  it "reads no suspended decision for the list when the summaries count none due, however many are recorded (review of #331, R1)" do
    a = scored_host("high", rule: "L2")
    finding = VulnerabilityFinding.find_by!(host: a)
    decide!(finding, ended_why: "suspended")
    decide!(finding, expires_on: today + 3) # a newer decision replaced the suspended one: not due, but ending soon
    HostComplianceSummary.rebuild!
    risk = described_class.new(today:)
    expect(risk.due_counts.to_h).to eq(undecided: 0, suspended: 0, lapsed: 0, ending: 1)
    sent = statements { expect(risk.due.map(&:why)).to eq(%w[ending]) }
    expect(sent.grep(/finding_decisions/).join).not_to include("suspended")

    FindingDecision.where(ended_at: nil).update_all(ended_at: Time.current, ended_why: "expired")
    nothing = described_class.new(today:)
    expect(nothing.due_counts.total).to eq(0)
    expect(statements { expect(nothing.due).to eq([]) }.grep(/finding_decisions/)).to be_empty # no kind due: no statement
  end

  # The rows each table's scans returned in the plan of sql (EXPLAIN ANALYZE, JSON), by alias: returned, and read
  # (returned plus removed by a filter), over every loop.
  def rows_by_alias(sql)
    settle_indexes!("host_compliance_summaries", "finding_decisions")
    ApplicationRecord.connection.execute("SET LOCAL enable_seqscan = off")
    ApplicationRecord.connection.execute("SET LOCAL enable_bitmapscan = off")
    plan = JSON.parse(ApplicationRecord.connection.select_value("EXPLAIN (ANALYZE, FORMAT JSON) #{sql}")).first.fetch("Plan")
    nodes = ->(node) { [ node, *Array(node["Plans"]).flat_map { |child| nodes.(child) } ] }
    nodes.(plan).select { |n| n["Alias"] }.group_by { |n| n["Alias"] }.transform_values do |list|
      { returned: list.sum { |n| n["Actual Rows"] * n["Actual Loops"] }, read: list.sum { |n| (n["Actual Rows"] + n.fetch("Rows Removed by Filter", 0)) * n["Actual Loops"] } }
    end
  end

  it "lists the suspended decisions from the hosts that have one due, each read only down to the ones it counts (third re-check of #331, N2)" do
    due = scored_host("high", "high", "high", rule: "L2")
    findings = VulnerabilityFinding.where(host: due).order(:id).to_a
    findings.first(2).each { |f| decide!(f, ended_why: "suspended") && decide!(f, ended_why: "expired") }
    decide!(findings.last, ended_why: "suspended") # the newest: due, the one its summary counts
    other = scored_host("high", "high", rule: "L2") # superseded suspended decisions only: none due
    VulnerabilityFinding.where(host: other).find_each { |f| decide!(f, ended_why: "suspended") && decide!(f, ended_why: "expired") }
    scored_host("high", rule: "N4")
    HostComplianceSummary.rebuild!
    expect(HostComplianceSummary.where(host_id: [ due.id, other.id ]).order(:host_id).pluck(:vuln_decisions_suspended)).to eq([ 1, 0 ])
    risk = described_class.new(today:)
    expect(risk.due.map { |item| item.decision.advisory_id }).to eq([ findings.last.advisory_id ])

    sql = ApplicationRecord.sanitize_sql_array([ described_class::SUSPENDED_PER_HOST, attention: VulnerabilityTriage::BUCKETS.fetch("attention"), limit: 10, suspended: 1 ])
    rows = rows_by_alias(sql)
    expect(rows.fetch("s")[:returned]).to eq(1) # only the host whose summary counts one due (the > 0 filter)
    expect(rows.fetch("d")[:read]).to eq(1) # its newest suspended decision, then it stops (the per-host limit)
  end

  it "counts a host enrolled after the upgrade's recount as counted, so the page stays on the summaries (review of #331, R2)" do
    scored_host("high", rule: "N4")
    expect(ActiveRecord::Base.connection.table_exists?(ComplianceKernelRecountJob::TABLE)).to be(false) # the recount is finished
    enrolled_host.first # a new host, with no package report or finding yet: never recounted
    totals = described_class.new(today:).totals
    expect(totals.to_h.slice(:hosts, :suspended_uncounted, :kernel_uncounted)).to eq(hosts: 2, suspended_uncounted: 0, kernel_uncounted: 0)
  end

  it "counts no fixable critical only on hosts whose run can be shown, and picks the longest run among them" do
    long = scored_host("high", rule: "N4")
    grace = scored_host("critical", rule: "F1")
    stale = scored_host("low", rule: "F1")
    old_ecosystem = scored_host("low", rule: "F1")
    fixable = scored_host("critical", rule: "F1")
    not_scored = enrolled_host.first.tap { |host| package_set!(host) && vulns_evaluated!(host, state: "not_evaluated", reason: "no_package_report") }
    HostVulnerabilityEvaluation.where(host: old_ecosystem).update_all(ecosystem: "Debian:12")
    HostPackageSet.where(host: stale).update_all(received_at: 5.days.ago)
    set = ->(host, **times) { HostComplianceSummary.where(host_id: host.id).update_all(times.transform_values { |ago| ago && Time.current - ago }) }
    set.(long, no_fixable_critical_since: 30.days)
    set.(grace, no_fixable_critical_since: 40.days, fixable_critical_since: 2.days) # in its grace: a run, the longest
    set.(stale, no_fixable_critical_since: 90.days) # withheld: its package report is old
    set.(old_ecosystem, no_fixable_critical_since: 80.days) # withheld: its advisory data is stale
    set.(fixable, no_fixable_critical_since: 50.days, fixable_critical_since: 10.days) # its grace is over: no run

    risk = described_class.new(stale_ecosystems: [ "Debian:12" ])
    totals = risk.totals
    expect(totals.to_h.slice(:hosts, :evaluated, :scored, :no_fixable_critical, :in_grace, :withheld)).to eq(hosts: 6, evaluated: 5, scored: 5, no_fixable_critical: 1, in_grace: 1, withheld: 2)
    expect(totals.not_evaluated).to eq(1)
    expect(risk.longest_run.id).to eq(grace.id)
    expect(risk.longest_run.packages_received_at).to be_present
    set.(grace, fixable_critical_since: 9.days)
    expect(described_class.new(stale_ecosystems: [ "Debian:12" ]).longest_run.id).to eq(long.id)
    expect(described_class.new.totals.withheld).to eq(1) # with nothing stale, only the old package report
    stub_const("#{described_class}::RUN_CANDIDATES", 2) # the two longest are withheld: none is read beyond them
    expect(described_class.new(stale_ecosystems: [ "Debian:12" ]).longest_run).to be_nil
    expect(described_class.new.longest_run.id).to eq(old_ecosystem.id)
    expect(not_scored).to be_present
    HostComplianceSummary.update_all(no_fixable_critical_since: nil, fixable_critical_since: nil)
    expect(described_class.new.longest_run).to be_nil
  end
end
