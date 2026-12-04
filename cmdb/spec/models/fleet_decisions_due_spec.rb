require "rails_helper"

# The fleet-wide list of decisions due (#329, owner decision 2026-12-03): the decisions the Risk page's panel lists
# (suspended outside Needs attention, past their last day, ending within 7 days), with the same counts; suspended first
# by host name and newest first on each host, then by last day; keyset pages with Previous and Next that walk the same
# list both ways, across the parts and within one host; a kind filter; cursors that do not name a place start at the
# first page; and a fixed number of statements a page, each part reading about a page.
RSpec.describe FleetDecisionsDue do
  include ActiveJob::TestHelper

  let(:operator) { create(:operator) }
  let(:today) { Date.current }

  def scored_host(name, *severities, rule:)
    enrolled_host(name:).first.tap do |host|
      package_set!(host)
      vulns_evaluated!(host)
      findings!(host, *severities, rule:)
    end
  end

  def decide!(finding, kind: "accepted", expires_on: today + 30, suspended_at: nil, ended_why: nil)
    FindingDecision.create!(host_id: finding.host_id, advisory_id: finding.advisory_id, kind:, reason: "Reviewed by the team", expires_on:, created_by: operator,
                            confirmed: kind == "control", evidence: {}, created_at: today - 40).tap do |decision|
      decision.update_columns(ended_at: suspended_at, ended_why: "suspended", ended_evidence: { "kev" => [ false, true ] }) if suspended_at
      decision.update_columns(ended_at: 1.hour.ago, ended_why:) if ended_why
    end
  end

  def listed(due) = due.page.items.map { |item| [ item.why, item.decision.id ] }

  # Every item, page by page forward from the first, then back from the last: [forward, backward].
  def walk(params = {})
    forward = []
    pages = []
    cursor = nil
    loop do
      page = described_class.new(params.merge(after: cursor).compact, today:).page
      pages << page
      forward.concat(page.items.map { |item| item.decision.id })
      break unless (cursor = page.next)
    end
    backward = pages.last.items.map { |item| item.decision.id }
    cursor = pages.last.previous
    while cursor
      page = described_class.new(params.merge(before: cursor), today:).page
      backward = page.items.map { |item| item.decision.id } + backward
      cursor = page.previous
    end
    [ forward, backward, pages.size ]
  end

  # The SQL statements a block sends.
  def statements
    sent = []
    ActiveSupport::Notifications.subscribed(->(*, payload) { sent << payload[:sql] unless payload[:name] == "SCHEMA" }, "sql.active_record") { yield }
    sent
  end

  let!(:fleet) do
    beta = scored_host("Beta", "high", "high", "high", rule: "L2")
    b1, b2, b3 = VulnerabilityFinding.where(host: beta).order(:id).to_a
    alpha = scored_host("alpha", "high", rule: "L2")
    a1 = VulnerabilityFinding.find_by!(host: alpha)
    gamma = scored_host("Gamma", "high", "high", "high", "high", rule: "N4")
    g1, g2, g3, g4 = VulnerabilityFinding.where(host: gamma).order(:id).to_a
    lows = scored_host("Delta", "low", "low", rule: "L2")
    d1, d2 = VulnerabilityFinding.where(host: lows).order(:id).to_a
    gone = scored_host("Retired", "high", rule: "L2")
    {
      beta_old: decide!(b1, kind: "control", suspended_at: 3.days.ago),
      beta_new: decide!(b2, kind: "control", suspended_at: 1.day.ago),
      beta_mid: decide!(b3, kind: "control", suspended_at: 2.days.ago),
      alpha: decide!(a1, kind: "control", suspended_at: 5.days.ago),
      in_attention: decide!(g1, suspended_at: 1.day.ago), # counted by the summary as undecided, not listed
      ending_late: decide!(g2, expires_on: today + 7),
      ending_today: decide!(g3, expires_on: today),
      accepted: decide!(g4, expires_on: today + 8), # in force, not ending soon: not due
      lapsed: decide!(d1, kind: "control", expires_on: today - 2),
      superseded: decide!(d2, kind: "control", suspended_at: 4.days.ago).tap { decide!(d2, kind: "control", expires_on: today - 1) }, # the newer one is lapsed
      retired: decide!(VulnerabilityFinding.find_by!(host: gone), kind: "control", suspended_at: 1.day.ago).tap { gone.retire!(actor: operator) },
      hosts: { alpha:, beta:, gamma:, lows: }
    }.tap { HostComplianceSummary.rebuild! } # as the decisions trigger and the controls' re-triage leave them
  end

  it "lists what the Risk page's panel counts, suspended by host name and newest first, then by last day" do
    due = described_class.new({}, today:)
    risk = FleetRisk.new(today:)
    expect(due.counts).to eq(risk.due_counts)
    expect(due.counts.to_h).to eq(undecided: 1, suspended: 4, lapsed: 2, ending: 2)
    expect(due.listed).to eq(8)
    lapsed_newer = FindingDecision.where(host_id: fleet[:hosts][:lows].id, ended_at: nil).where.not(id: fleet[:lapsed].id).sole
    expect(listed(due)).to eq([ [ "suspended", fleet[:alpha].id ], [ "suspended", fleet[:beta_new].id ], [ "suspended", fleet[:beta_mid].id ], [ "suspended", fleet[:beta_old].id ],
                                [ "lapsed", fleet[:lapsed].id ], [ "lapsed", lapsed_newer.id ], [ "ending", fleet[:ending_today].id ], [ "ending", fleet[:ending_late].id ] ])
    expect(due.page.items.first.decision.association(:host)).to be_loaded
    expect(due.page.items.first.decision.association(:advisory)).to be_loaded
    expect(due.page.to_h.slice(:previous, :next)).to eq(previous: nil, next: nil)
    expect(due.totals.to_h).to eq(hosts: 4, evaluated: 4, undecided: 1, suspended_due: 4, suspended_uncounted: 0)
    expect(due.totals.not_evaluated).to eq(0)
    expect(risk.due.map { |item| item.decision.id }).to match_array(listed(due).map(&:last)) # the panel lists the same (suspended newest first fleet-wide)
  end

  it "pages both ways through the same list, across the kinds and inside one host's suspended decisions" do
    everything = listed(described_class.new({}, today:)).map(&:last)
    stub_const("#{described_class}::PER_PAGE", 3)
    forward, backward, pages = walk
    expect([ forward, backward, pages ]).to eq([ everything, everything, 3 ])
    first = described_class.new({}, today:).page
    expect(first.next).to eq("suspended-#{fleet[:beta_mid].id}") # a page boundary inside Beta's decisions
    second = described_class.new({ after: first.next }, today:).page
    expect(second.items.map { |item| item.decision.id }).to eq(everything[3, 3]) # Beta's last, then the first by last day
    expect(second.previous).to eq("suspended-#{fleet[:beta_old].id}")
    expect(second.next).to start_with("expiry-")
    expect(described_class.new({ before: second.previous }, today:).page).to eq(first) # back to the first page, whole

    stub_const("#{described_class}::PER_PAGE", 1)
    expect(walk.first(2)).to eq([ everything, everything ])
    %w[suspended lapsed ending].each do |kind|
      expected = listed(described_class.new({}, today:).tap { stub_const("#{described_class}::PER_PAGE", 50) }).select { |why, _| why == kind }.map(&:last)
      stub_const("#{described_class}::PER_PAGE", 1)
      expect(walk(kind:).first(2)).to eq([ expected, expected ])
      expect(described_class.new({ kind: }, today:).listed).to eq(expected.size)
    end
  end

  it "filters by kind, reading only the parts that kind shows" do
    sent = statements { expect(listed(described_class.new({ kind: "ending" }, today:)).map(&:first)).to eq(%w[ending ending]) }
    expect(sent.grep(/'suspended' AS due_part/)).to be_empty
    expect(sent.grep(/'expiry' AS due_part/).sole).to include("d.expires_on >= ")
    sent = statements { expect(listed(described_class.new({ kind: "suspended" }, today:)).map(&:first).uniq).to eq(%w[suspended]) }
    expect(sent.grep(/'expiry' AS due_part/)).to be_empty
    expect(listed(described_class.new({ kind: "lapsed" }, today:)).map(&:first)).to eq(%w[lapsed lapsed])
    expect(described_class.new({ kind: "nonsense" }, today:).kind).to be_nil
    expect(described_class.new({ kind: "ending" }, today:).filter_params).to eq(kind: "ending")

    FindingDecision.where(ended_at: nil).update_all(ended_at: Time.current, ended_why: "operator", ended_by_id: operator.id)
    nothing = described_class.new({ kind: "ending" }, today:)
    expect(statements { expect(nothing.page.items).to eq([]) }.grep(/due_part/)).to be_empty # no kind due: no read
  end

  it "starts at the first page for a cursor that names no place in the list, and says when a page's decisions went" do
    first = listed(described_class.new({}, today:))
    [ "nonsense", "suspended-0", "expiry-x", "suspended-#{fleet[:lapsed].id}", "suspended-99999999" ].each do |cursor|
      due = described_class.new({ after: cursor }, today:)
      expect([ due.invalid_cursor?, due.cursor?, listed(due) ]).to eq([ true, false, first ])
    end
    wrong_part = described_class.new({ kind: "ending", after: "suspended-#{fleet[:alpha].id}" }, today:)
    expect(wrong_part.invalid_cursor?).to be(true)
    expect(described_class.new({}, today:).invalid_cursor?).to be(false)
    both = described_class.new({ before: "expiry-#{fleet[:lapsed].id}", after: "nonsense" }, today:) # before wins
    expect(both.invalid_cursor?).to be(false)

    last = described_class.new({ after: "expiry-#{fleet[:ending_late].id}" }, today:)
    expect([ last.cursor?, last.page.items, last.page.next, last.page.previous ]).to eq([ true, [], nil, nil ]) # nothing past it now
    early = described_class.new({ before: "suspended-#{fleet[:beta_new].id}" }, today:) # less than a page before it: the first page
    expect(listed(early)).to eq(first)
  end

  it "lists from the decisions on hosts whose summaries have not counted them yet, and from none whose summary counts none" do
    HostComplianceSummary.where(host_id: fleet[:hosts][:beta].id).update_all(vuln_decisions_suspended: nil) # after the upgrade, before its recount
    due = described_class.new({}, today:)
    expect(due.uncounted?).to be(true)
    expect(due.counts.suspended).to eq(4) # counted live then
    expect(listed(due).count { |why, _| why == "suspended" }).to eq(4)

    HostComplianceSummary.where(host_id: fleet[:hosts][:alpha].id).update_all(vuln_decisions_suspended: 0) # its summary counts none
    expect(listed(described_class.new({ kind: "suspended" }, today:)).map(&:last)).not_to include(fleet[:alpha].id)
  end

  # The rows each alias's index scans returned or read (returned plus filtered out), over every loop, in sql's plan.
  def rows_by_alias(sql)
    ApplicationRecord.connection.execute("SET LOCAL enable_seqscan = off")
    ApplicationRecord.connection.execute("SET LOCAL enable_bitmapscan = off")
    plan = JSON.parse(ApplicationRecord.connection.select_value("EXPLAIN (ANALYZE, FORMAT JSON) #{sql}")).first.fetch("Plan")
    nodes = ->(node) { [ node, *Array(node["Plans"]).flat_map { |child| nodes.(child) } ] }
    nodes.(plan).select { |n| n["Alias"] && n["Node Type"].end_with?("Index Scan", "Index Only Scan") }.group_by { |n| n["Alias"] }.transform_values do |list|
      { returned: list.sum { |n| n["Actual Rows"] * n["Actual Loops"] }, read: list.sum { |n| (n["Actual Rows"] + n.fetch("Rows Removed by Filter", 0)) * n["Actual Loops"] } }
    end
  end

  it "costs a fixed number of statements a page, each part reading about a page of hosts or decisions" do
    stub_const("#{described_class}::PER_PAGE", 2)
    count = ->(params) { statements { described_class.new(params, today:).tap { |due| due.page && due.counts } }.size }
    few = count.({})
    second = described_class.new({}, today:).page.next
    expect(count.({ after: second })).to eq(few + 2) # the cursor's row, and the second part once the first runs out
    6.times do |i|
      host = scored_host("Host #{i}", "high", "high", rule: "L2")
      VulnerabilityFinding.where(host:).each_with_index { |f, j| decide!(f, kind: "control", suspended_at: (i + j).hours.ago) }
    end
    HostComplianceSummary.rebuild!
    expect(count.({})).to eq(few)
    expect(count.({ after: second })).to eq(few + 1) # the suspended part fills the page alone now
    expect(count.({ before: described_class.new({ after: second }, today:).page.next })).to be <= few + 2
    expect(few).to eq(5) # the summaries' sums, the decisions' counts, the suspended part, the hosts, the advisories, and nothing else

    due = described_class.new({}, today:)
    sql, binds = due.send(:suspended_sql, nil, reverse: false)
    rows = rows_by_alias(ApplicationRecord.sanitize_sql_array([ sql, binds.merge(limit: 3) ]))
    expect(rows.fetch("s")[:read]).to be <= 3 # about a page of hosts, in name order, never every host with one due
    expect(rows.fetch("d")[:returned]).to be <= 6 # those hosts' suspended decisions (2 each), each host's read down to its count
  end
end
