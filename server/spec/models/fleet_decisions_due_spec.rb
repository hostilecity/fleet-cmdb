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

  # The cursors the list writes for a decision of each part (review of #339, S1: they carry the boundary).
  def expiry_cursor(decision) = "expiry-#{decision.expires_on.iso8601}-#{decision.id}"

  def suspended_cursor(decision)
    name_key = HostComplianceSummary.where(host_id: decision.host_id).pick(:name_key)
    "suspended-#{(decision.ended_at.to_r * 1_000_000).to_i}-#{decision.host_id}-#{decision.id}-#{Base64.urlsafe_encode64(name_key, padding: false)}"
  end

  # Every item, page by page forward from the first, then back from the last: [forward, backward].
  def walk(params = {})
    forward = []
    pages = []
    cursor = nil
    loop do
      raise "the list does not end: a page repeats" if pages.size > 100
      page = described_class.new(params.merge(after: cursor).compact, today:).page
      pages << page
      forward.concat(page.items.map { |item| item.decision.id })
      break unless (cursor = page.next)
    end
    backward = pages.last.items.map { |item| item.decision.id }
    cursor = pages.last.previous
    while cursor
      raise "the list does not end: a page repeats" if backward.size > 1_000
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
    expect(first.next).to eq(suspended_cursor(fleet[:beta_mid])) # a page boundary inside Beta's decisions
    second = described_class.new({ after: first.next }, today:).page
    expect(second.items.map { |item| item.decision.id }).to eq(everything[3, 3]) # Beta's last, then the first by last day
    expect(second.previous).to eq(suspended_cursor(fleet[:beta_old]))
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
    [ "nonsense", "suspended-0", "expiry-x", "suspended-#{fleet[:lapsed].id}", "expiry-#{fleet[:lapsed].id}", "expiry-2026-02-30-5", "expiry-2026-12-01-0",
      "suspended-1-2-3-#{'A' * 541}", "suspended-1-2-3-A", "suspended-1-2-3-#{Base64.urlsafe_encode64("\xFF\xFE".b, padding: false)}",
      "suspended-1-2-3-#{Base64.urlsafe_encode64("a\0b", padding: false)}",
      # Just past each cap (re-check of #339, Nit 1): loosened, these reach PostgreSQL out of range and give a 500.
      "expiry-2026-12-01-#{'9' * 19}", "suspended-1-#{'9' * 19}-1-YQ", "suspended-1-1-#{'9' * 19}-YQ", "suspended-#{'9' * 19}-1-1-YQ",
      "suspended-1-1-1-#{'YWJj' * 136}" ].each do |cursor|
      due = described_class.new({ after: cursor }, today:)
      expect([ due.invalid_cursor?, due.cursor?, listed(due) ]).to eq([ true, false, first ])
    end
    wrong_part = described_class.new({ kind: "ending", after: suspended_cursor(fleet[:alpha]) }, today:)
    expect(wrong_part.invalid_cursor?).to be(true)
    expect(described_class.new({}, today:).invalid_cursor?).to be(false)
    both = described_class.new({ before: expiry_cursor(fleet[:lapsed]), after: "nonsense" }, today:) # before wins
    expect(both.invalid_cursor?).to be(false)

    last = described_class.new({ after: expiry_cursor(fleet[:ending_late]) }, today:)
    expect([ last.cursor?, last.page.items, last.page.next, last.page.previous ]).to eq([ true, [], nil, nil ]) # nothing past it now
    early = described_class.new({ before: suspended_cursor(fleet[:beta_new]) }, today:) # less than a page before it: the first page
    expect(listed(early)).to eq(first)
  end

  it "takes cursors at exactly each cap as positions, never an error (re-check of #339, Nit 1)" do
    max_id = "9" * 18 # within a bigint
    [ "expiry-2026-12-01-#{max_id}", "expiry-9999-12-31-1", "suspended-#{'9' * 18}-1-1-YQ", "suspended-1-#{max_id}-#{max_id}-YQ",
      "suspended-1-1-1-#{'YWJj' * 135}" ].each do |cursor| # 18-digit microseconds (year 33658); a 540-character key
      [ { after: cursor }, { before: cursor } ].each do |params|
        due = described_class.new(params, today:)
        expect([ due.invalid_cursor?, due.cursor? ]).to eq([ false, true ]), cursor
        expect { due.page }.not_to raise_error
      end
    end
    expect(described_class::Cursor.parse("suspended-1-1-1-#{'YWJj' * 135}").keys[:name_key]).to eq("abc" * 135)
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
    settle_indexes!("host_compliance_summaries", "finding_decisions")
    ApplicationRecord.connection.execute("SET LOCAL enable_seqscan = off")
    ApplicationRecord.connection.execute("SET LOCAL enable_bitmapscan = off")
    # On a tiny test table the planner may still prefer another index plus a sort over every host, depending on the
    # statistics earlier examples left (#376). Ruling the sort out tests what matters: the query can be served a page
    # at a time from its ordered index.
    ApplicationRecord.connection.execute("SET LOCAL enable_sort = off")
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
    expect(count.({ after: second })).to eq(few + 1) # the second part once the first runs out; the cursor needs no read
    6.times do |i|
      host = scored_host("Host #{i}", "high", "high", rule: "L2")
      VulnerabilityFinding.where(host:).each_with_index { |f, j| decide!(f, kind: "control", suspended_at: (i + j).hours.ago) }
    end
    HostComplianceSummary.rebuild!
    expect(count.({})).to eq(few)
    expect(count.({ after: second })).to eq(few) # the suspended part fills the page alone now
    expect(count.({ before: described_class.new({ after: second }, today:).page.next })).to be <= few + 1
    expect(few).to eq(5) # the summaries' sums, the decisions' counts, the suspended part, the hosts, the advisories, and nothing else

    due = described_class.new({}, today:)
    sql, binds = due.send(:suspended_sql, nil, reverse: false)
    rows = rows_by_alias(ApplicationRecord.sanitize_sql_array([ sql, binds.merge(limit: 3) ]))
    expect(rows.fetch("s")[:read]).to be <= 3 # about a page of hosts, in name order, never every host with one due
    expect(rows.fetch("d")[:returned]).to be <= 6 # those hosts' suspended decisions (2 each), each host's read down to its count
  end

  # The rest of the list from a cursor, page by page.
  def rest(params, cursor)
    ids = []
    while cursor
      raise "the list does not end: a page repeats" if ids.size > 1_000
      page = described_class.new(params.merge(after: cursor), today:).page
      ids.concat(page.items.map { |item| item.decision.id })
      cursor = page.next
    end
    ids
  end

  it "never skips a decision when the boundary's last day changes between pages (review of #339, S1)" do
    host = scored_host("Store", "high", "high", "high", "high", "high", "high", rule: "N4")
    VulnerabilityFinding.where(host:).order(:id).each_with_index { |finding, i| decide!(finding, expires_on: today + 1 + i) } # +1 to +6
    order = listed(described_class.new({ kind: "ending" }, today:)).map(&:last) # with the fixture's today and +7
    stub_const("#{described_class}::PER_PAGE", 2)
    first = described_class.new({ kind: "ending" }, today:).page
    expect(first.items.map { |item| item.decision.id }).to eq(order.first(2))
    FindingDecision.find(order[1]).update!(expires_on: today + 6) # "Change or end" moves the boundary decision from +1 to +6
    second = described_class.new({ kind: "ending", after: first.next }, today:).page
    expect(second.items.map { |item| item.decision.id }).to eq(order[2, 2]) # +2 and +3: nothing between is skipped
    expect(order.first(2) + rest({ kind: "ending" }, first.next) - [ order[1] ]).to match_array(order - [ order[1] ]) # each once
    back = described_class.new({ kind: "ending", before: second.previous }, today:).page
    expect(back.items.map { |item| item.decision.id }).to include(order[0])
  end

  it "never skips a decision when the boundary's host is renamed between pages, and only that host's come again (review of #339, S1)" do
    hosts = %w[Host-c Host-d Host-e].map { |name| scored_host(name, "high", rule: "L2") }
    hosts.each { |host| decide!(VulnerabilityFinding.find_by!(host:), kind: "control", suspended_at: 1.day.ago) }
    HostComplianceSummary.rebuild!
    order = listed(described_class.new({ kind: "suspended" }, today:)).map(&:last) # alpha, Beta's three, c, d, e
    stub_const("#{described_class}::PER_PAGE", 2)
    first = described_class.new({ kind: "suspended" }, today:).page # alpha's, then Beta's newest
    expect(first.items.map { |item| item.decision.id }).to eq(order.first(2))
    fleet[:hosts][:beta].update!(name: "Zeta") # the boundary's host moves to the end of the list
    HostComplianceSummary.rebuild!
    second = described_class.new({ kind: "suspended", after: first.next }, today:).page
    expect(second.items.map { |item| item.decision.host_id }).to eq([ hosts[0].id, hosts[1].id ]) # c and d, not skipped
    following = rest({ kind: "suspended" }, first.next)
    # Every one, none skipped. Beta's decisions now come after e under its new name, so its newest, already shown, comes
    # again there: a row whose keys change moves in the list, as in any keyset list. Only the boundary itself never moves.
    expect(following.uniq).to eq(following)
    expect(first.items.map { |item| item.decision.id } + following - [ order[1] ]).to match_array(order - [ order[1] ])
    expect(following.last(3)).to eq(order[1, 3])
  end

  it "reads each host newest first in both directions, down to its count, not its older suspended history (review of #339, S2)" do
    long = scored_host("Long", "high", "high", "high", "high", "high", rule: "L2")
    *older, newest = VulnerabilityFinding.where(host: long).order(:id).to_a
    older.each_with_index { |f, i| decide!(f, kind: "control", suspended_at: (10 + i).days.ago) && decide!(f, kind: "control", ended_why: "expired") } # superseded
    decide!(newest, kind: "control", suspended_at: 1.hour.ago) # the one due, its summary's count
    HostComplianceSummary.rebuild!
    expect(HostComplianceSummary.where(host_id: long.id).pick(:vuln_decisions_suspended)).to eq(1)
    due = described_class.new({}, today:)
    sql = ->(boundary, reverse) { due.send(:suspended_sql, boundary, reverse:).then { |q, b| ApplicationRecord.sanitize_sql_array([ q, b.merge(limit: 10) ]) } }
    after_alpha = described_class::Cursor.parse(suspended_cursor(fleet[:alpha]))
    forward = rows_by_alias(sql.(after_alpha, false))
    before_zeta = described_class::Cursor.new(part: "suspended", keys: { name_key: "zzzz", host_id: 1, ended_at: Time.current, id: 1 })
    backward = rows_by_alias(sql.(before_zeta, true))
    hosts = HostComplianceSummary.where("vuln_decisions_suspended > 0").count
    [ forward, backward ].each do |rows|
      # Each host's newest suspended decisions, down to its count (Beta 3, the others 1), never Long's four older ones.
      expect(rows.fetch("d")[:read]).to be <= hosts + 2
    end
    expect(listed(described_class.new({ kind: "suspended" }, today:)).map(&:last)).to include(FindingDecision.where(host: long, ended_why: "suspended").order(:id).last.id)
  end

  it "leaves out hosts that are not active, and keeps two hosts with the same name apart across a page boundary" do
    revoked = scored_host("Revoked", "high", rule: "N4")
    decide!(VulnerabilityFinding.find_by!(host: revoked), expires_on: today + 2) # ending, but on a revoked host
    revoked.revoke!(actor: operator)
    twins = Array.new(2) { scored_host("Twin", "high", rule: "L2") }
    twins.each { |host| decide!(VulnerabilityFinding.find_by!(host:), kind: "control", suspended_at: 1.day.ago) }
    HostComplianceSummary.rebuild!
    due = described_class.new({}, today:)
    expect(due.totals.hosts).to eq(6) # the revoked one is not counted (nor the retired one)
    expect(listed(due).map(&:last)).not_to include(FindingDecision.find_by!(host: revoked).id)
    expect(listed(described_class.new({ kind: "ending" }, today:)).size).to eq(2)

    stub_const("#{described_class}::PER_PAGE", 1)
    forward, backward = walk(kind: "suspended")
    twin_ids = FindingDecision.where(host: twins).order(:host_id).pluck(:id)
    expect(forward.select { |id| twin_ids.include?(id) }).to eq(twin_ids) # both, in host order, one a page
    expect(backward).to eq(forward)
  end
end
