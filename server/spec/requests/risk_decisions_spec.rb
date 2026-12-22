require "rails_helper"

# The fleet-wide list of decisions due (#329, owner decision 2026-12-03), linked from the Risk page's panel: host,
# advisory, why it is due, and a link to decide, in keyset pages with Previous and Next and a kind filter; the counts as
# on the panel; what it does not list (undecided advisories) and why figures may be incomplete (hosts not evaluated, the
# upgrade's recount) said in words; operator text escaped; and a fixed number of statements a page whatever the fleet size.
RSpec.describe "Decisions due list", :signed_in, type: :request do
  include ActiveJob::TestHelper

  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  def scored_host(name, *severities, rule:)
    enrolled_host(name:).first.tap do |host|
      package_set!(host)
      vulns_evaluated!(host)
      findings!(host, *severities, rule:)
    end
  end

  def decide!(finding, kind: "accepted", expires_on: Date.current + 30, reason: "Reviewed by the team", suspended: false)
    FindingDecision.create!(host_id: finding.host_id, advisory_id: finding.advisory_id, kind:, reason:, expires_on:, created_by: Operator.first,
                            confirmed: kind == "control", evidence: {}, created_at: Date.current - 20).tap do |decision|
      decision.update_columns(ended_at: 1.day.ago, ended_why: "suspended", ended_evidence: { "kev" => [ false, true ] }) if suspended
    end
  end

  before { allow(VulnerabilityMatchJob).to receive(:perform_later) }

  it "lists every decision due with its host, advisory, why, and a link to decide, escaping what operators typed" do
    a = scored_host("Media server", "high", "high", rule: "N4")
    soon, undecided = VulnerabilityFinding.where(host: a).order(:id).to_a
    decide!(soon, expires_on: Date.current + 6, reason: "Port closed <b>by</b> the firewall")
    b = scored_host("Web A", "medium", rule: "L2")
    decide!(VulnerabilityFinding.find_by!(host: b), kind: "control", suspended: true)
    c = scored_host("Print server", "low", rule: "O1")
    lapsed = decide!(VulnerabilityFinding.find_by!(host: c), kind: "control", expires_on: Date.current - 1)
    HostComplianceSummary.rebuild!

    get "/risk/decisions"
    expect(response).to have_http_status(:ok)
    expect(page.at_css("nav a[aria-current=page]").text).to eq("Risk")
    expect(page.at_css("main a")["href"]).to eq("/risk#decisions")
    expect(words(page.at_css("#decisions_total"))).to eq("4 decisions due on the active hosts, as on the Risk page: 1 without a decision, 1 suspended, 1 past its last day, 1 ending within 7 days.")
    expect(words(page.at_css("#decisions_undecided"))).to eq("1 Needs attention advisory, counted once per host, has no decision yet (accepted risks are not due). " \
                                                            "They are not listed here: each host's Vulnerabilities tab lists its own. Show the hosts")
    expect(page.at_css("#decisions_undecided a")["href"]).to eq("/?sort=exposure&vulns=attention")
    expect(page.css("#due_kinds a").map { |link| words(link) }).to eq([ "All listed 3", "Suspended 1", "Past their last day 1", "Ending within 7 days 1" ])
    expect(page.at_css("#due_kinds a[aria-current=true]")["href"]).to eq("/risk/decisions")
    rows = page.css("#decisions_due tbody tr")
    expect(rows.map { |row| row.at_css("th").text }).to eq([ "Web A", "Print server", "Media server" ])
    expect(rows.map { |row| row.at_css(".override-tag").text }).to eq([ "Suspended", "Past its last day", "Ends in 6 days" ])
    expect(rows[0].at_css("th[scope=row] a")["href"]).to eq("/hosts/#{b.id}/vulnerabilities") # the row's header (review of #339, S4)
    expect(rows[0].css("td")[0].text).to eq(VulnerabilityFinding.find_by!(host: b).advisory.advisory_id)
    expect(rows[0].css("td").last.at_css("a")["href"]).to start_with("/hosts/#{b.id}/vulnerabilities/decisions/new?advisory_id=")
    expect(rows[0].css("td").last.at_css("a").text).to eq("Record a new decision… for Web A, #{VulnerabilityFinding.find_by!(host: b).advisory.advisory_id}")
    expect(rows[1].css("td").last.at_css("a")["href"]).to eq("/hosts/#{c.id}/vulnerabilities/decisions/#{lapsed.id}")
    expect(words(rows[2])).to include("“Port closed <b>by</b> the firewall”") # escaped, as typed
    expect(rows[2].at_css("b")).to be_nil
    expect(words(page.at_css("#decisions_pager"))).to eq("3 decisions due.")
    expect(page.at_css("#not_evaluated_note, #uncounted_note, #invalid_cursor")).to be_nil
    expect(undecided).to be_present
    shown = words(page.at_css("main"))
    expect(shown).not_to match(/\b(secure|safe|clean|compliant|protected)\b/i) # VT-M5 rule 1

    get "/risk/decisions", params: { kind: "ending" }
    expect(page.css("#decisions_due tbody tr").size).to eq(1)
    expect(page.at_css("#due_kinds a[aria-current=true]")["href"]).to eq("/risk/decisions?kind=ending")
    expect(page.at_css("#decisions_due caption").text).to eq("Decisions due: ending within 7 days")

    FindingDecision.where(id: lapsed.id).update_all(ended_at: Time.current, ended_why: "expired")
    get "/risk/decisions", params: { kind: "lapsed" }
    expect(words(page.at_css("#none_due"))).to eq("No decision is past its last day now. Needs attention advisories with no decision are counted above.")
  end

  it "pages with Previous and Next, keeps the kind, and says when a link no longer points anywhere" do
    hosts = Array.new(3) { |i| scored_host("Host #{i}", "medium", "medium", rule: "L2") }
    hosts.each { |host| VulnerabilityFinding.where(host:).each { |finding| decide!(finding, kind: "control", suspended: true) } }
    HostComplianceSummary.rebuild!
    stub_const("FleetDecisionsDue::PER_PAGE", 4)

    get "/risk/decisions", params: { kind: "suspended" }
    expect(page.css("#decisions_due tbody tr").size).to eq(4)
    pager = page.at_css("#decisions_pager")
    expect(pager.at_css("span.off").text).to eq("Previous")
    expect(words(pager.at_css("span.muted"))).to eq("4 decisions shown of 6")
    following = pager.at_css("a[rel=next]")["href"]
    expect(following).to match(%r{\A/risk/decisions\?after=suspended-\d+-#{hosts[1].id}-\d+-[A-Za-z0-9_-]+&kind=suspended\z}) # the boundary itself (review of #339, S1)
    get following
    expect(page.css("#decisions_due tbody tr").map { |row| row.at_css("th").text }).to eq([ "Host 2", "Host 2" ])
    expect(page.at_css("#decisions_pager a[rel=next]")).to be_nil
    get page.at_css("#decisions_pager a[rel=prev]")["href"]
    expect(page.css("#decisions_due tbody tr").map { |row| row.at_css("th").text }).to eq([ "Host 0", "Host 0", "Host 1", "Host 1" ])

    get "/risk/decisions", params: { after: "suspended-1x" }
    expect(words(page.at_css("#invalid_cursor"))).to eq("That page link no longer points to a place in this list, so it starts from the first page.")
    expect(page.css("#decisions_due tbody tr").size).to eq(4)

    VulnerabilityFinding.where(host: hosts.last).each { |finding| decide!(finding, kind: "control", expires_on: Date.current + 30) } # Host 2's decided
    HostComplianceSummary.rebuild!
    get following # the old Next link, as a restored page still has it
    expect(words(page.at_css("#page_gone"))).to eq("No decisions are left on this page. The ones it followed have been decided or ended since. Go to the first page")
    expect(page.at_css("#page_gone a")["href"]).to eq("/risk/decisions?kind=suspended")
  end

  it "says when hosts are not evaluated or the upgrade's recount is unfinished, never showing fewer as all" do
    a = scored_host("Web A", "medium", rule: "L2")
    decide!(VulnerabilityFinding.find_by!(host: a), kind: "control", suspended: true)
    enrolled_host(name: "Git mirror").first.tap { |host| package_set!(host) && vulns_evaluated!(host, state: "not_evaluated", reason: "no_package_report") }
    HostComplianceSummary.rebuild!
    HostComplianceSummary.where(host_id: a.id).update_all(vuln_decisions_suspended: nil)
    get "/risk/decisions"
    expect(words(page.at_css(".page-head p"))).to end_with("1 of 2 evaluated now; 1 not evaluated .") # the link is its own text node
    expect(page.at_css("#not_evaluated_link")["href"]).to eq("/?vulns=not_evaluated")
    expect(words(page.at_css("#not_evaluated_note"))).to eq("1 host not evaluated now counts only the findings kept from its last evaluation, so more decisions may be due than shown.")
    expect(words(page.at_css("#uncounted_note"))).to start_with("Suspended decisions: not counted yet on the summary of 1 host (the upgrade's recount is unfinished).")
    expect(page.css("#decisions_due tbody tr").size).to eq(1) # still listed, from the decisions
  end

  it "says so when nothing is due, and costs a fixed number of statements a page whatever the fleet size" do
    get "/risk/decisions"
    expect(words(page.at_css("#none_due"))).to eq("No recorded decision is due now.")
    expect(words(page.at_css("#decisions_total"))).to start_with("0 decisions due")

    grow = lambda do |n|
      n.times do
        host = scored_host("Host #{SecureRandom.hex(3)}", "medium", "high", rule: "L2")
        suspended, ending = VulnerabilityFinding.where(host:).order(:id).to_a
        decide!(suspended, kind: "control", suspended: true)
        decide!(ending, kind: "control", expires_on: Date.current + 2)
      end
      HostComplianceSummary.rebuild!
    end
    stub_const("FleetDecisionsDue::PER_PAGE", 3)
    grow.call(2)
    get "/risk/decisions" # warm up
    few = count_queries { get "/risk/decisions" }
    second = page.at_css("#decisions_pager a[rel=next]")["href"]
    few_next = count_queries { get second }
    grow.call(20)
    expect(count_queries { get "/risk/decisions" }).to be <= few + 1 # a second part only when the first does not fill the page
    expect(count_queries { get second }).to be <= few_next
    expect(few).to be <= 25
  end
end
