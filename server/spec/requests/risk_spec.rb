require "rails_helper"

# The fleet Risk page (VT-RISK-PAGE #263, VT-D07; mockup risk-overview.html): the bucket totals and hosts per tier from
# the summaries, the burn-down from the daily totals with text equivalents, the leaderboards, the quick wins, the runs,
# and the decisions due; the honesty rules of the epic's VT-M5; and a fixed number of statements whatever the fleet
# size. Findings are written with their stored bucket, as the transitions leave them.
RSpec.describe "Risk page", :signed_in, type: :request do
  include ActiveJob::TestHelper

  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  def scored_host(name, *severities, rule: "F1", source: "acme", **options)
    enrolled_host(name:).first.tap do |host|
      package_set!(host)
      vulns_evaluated!(host)
      findings!(host, *severities, rule:, source:, **options) if severities.any?
    end
  end

  def decide!(finding, kind: "accepted", expires_on: Date.current + 30, reason: "Reviewed by the team", suspended: false)
    FindingDecision.create!(host_id: finding.host_id, advisory_id: finding.advisory_id, kind:, reason:, expires_on:, created_by: Operator.first,
                            confirmed: kind == "control", evidence: {}, created_at: Date.current - 20).tap do |decision|
      decision.update_columns(ended_at: 1.day.ago, ended_why: "suspended", ended_evidence: { "kev" => [ false, true ] }) if suspended
    end
  end

  def day!(day, **values)
    defaults = { taken_at: Time.current, hosts: 2, hosts_evaluated: 2, hosts_scored: 2, fix: 10, fix_hosts: 1, attention: 4, attention_hosts: 1, low_risk: 0,
                 low_risk_hosts: 0, ignorable: 0, ignorable_hosts: 0, attention_accepted: 1, low_risk_controlled: 0, kernel_not_running: 0, critical: 0, high: 14,
                 medium: 0, low: 0, unknown: 0, hosts_by_tier: [ 0, 0, 1, 1, 0 ], work_items: 3, marks: [] }
    VulnerabilityDailyTotal.insert!(defaults.merge(day:, **values))
  end

  def win!(kind, position: 1, **values)
    VulnerabilityQuickWin.insert!({ kind:, position:, findings: 4, hosts: 2, built_at: Time.utc(2026, 12, 2, 0, 20), **values })
  end

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-99001", package: "nothing-installed"), full: true) # the advisory data is current
    import_kev(kev_file("CVE-2026-99999"))
    import_epss(epss_file([ [ "CVE-2026-99998", "0.01", "0.5" ] ], date: Date.current.iso8601))
    import_triage(tracker_document("nothing-installed" => { "CVE-2026-99001" => { "trixie" => tracker_release } }))
  end

  it "is in the top bar after Compliance and says when there is no active host" do
    get "/risk"
    expect(response).to have_http_status(:ok)
    nav = page.css("nav[aria-label=Main] a").map(&:text)
    expect(nav.index("Risk")).to eq(nav.index("Compliance") + 1)
    expect(page.at_css("nav a[aria-current=page]").text).to eq("Risk")
    expect(page.at_css("#no_active_hosts")).not_to be_nil
  end

  # The re-triage the setup's imports asked for, done: its changes released and its run finished (#355's note tested on its own).
  def retriaged! = TriageSignalChange.delete_all && EvaluationRun.where(state: %w[queued running failed]).update_all(state: "finished", finished_at: Time.current)

  it "shows the bucket totals and the hosts per tier from the summaries, saying which hosts each covers" do
    retriaged!
    a = scored_host("Media server", "high", "high", rule: "N4", kev: true)
    findings!(a, "medium", rule: "F1", source: "openssl")
    b = scored_host("Build runner", "low", "low", rule: "F1", source: "curl")
    findings!(b, "low", rule: "I1", source: "linux")
    findings!(b, "low", rule: "L2")
    findings!(b, "low") # not triaged yet: b is not scored
    enrolled_host(name: "Git mirror").first.tap { |host| package_set!(host) && vulns_evaluated!(host, state: "not_evaluated", reason: "no_package_report") && findings!(host, "high", rule: "N4") }
    day!(Date.current - 1, attention_accepted: 2, low_risk_controlled: 1)
    get "/risk"
    expect(words(page.at_css(".page-head p"))).to eq("Open vulnerability findings on the 3 active hosts (3 not reported), by what can be done about them. 2 of 3 evaluated now; 1 not evaluated .")
    expect(page.at_css("#not_evaluated_link")["href"]).to eq("/?vulns=not_evaluated") # the fleet list's filter since #335
    expect(words(page.at_css("#fleet_buckets_h"))).to eq("9 open findings on 3 active hosts")
    strip = page.css("#fleet_buckets > a").map { |a| words(a) }
    expect(strip).to eq([
      "Fix available 3 on 2 hosts · 1 work item on 1 scored host See quick wins",
      "Needs attention 3 on 2 hosts · 1 host with a known exploited advisory · 2 findings with an accepted risk on #{(Date.current - 1).iso8601}, still counted here 3 decisions due",
      "Low risk 1 on 1 host · no fix, and no sign of exploitation or exposure, or a recorded control (1 on #{(Date.current - 1).iso8601}) Watch",
      "Ignorable 1 on 1 host · 1 on kernels not running Reboot, then tidy up"
    ])
    expect(page.css("#fleet_buckets > a").pluck("href")).to eq([ "#quick", "#decisions", "/?vulns=low_risk", "/?vulns=ignorable" ]) # the fleet list's filters since #335
    # #335: the open findings by severity, moved from the Compliance page, each count a link to the fleet list's hosts with one.
    expect(words(page.at_css("#fleet_severities"))).to eq("By severity: 0 critical · 3 high · 1 medium · 5 low · 0 unknown " \
                                                          "(1 host not evaluated now adds only the findings kept from its last evaluation, so the counts may be lower than the truth)")
    expect(page.css("#fleet_severities a").map { |a| [ a.text, a["href"] ] }).to eq([ [ "3 high", "/?vulns=high" ], [ "1 medium", "/?vulns=medium" ], [ "5 low", "/?vulns=low" ] ])
    expect(words(page.at_css("#fleet_buckets_note"))).to include("add up to the open count, less 1 not triaged yet; the severities add up to the open count.") # review of #336, N6
    expect(page.css("main a[href^='/compliance']")).to be_empty # only the top bar links there
    expect(words(page.at_css("#fleet_tiers"))).to eq("Hosts per tier: Known exploited 1 · Exposed, no fix 0 · Fixes waiting 0 · Low 0 · Minimal 0 (1 of 3 active hosts scored; 2 not evaluated or not triaged yet, with no tier) " \
                                                     "Tiers and points: not checked against Ubuntu's triage (resolute). A tier is never shown lower for that.")
    expect(page.at_css("#fleet_tiers a")["href"]).to eq("/?vulns=known_exploited")
    # Every source is current but Ubuntu's triage, which this server has no source for yet (UB-TRACKERS): with Ubuntu's
    # advisory feed listed (UB-OSV), the fleet's tiers say so.
    expect(words(page.at_css("#tier_qualifiers"))).to eq("Tiers and points: not checked against Ubuntu's triage (resolute). A tier is never shown lower for that.")

    HostComplianceSummary.where(host_id: b.id).update_all(vuln_kernel_not_running: nil) # as the upgrade leaves it until the recount
    SignalImport.where(signal: "kev").delete_all # never imported: the tiers say so, never a lower tier
    TriageImport.update_all(finished_at: Time.utc(2026, 11, 1, 9)) # Debian's tracker data is stale: named with its release
    get "/risk"
    expect(words(page.css("#fleet_buckets > a")[3])).to eq("Ignorable 1 on 1 host · kernels not running: not counted yet on 1 host Reboot, then tidy up")
    expect(words(page.at_css("#tier_qualifiers"))).to eq("Tiers and points: not checked against KEV; not re-checked against Debian's tracker since 2026-11-01 (trixie); not checked against Ubuntu's triage (resolute). A tier is never shown lower for that.")
    expect(words(page.at_css("#runs_text"))).to include("1 host is withheld and not counted") # the stale tracker withholds the scored host's run
  end

  it "says the severities are not evaluated when no active host is, never zeros, and counts kept findings when some are not (#335)" do
    enrolled_host(name: "Git mirror").first.tap { |host| package_set!(host) }
    get "/risk"
    expect(words(page.at_css("#fleet_severities"))).to eq("By severity: not evaluated. No active host is evaluated now, so no finding is counted; this is not zero findings.")
    expect(page.css("#fleet_severities a")).to be_empty
    scored_host("Media server", "critical", rule: "N4")
    get "/risk"
    expect(words(page.at_css("#fleet_severities"))).to start_with("By severity: 1 critical · 0 high · 0 medium · 0 low · 0 unknown (1 host not evaluated now adds")
    Host.find_by(name: "Git mirror").retire!(actor: Audit::SYSTEM)
    get "/risk"
    expect(words(page.at_css("#fleet_severities"))).to eq("By severity: 1 critical · 0 high · 0 medium · 0 low · 0 unknown") # every active host evaluated: no caveat
  end

  # Review of #336, S1 c: no active host evaluated now, but one keeps findings from its last evaluation. The kept counts
  # are shown with the caveat, never "no finding is counted", which would make the fleet look safer than the evidence.
  it "shows the kept counts with the caveat when no active host is evaluated now but some keep findings" do
    enrolled_host(name: "Git mirror").first.tap { |host| package_set!(host) && vulns_evaluated!(host, state: "not_evaluated", reason: "unreadable_packages") && findings!(host, "high", rule: "N4") }
    enrolled_host(name: "DNS resolver").first.tap { |host| package_set!(host) }
    get "/risk"
    expect(words(page.at_css("#fleet_severities"))).to eq("By severity: 0 critical · 1 high · 0 medium · 0 low · 0 unknown " \
                                                          "(2 hosts not evaluated now add only the findings kept from their last evaluation, so the counts may be lower than the truth)")
    expect(page.css("#fleet_severities a").map { |a| a["href"] }).to eq([ "/?vulns=high" ])
    expect(response.body).not_to include("no finding is counted")
  end

  it "draws each burn-down as an SVG with a title, a description, and a table of every day, accepted risks inside Needs attention" do
    scored_host("Media server", "high", rule: "N4")
    day!(Date.current - 4, fix: 20, attention: 9, attention_accepted: 3, marks: %w[advisories kev])
    day!(Date.current - 3, fix: 26, attention: 7, attention_accepted: 3)
    day!(Date.current - 1, fix: 12, attention: 6, attention_accepted: 2, marks: %w[daily])
    day!(Date.current - FleetRisk::DAYS - 1, fix: 999) # older than the chart
    get "/risk"
    svg = page.at_css("#burn_fix svg")
    expect(svg.to_h.slice("role", "aria-labelledby", "viewbox")).to eq("role" => "img", "aria-labelledby" => "burn_fix_t burn_fix_d", "viewbox" => "0 0 720 220")
    expect(page.at_css("#burn_fix_t").text).to eq("Fix available findings over 90 days")
    expect(page.at_css("#burn_fix_d").text).to eq("From 20 on #{(Date.current - 4).iso8601} to 12 on #{(Date.current - 1).iso8601}, highest 26 on #{(Date.current - 3).iso8601}. " \
                                                  "1 day has no total; the line breaks there. 2 days are marked where an import or a re-triage changed the buckets; the table names them.")
    expect(page.css("#burn_fix polyline.l-fix").size).to eq(1) # the two days before the gap
    expect(page.css("#burn_fix circle.l-fix").size).to eq(1)   # the day after it, alone
    expect(page.css("#burn_fix line.event").size).to eq(2)
    expect(page.css("#burn_fix_numbers tbody tr").map { |tr| words(tr) }).to eq([
      "#{(Date.current - 4).iso8601} 20 Changed by an advisory import and a KEV import", "#{(Date.current - 3).iso8601} 26",
      "#{(Date.current - 2).iso8601} No total recorded: the daily job did not run; runs that changed the buckets then are marked on the next day's row", "#{(Date.current - 1).iso8601} 12 Changed by the daily EPSS and distribution triage re-triage"
    ])
    expect(page.css("#burn_fix text.axis").map(&:text).first(3)).to eq(%w[0 25 50])
    # Needs attention, with the accepted risks as a share of it (still counted), told apart by dash pattern and legend.
    expect(page.at_css("#burn_attn_d").text).to include("On #{(Date.current - 1).iso8601}, 2 of which a risk is accepted (still counted, still scored).")
    expect(page.css("#burn_attn .legend li").map { |li| [ li.text, li["class"] ] }).to eq([ [ "Needs attention", "l-attn" ], [ "Of which a risk is accepted (still counted, still scored)", "l-low" ] ])
    expect(page.css("#burn_attn_numbers thead th").map(&:text)).to eq([ "Day", "Needs attention", "Of which a risk is accepted (still counted, still scored)", "Note" ])

    VulnerabilityDailyTotal.where(day: Date.current - 1).delete_all # yesterday's row before the job's first run today
    get "/risk"
    expect(words(page.css("#burn_fix_numbers tbody tr").last)).to eq("#{(Date.current - 1).iso8601} Not written yet: the daily job writes it in the first hour after midnight UTC")
    VulnerabilityDailyTotal.delete_all
    day!(Date.current - 1, fix: 0, attention: 0, attention_accepted: 0)
    get "/risk"
    expect(page.at_css("#burn_fix_d").text).to eq("From 0 on #{(Date.current - 1).iso8601} to 0 on #{(Date.current - 1).iso8601}.")
    expect(page.css("#burn_fix text.axis").map(&:text).first(3)).to eq(%w[0 0.5 1])
    VulnerabilityDailyTotal.delete_all
    get "/risk"
    expect(page.at_css("#burn_fix_empty").text).to eq("No daily totals yet: the first is written just after midnight UTC.")
    expect(page.at_css("#burn_attn .legend")).to be_nil
  end

  it "ranks the most exposed hosts and the most work with the fleet list's honesty rules, and lists the quick wins as of their build" do
    a = scored_host("Media server", "high", rule: "N4", kev: true)
    findings!(a, "medium", rule: "F1", source: "openssl")
    b = scored_host("Build runner", "low", "low", rule: "F1", source: "curl")
    findings!(b, "low", rule: "F1", source: "zlib")
    stale = scored_host("Print server", "medium", rule: "F1", source: "cups")
    HostPackageSet.where(host: stale).update_all(received_at: 5.days.ago)
    scored_host("DNS resolver", "low", rule: "I1") # no points, no work: not ranked
    win!("upgrade", ecosystem: "Debian:13", source: "openssl", fixed_version: "3.5.1-1+deb13u2", findings: 162, hosts: 8, high: 2)
    win!("upgrade", position: 2, ecosystem: "Debian:13", source: "curl", fixed_version: nil, findings: 3, hosts: 1)
    (3..6).each { |i| win!("upgrade", position: i, ecosystem: "Debian:13", source: "pkg#{i}", fixed_version: "1.0-#{i}", findings: 2, hosts: 1, critical: 1) }
    win!("reboot", findings: 164, hosts: 4)
    win!("kernel_install", findings: 96, hosts: 2)
    win!("tidy", findings: 17_940, hosts: 6)
    get "/risk"
    expect(page.css("#exposed_panel ol li").map { |li| words(li) }).to eq([
      "Media server Known exploited 44 points · 1 finding needs attention 1 advisory without a decision",
      "Print server Low 4 points · 0 need attention as of the package report 5 days ago",
      "Build runner Low 3 points · 0 need attention"
    ])
    expect(page.css("#work_panel ol li").map { |li| words(li) }).to eq([
      "Build runner · 2 work items 2 upgrades", "Media server · 1 work item 1 upgrade", "Print server · 1 work item 1 upgrade as of the package report 5 days ago"
    ])
    expect(page.at_css("#exposed_panel a.more")["href"]).to eq("/?sort=exposure")
    expect(page.at_css("#work_panel a.more")["href"]).to eq("/?sort=work")
    expect(page.css("#quick_wins > li").map { |li| words(li) }).to eq([
      "Reboot 4 hosts into the kernel already installed, or as the agent reports is required clears 164 findings on their running kernels",
      "Upgrade openssl to 3.5.1-1+deb13u2 clears 162 findings (2 high) on 8 hosts · Debian 13",
      "Install the new kernel on 2 hosts , then reboot manual: apt full-upgrade ; the update task installs no new packages · clears 96 findings on their running kernels",
      "Upgrade curl clears 3 findings on 1 host · Debian 13",
      "Upgrade pkg3 to 1.0-3 clears 2 findings (1 critical) on 1 host · Debian 13"
    ])
    expect(words(page.at_css("#more_quick_wins summary"))).to eq("All 8 quick wins")
    expect(page.css("#more_quick_wins li").size).to eq(3)
    expect(words(page.at_css("#quick_wins_as_of"))).to end_with("as of 2026-12-02 00:20 UTC.")
    expect(words(page.at_css("#tidy_up"))).to eq("Tidy-up, not risk: after their reboots, removing kernels that are not running on 6 hosts would clear 17,940 ignorable findings. It changes no exposure score.")

    VulnerabilityQuickWin.delete_all
    win!("reboot", findings: 0, hosts: 1) # the agent's reboot flag alone
    get "/risk"
    expect(words(page.at_css("#quick_wins li"))).to eq("Reboot 1 host into the kernel already installed, or as the agent reports is required no finding names the kernel; the agent reports a reboot is required")
    VulnerabilityQuickWin.delete_all
    win!("tidy", findings: 1, hosts: 1)
    get "/risk"
    expect(words(page.at_css("#no_quick_wins"))).to eq("No scored host had a Fix available finding at the last build.")
    VulnerabilityQuickWin.delete_all
    get "/risk"
    expect(words(page.at_css("#no_quick_wins"))).to start_with("Quick wins are built once a day, just after midnight UTC")
    expect(page.at_css("#quick_wins_as_of")).to be_nil

    # The index left for later on a large database: the page names the step, and promises no build (review of #331, R3).
    allow(VulnerabilityQuickWins).to receive(:index_ready?).and_return(false)
    get "/risk"
    expect(words(page.at_css("#no_quick_wins"))).to eq("No quick wins have been built. They need an index on the open Fix available findings that this server does not have yet: " \
                                                       "on a large database the upgrade leaves it for an operator to build, with the server up, by running " \
                                                       "bin/rails vulnerabilities:index_quick_wins (see the upgrade notes). None is built until then.")
    expect(page.at_css("#no_quick_wins code").text).to eq("bin/rails vulnerabilities:index_quick_wins")

    # A build that wrote no rows is a build: it says so, with its time (review of #331, nit a).
    TriageCheckpoint.move!(VulnerabilityQuickWins::BUILT, Time.utc(2026, 12, 3, 0, 20))
    get "/risk"
    expect(words(page.at_css("#no_quick_wins"))).to eq("No scored host had a Fix available finding at the last build.")
    expect(words(page.at_css("#quick_wins_as_of"))).to end_with("as of 2026-12-03 00:20 UTC.")
  end

  it "shows the runs and the decisions due, escaping what operators typed, and never claims a host is safe" do
    a = scored_host("Media server", "high", "high", "high", rule: "N4")
    soon, suspended_in_attention, = VulnerabilityFinding.where(host: a).order(:id).to_a
    decide!(soon, kind: "accepted", expires_on: Date.current + 6, reason: "Port closed <b>by</b> the firewall")
    decide!(suspended_in_attention, suspended: true) # counted by the summary as undecided, not again
    b = scored_host("Web A", "medium", rule: "L2")
    decide!(VulnerabilityFinding.find_by!(host: b), kind: "control", suspended: true)
    c = scored_host("Print server", "low", rule: "O1")
    decide!(VulnerabilityFinding.find_by!(host: c), kind: "control", expires_on: Date.current - 1)
    d = scored_host("DNS resolver", "low", rule: "O1")
    decide!(VulnerabilityFinding.find_by!(host: d), kind: "control", expires_on: Date.current)
    HostComplianceSummary.rebuild! # as the decisions trigger and the controls' re-triage leave them
    HostComplianceSummary.where(host_id: a.id).update_all(no_fixable_critical_since: 41.days.ago)
    get "/risk"
    expect(words(page.at_css("#runs_text"))).to start_with("4 of the 4 scored hosts have no critical advisory with a fix waiting.")
    expect(words(page.at_css("#longest_run"))).to eq("Longest run: Media server No fixable critical for 41 days")
    expect(page.at_css("#runs_panel meter").to_h.slice("min", "max", "value", "aria-hidden")).to eq("min" => "0", "max" => "4", "value" => "4", "aria-hidden" => "true")
    expect(words(page.at_css("#decisions_total"))).to eq("6 decisions due on the active hosts: 2 without a decision, 1 suspended, 1 past its last day, 2 ending within 7 days.")
    items = page.css("#decisions_due > li")
    expect(items.map { |li| li.at_css(".override-tag").text }).to eq([ "Suspended", "Past its last day", "Ends today", "Ends in 6 days" ])
    expect(words(items[0])).to include("Web A, ")
    expect(words(items[0])).to include("the evidence got worse (known exploited: no, now yes). It no longer applies, and the finding is due a new decision. Record a new decision…")
    expect(items[0].at_css("a")["href"]).to start_with("/hosts/#{b.id}/vulnerabilities/decisions/new?advisory_id=")
    expect(words(items[1])).to include("Its last day has passed; it ends within the hour. See the decision for Print server, ")
    expect(items[1].at_css("a .visually-hidden")).not_to be_nil # each link names its host and advisory (review of #339, S4)
    expect(words(items[3])).to include("“Port closed <b>by</b> the firewall” Change or end") # escaped, as typed
    expect(items[3].at_css("b")).to be_nil
    expect(words(page.at_css("#decisions_undecided"))).to eq("2 Needs attention advisories, counted once per host, have no decision yet (accepted risks are not due). Show the hosts")
    expect(page.at_css("#decisions_undecided a")["href"]).to eq("/?sort=exposure&vulns=attention")
    shown = words(page.at_css("main")).sub("it never says the host is safe", "")
    expect(shown).not_to match(/\b(secure|safe|clean|compliant|protected)\b/i) # VT-M5 rule 1

    expect(words(page.at_css("#all_decisions_due"))).to eq("Show all 4") # the fleet-wide list (#329)
    expect(page.at_css("#all_decisions_due a")["href"]).to eq("/risk/decisions")
    stub_const("FleetRisk::DUE_LISTED", 2)
    get "/risk"
    expect(page.css("#decisions_due > li").size).to eq(2)
    expect(words(page.at_css("#all_decisions_due"))).to eq("And 2 more. Show all 4")

    HostPackageSet.update_all(received_at: 5.days.ago) # every host's report is old: every run withheld
    get "/risk"
    expect(words(page.at_css("#runs_text"))).to include("0 of the 4 scored hosts have no critical advisory with a fix waiting. 4 hosts are withheld and not counted")
    expect(words(page.at_css("#longest_run"))).to start_with("No run can be shown now")
  end

  it "says so when nothing is scored or ranked, never with a zero that stands for missing data" do
    enrolled_host(name: "Git mirror").first.tap { |host| package_set!(host) && vulns_evaluated!(host, state: "not_evaluated", reason: "no_package_report") }
    get "/risk"
    expect(words(page.at_css("#no_exposed"))).to eq("None of the 0 scored hosts has exposure points now. Hosts not evaluated or not triaged yet are not ranked.")
    expect(words(page.at_css("#no_work"))).to eq("None of the 0 scored hosts has a work item now.")
    expect(words(page.at_css("#runs_none"))).to eq("No host is scored yet, so none is counted here.")
    expect(page.at_css("#decisions_due")).to be_nil
    expect(page.at_css("#all_decisions_due")).to be_nil
    expect(words(page.at_css("#decisions_undecided"))).to eq("0 Needs attention advisories, counted once per host, have no decision yet (accepted risks are not due).")
    scored_host("Web A", "high", rule: "N4")
    get "/risk"
    expect(words(page.at_css("#no_work"))).to eq("None of the 1 scored host has a work item now. 1 finding still needs attention, with no fix yet.")
  end

  # #503: with no work item counted, no sentence may read as if nothing were left while some agent could not tell. The words
  # are a batch's (#501). The fleet list's panel reads the same.
  it "says how many scored hosts' reboot state is not known, on the Risk page and the fleet list's panel" do
    unknown = ->(host) { HostApplicability.create!(host:, reboot_unknown_reason: "permission denied") }
    read = lambda do
      get "/"
      panel = words(page.at_css("#fleet_buckets"))[/\(.*?\)/]
      get "/risk"
      [ panel, words(page.at_css("#fleet_buckets a.fix .what")), words(page.at_css("#no_work")), words(page.at_css("#reboot_unknown")) ]
    end
    # Not counted: a reboot is its work already; not scored; retired.
    unknown.(scored_host("Rebooting", "low", rule: "K1"))
    unknown.(enrolled_host(name: "Not evaluated").first)
    unknown.(scored_host("Gone").tap { |host| host.retire!(actor: Audit::SYSTEM) })
    expect(read.call).to eq([ "(1 work item on 1 scored host)", "on 1 host · 1 work item on 1 scored host", nil, nil ])

    unknown.(scored_host("Web A"))
    expect(read.call).to eq([ "(1 work item on 2 scored hosts · Not known whether 1 host needs a reboot)", "on 1 host · 1 work item on 1 scored host · Not known whether 1 host needs a reboot",
                              nil, "Not known whether 1 host needs a reboot." ])

    VulnerabilityFinding.delete_all
    unknown.(ubuntu = scored_host("Web B", "medium", rule: "N4"))
    record_inventory(ubuntu, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }, warnings: [ { "field" => "reboot_required", "message" => "permission denied" } ], reboot_required: nil)
    # The host whose kernel finding went is not known either now: three, of two distributions.
    expect(read.call).to eq([ "(Not known whether 3 hosts need a reboot)", "on 0 hosts · Not known whether 3 hosts need a reboot",
                              "Not known whether 3 hosts need a reboot. 1 finding still needs attention, with no fix yet.", nil ])
    HostApplicability.update_all(reboot_unknown_reason: nil)
    expect(read.call).to eq([ "(0 work items on 3 scored hosts)", "on 0 hosts · 0 work items on 0 scored hosts",
                              "None of the 3 scored hosts has a work item now. 1 finding still needs attention, with no fix yet.", nil ])
  end

  # #355, owner decision 2026-12-06: while a re-triage waits, runs, or failed, the known exploited count can read lower
  # than the stored data makes it, so the page says so beside it, from KEV's Status#retriage in the statement it already
  # runs: the same statements with the note and without, and the freshness read once, as before #355 (review of #362,
  # S3: a second read in every state fails here).
  it "notes a re-check beside the known exploited count while a re-triage waits, runs, or failed, in the same statements" do
    note = -> { words(page.at_css("#fleet_buckets a.attn #kev_retriage")) }
    reads = 0
    allow(Signals::Freshness).to receive(:statuses).and_wrap_original { |m, *a, **k| (reads += 1) && m.call(*a, **k) }
    statements = lambda do
      reads = 0
      count_queries { get "/risk" }.tap { expect(reads).to eq(1) }
    end
    retriaged!
    scored_host("Media server", "high", rule: "N4")
    get "/risk"
    expect(page.at_css("#kev_retriage")).to be_nil
    quiet = statements.()

    allow(EvaluationRun).to receive(:after_commit_start)
    import_kev(kev_file("CVE-2026-99999", "CVE-2026-98001"))
    expect(statements.()).to eq(quiet)
    expect(note.()).to eq("(re-check in progress, may read lower)")
    expect(words(page.at_css("#fleet_buckets a.attn"))).to start_with("Needs attention 1 on 1 host · 0 hosts with a known exploited advisory (re-check in progress, may read lower)")
    TriageSignalChange.delete_all
    run = EvaluationRun.create!(kind: "triage", scope: { "reason" => "kev" }, state: "running", started_at: Time.current)
    expect(statements.()).to eq(quiet)
    expect(note.()).to eq("(re-check in progress, may read lower)")
    run.update!(state: "failed", finished_at: Time.current)
    expect(statements.()).to eq(quiet)
    expect(note.()).to eq("(re-check failed, may read lower until it is retried)")
    run.update!(state: "finished")
    get "/risk"
    expect(page.at_css("#kev_retriage")).to be_nil
    TriageSignalChange.record!(:epss, cve_ids: [ "CVE-2026-98002" ]) # no KEV finding's bucket depends on EPSS (review of #362, S2)
    get "/risk"
    expect(page.at_css("#kev_retriage")).to be_nil
  end

  it "costs a fixed number of statements whatever the fleet size" do
    grow = lambda do |n|
      n.times do |i|
        host = scored_host("Host #{SecureRandom.hex(3)}", "high", rule: i.even? ? "N4" : "F1", source: "pkg#{i}")
        decide!(VulnerabilityFinding.find_by!(host:), expires_on: Date.current + 2) if i.even?
      end
      day!(Date.current - 1 - VulnerabilityDailyTotal.count)
      win!("upgrade", position: VulnerabilityQuickWin.count + 1, ecosystem: "Debian:13", source: "pkg#{SecureRandom.hex(2)}", fixed_version: "1.0-1")
    end
    grow.call(2)
    get "/risk" # warm up
    few = count_queries { get "/risk" }
    grow.call(25)
    expect(count_queries { get "/risk" }).to eq(few)
    expect(few).to be <= 30
  end
end
