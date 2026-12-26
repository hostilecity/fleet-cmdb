require "rails_helper"

# The exposure tier, points, work items, and run badge on the pages (VT-SCORES #262, VT-D06 and VT-D04's additions;
# mockups tiles.html, fleet.html, states.html): the host summary tiles, the score breakdown and the run badge on the
# Vulnerabilities tab, the fleet list's honesty rules for a stale host, KEV qualifiers, and a fixed number of
# statements for the new sorts. Findings are written with their stored bucket, as the transitions leave them.
RSpec.describe "Host exposure", :signed_in, type: :request do
  include ActiveJob::TestHelper

  let(:host) { enrolled_host(name: "Media server").first.tap { |h| package_set!(h) && vulns_evaluated!(h) } }
  let(:tab) { "/hosts/#{host.id}/vulnerabilities" }

  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  def backdate(of = host, **times) = HostComplianceSummary.where(host_id: of.id).update_all(times.transform_values { |ago| Time.current - ago })

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-99001", package: "nothing-installed"), full: true) # the advisory data is current
    import_kev(kev_file("CVE-2026-99999"))
    import_epss(epss_file([ [ "CVE-2026-99998", "0.01", "0.5" ] ], date: Date.current.iso8601)) # current: only the qualifiers a spec sets up show
    import_triage(tracker_document("nothing-installed" => { "CVE-2026-99001" => { "trixie" => tracker_release } }))
  end

  it "shows the tier, points, and work on the tiles, why the points on the tab, and the run, each in its own unit" do
    findings!(host, "high", rule: "N4", source: "bash")
    findings!(host, "medium", rule: "F1", source: "openssl")
    findings!(host, "low", rule: "K1", source: "linux")
    findings!(host, "critical", rule: "L2", source: "linux")
    findings!(host, "critical", rule: "I1", kev: true, source: "linux") # no points in Ignorable, KEV or not
    VulnerabilityWorkEvent.create!(host:, kind: "upgrade", subject: "curl", findings_cleared: 3, occurred_at: 2.days.ago)
    get tab
    expect(response).to have_http_status(:ok)
    expect(page.css("#host_summary > *").map { |tile| tile.at_css(".label").text }).to eq([ "CIS-aligned checks", "Vulnerability exposure", "Work remaining", "Last reports received" ])
    expect(words(page.at_css("#glance_exposure"))).to eq("Vulnerability exposure Exposed, no fix 27 points · 1 finding needs attention")
    expect(page.at_css("#glance_exposure")["href"]).to eq("#{tab}#score")
    expect(page.at_css("#glance_exposure .tier.t3")).not_to be_nil
    expect(words(page.at_css("#glance_work"))).to eq("Work remaining 2 work items 1 upgrade and a reboot · clears 2 findings 1 of 3 1 of 3 done in 30 days")
    expect(page.at_css("#glance_work meter").to_h.slice("min", "max", "value")).to eq("min" => "0", "max" => "3", "value" => "1")

    # The score breakdown: advisories by worst bucket, with their points, adding up to the tile's.
    expect(words(page.at_css("#score_heading"))).to eq("Why 27 points: Exposed, no fix")
    expect(page.css("#score_table tbody tr").map { |tr| words(tr) }).to eq([
      "Needs attention 1 high 1 20", "Fix available, a kernel step 1 low 1 1", "Fix available, package upgrades 1 medium 1 4",
      "Low risk 1 critical 1 2", "Ignorable 1 critical 1 0"
    ])
    expect(words(page.at_css("#score_table tfoot"))).to eq("Total 27")
    expect(page.at_css("#score_pending")).to be_nil
    expect(page.at_css("#score_tier").text.squish).to start_with("The tier is Exposed, no fix: a critical or high advisory needs attention and has no fix.")
    expect(page.css("#score_rules tbody tr").size).to eq(7) # the five buckets and the two listener rows

    # The run: no fixable critical since the host was scored.
    expect(words(page.at_css("#run_badge"))).to eq("No fixable critical for less than a day")
    backdate(no_fixable_critical_since: 12.days)
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("No fixable critical for 12 days")
    expect(page.at_css("#run_badge.honest.streak")).not_to be_nil
    findings!(host, "critical", rule: "F1", source: "libxml2")
    backdate(fixable_critical_since: 3.days)
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("12-day run · 1 fixable critical, 4 days left")
    shown = %w[#host_summary #score #badges].map { |id| words(page.at_css(id)) }.join(" ")
    expect(shown).not_to match(/\b(secure|safe|clean|compliant|protected)\b/i) # VT-M5 rule 1
  end

  it "withholds the run and never shows 0 points or Nothing to install on a host whose package report is old" do
    HostPackageSet.where(host:).update_all(received_at: 5.days.ago)
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("Run withheld: last package report 5 days ago")
    expect(page.at_css("#run_badge.withheld")).not_to be_nil
    expect(words(page.at_css("#glance_exposure"))).to eq("Vulnerability exposure Not known Last package report 5 days ago")
    expect(words(page.at_css("#glance_work"))).to eq("Work remaining Not known Last package report 5 days ago")
    get "/"
    expect(page.css("tr#row_host_#{host.id} td").map { |td| words(td) }[5..6]).to eq([ "Not known last package report 5 days ago", "Not known last package report 5 days ago" ])
    get "/", params: { vulns: "nothing_to_install" } # the filter claims no more than the cells (review of #305, S6)
    expect(page.at_css("tr#row_host_#{host.id}")).to be_nil

    findings!(host, "high", rule: "F1", source: "openssl")
    get tab
    expect(words(page.at_css("#glance_exposure"))).to eq("Vulnerability exposure Fixes waiting 10 points · 0 need attention · as of the package report 5 days ago")
    expect(words(page.at_css("#glance_work"))).to eq("Work remaining 1 work item 1 upgrade · clears 1 finding progress withheld: last package report 5 days ago")
    get "/"
    expect(page.css("tr#row_host_#{host.id} td").map { |td| words(td) }[5..6])
      .to eq([ "Fixes waiting 10 points · 0 need attention as of the package report 5 days ago", "1 work item 1 upgrade as of the package report 5 days ago" ])
    Setting.update_vulnerability_badges!(actor: Audit::SYSTEM, report_max_age: "7")
    get tab
    expect(words(page.at_css("#progress_text"))).to start_with("0 of 1 work item done")
  end

  it "says Nothing to install with what needs attention, and the run, on the fleet list; withholds it while the advisory data is stale" do
    findings!(host, "medium", rule: "N4")
    backdate(no_fixable_critical_since: 41.days)
    get "/"
    expect(words(page.at_css("tr#row_host_#{host.id} td:nth-child(7)"))).to eq("Nothing to install 1 finding needs attention, no fix yet No fixable critical for 41 days")
    AdvisoryImport.update_all(finished_at: 10.days.ago)
    get "/"
    expect(words(page.at_css("tr#row_host_#{host.id} td:nth-child(7)"))).to eq("Nothing to install 1 finding needs attention, no fix yet")
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("Run withheld: the advisory data is out of date")
  end

  # UB-PROFILE (review of #420): every per-host freshness read goes by the profile's verdicts ecosystem, so a +pro key is
  # never looked up literally, which would find no status and show the run on stale data.
  it "withholds the run of a +pro-keyed host while Ubuntu's advisory data is stale, on the fleet list, the Risk page and the tab" do
    findings!(host, "medium", rule: "N4")
    backdate(no_fixable_critical_since: 41.days)
    HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS+pro")
    at = 1.hour.ago
    AdvisoryImport.create!(origin: "file", source: "ubuntu.zip", full: true, state: "succeeded", ecosystems: %w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS],
                           started_at: at, finished_at: at)
    cell = -> { get "/"; words(page.at_css("tr#row_host_#{host.id} td:nth-child(7)")) }
    longest = -> { get "/risk"; words(page.at_css("#longest_run")) }
    # UB-TRACKERS: with no Ubuntu triage the host's own tracker is not available, so the run is withheld and the work
    # says so; Debian's tracker, current here, is not what decides it.
    expect(cell.call).to eq("Nothing to install 1 finding needs attention, no fix yet not checked against Ubuntu's triage")
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("Run withheld: Ubuntu's triage data is out of date or not imported")
    # A Ubuntu triage import of every pocket of the release (UB-TRIAGE-SOURCE) makes the host's own tracker current.
    TriageImport.create!(tracker: "ubuntu", origin: "file", source: "vex", state: "succeeded", releases: UbuntuTriage.pockets("resolute"), started_at: at, finished_at: at)
    expect(cell.call).to eq("Nothing to install 1 finding needs attention, no fix yet No fixable critical for 41 days")
    expect(longest.call).to eq("Longest run: Media server No fixable critical for 41 days")
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("No fixable critical for 41 days") # fresh: shown, not withheld for want of a status
    AdvisoryImport.where(source: "ubuntu.zip").update_all(finished_at: 10.days.ago) # Debian's data stays current
    expect(cell.call).to eq("Nothing to install 1 finding needs attention, no fix yet")
    expect(longest.call).to start_with("No run can be shown now")
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("Run withheld: the advisory data is out of date")
    AdvisoryImport.where(source: "ubuntu.zip").delete_all # no Ubuntu data at all: no status, still withheld
    expect([ cell.call, longest.call ]).to match([ "Nothing to install 1 finding needs attention, no fix yet", start_with("No run can be shown now") ])
    stale = Advisories::Freshness.stale_by_profile(Advisories::Freshness.statuses)
    expect(stale.values_at("Debian:13", "Ubuntu:26.04:LTS+pro", nil)).to eq([ false, true, true ]) # nil: a host not evaluated yet
  end

  it "qualifies the work and withholds the run while the release's tracker data is stale or missing (re-check of #305, S2)" do
    backdate(no_fixable_critical_since: 12.days)
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("No fixable critical for 12 days")
    TriageImport.update_all(finished_at: Time.utc(2026, 11, 1, 9)) # F2's fixes come from it: it may hold fixes not counted
    get tab
    expect(words(page.at_css("#run_badge"))).to eq("Run withheld: Debian's triage data is out of date or not imported")
    expect(words(page.at_css("#glance_work"))).to eq("Work remaining 0 work items Nothing to install · not re-checked against Debian's tracker since 2026-11-01")
    get "/"
    expect(words(page.at_css("tr#row_host_#{host.id} td:nth-child(7)"))).to eq("Nothing to install not re-checked against Debian's tracker since 2026-11-01")
    findings!(host, "low", rule: "F1")
    get "/"
    expect(words(page.at_css("tr#row_host_#{host.id} td:nth-child(7)"))).to eq("1 work item 1 upgrade not re-checked against Debian's tracker since 2026-11-01")
  end

  # #300, owner decision 2026-12-04: in the tab's Progress beside the run only, from the summary row, withheld while
  # any data its claim stands on is not current, saying why (VT-M5 rule 2).
  # The re-triage the setup's imports asked for, done: its changes released and its run finished.
  def retriaged! = TriageSignalChange.delete_all && EvaluationRun.where(state: %w[queued running failed]).update_all(state: "finished", finished_at: Time.current)

  it "shows No known exploited exposure beside the run while no KEV advisory is outside Ignorable, and says why it is withheld" do
    kev_badge = -> { words(page.at_css("#progress #kev_badge")) }
    retriaged!
    findings!(host, "critical", rule: "I1", kev: true) # Ignorable: not counted
    findings!(host, "high", rule: "N4")
    get tab
    expect(words(page.at_css("#progress #badges"))).to eq("No fixable critical for less than a day No known exploited exposure")
    expect(page.at_css("#kev_badge.honest.kev-badge:not(.withheld)")).not_to be_nil
    expect(page.at_css("#host_summary .kev-badge")).to be_nil # not on the tiles
    expect(words(page.at_css("#host_summary"))).not_to include("No known exploited")
    get "/risk"
    expect(response.body).not_to include("No known exploited exposure") # nor on the Risk page

    exploited = findings!(host, "medium", rule: "L2", kev: true) # Low risk is outside Ignorable: the tier and tile say so, no badge
    get tab
    expect(page.at_css("#kev_badge")).to be_nil
    expect(words(page.at_css("#badges"))).to eq("No fixable critical for less than a day")
    VulnerabilityFinding.where(id: exploited.map(&:id)).delete_all
    get tab
    expect(kev_badge.()).to eq("No known exploited exposure")

    SignalImport.where(signal: "kev").update_all(finished_at: 9.days.ago)
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: the KEV data was last imported 9 days ago")
    expect(page.at_css("#kev_badge.honest.withheld")).not_to be_nil
    SignalImport.where(signal: "kev").delete_all # never imported (or cleared since)
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: the KEV data has never been imported")
    import_kev(kev_file("CVE-2026-99999"))
    retriaged!

    AdvisoryImport.update_all(finished_at: 10.days.ago)
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: the advisory data is out of date")
    AdvisoryImport.update_all(finished_at: Time.current)

    TriageImport.update_all(finished_at: 10.days.ago) # rules I3 and I4 read it to put a KEV finding in Ignorable
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: Debian's triage data is out of date or not imported")
    TriageImport.update_all(finished_at: Time.current)
    get tab
    expect(kev_badge.()).to eq("No known exploited exposure")

    HostPackageSet.where(host:).update_all(received_at: 5.days.ago)
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: last package report 5 days ago")
    HostPackageSet.where(host:).delete_all
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: no package report yet")
    package_set!(host)

    untriaged = findings!(host, "low") # not scored while a finding has no bucket
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: this host's open findings are not all triaged yet")
    expect(page.at_css("#run_badge")).to be_nil
    VulnerabilityFinding.where(id: untriaged.map(&:id)).delete_all

    HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "no_package_report")
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: this host is not evaluated now")
    expect(words(page.at_css("#progress_withheld"))).to start_with("Withheld: this host is not evaluated now")
    shown = %w[#host_summary #badges].map { |id| words(page.at_css(id)) }.join(" ")
    expect(shown).not_to match(/\b(secure|safe|clean|compliant|protected)\b/i) # VT-M5 rule 1
    exploited = findings!(host, "medium", rule: "L2", kev: true) # kept from the last evaluation: not evaluated outranks it (review of #352, N1)
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: this host is not evaluated now")
    expect(HostComplianceSummary.find_by(host_id: host.id).vuln_kev_advisories).to eq(1)
    VulnerabilityFinding.where(id: exploited.map(&:id)).delete_all
  end

  # Review of #352, B1: a KEV import commits its entries and reads as current at once, but the findings' KEV flags (and
  # so the summary's count) change only when the re-triage has reached every host. Until then the badge is withheld.
  it "withholds No known exploited exposure while a re-triage is pending, running, or failed, whatever the data's age" do
    kev_badge = -> { words(page.at_css("#progress #kev_badge")) }
    pending = "Known exploited badge withheld: the findings are waiting for a re-triage after a data change"
    retriaged!
    fixable = findings!(host, "critical", rule: "F1", kev: false).first
    fixable.advisory.update!(advisory_id: "DEBIAN-CVE-2026-98001")
    get tab
    expect(words(page.at_css("#badges"))).to eq("0-day run · 1 fixable critical, 7 days left No known exploited exposure")
    expect(page.css("ul#badges > li").size).to eq(2) # each badge its own list item (N3)

    # The reproduction: KEV adds the Fix available finding's CVE, and the run has not started.
    allow(EvaluationRun).to receive(:after_commit_start)
    import_kev(kev_file("CVE-2026-99999", "CVE-2026-98001"))
    expect(EvaluationRun).to have_received(:after_commit_start).with("triage", { "reason" => "kev" })
    get tab
    expect(words(page.at_css("#signal_freshness"))).to include("Known exploited (CISA KEV): less than")
    expect(kev_badge.()).to eq(pending)
    expect(page.at_css("#kev_badge.withheld")).not_to be_nil

    # The run claims and releases the changes before the hosts' batches: while it runs, the badge is still withheld.
    TriageSignalChange.delete_all
    run = EvaluationRun.create!(kind: "triage", scope: { "reason" => "kev" }, state: "running", started_at: Time.current)
    get tab
    expect(kev_badge.()).to eq(pending)
    run.update!(state: "failed", finished_at: Time.current) # until it is retried, whatever else waits (N3)
    TriageSignalChange.record!(:tracker, cve_ids: [ "CVE-2026-98003" ], tracker: "debian")
    get tab
    expect(kev_badge.()).to eq("Known exploited badge withheld: a re-triage failed and waits for a retry on the Data sources page")
    TriageSignalChange.delete_all
    run.update!(state: "finished")
    fixable.update!(kev: true) # what the run's transitions write
    get tab
    expect(page.at_css("#kev_badge")).to be_nil # a KEV advisory in Fix available: the tier says so

    VulnerabilityFinding.where(id: fixable.id).delete_all # the upgrade fixed it
    get tab
    expect(kev_badge.()).to eq("No known exploited exposure")
    EvaluationRun.create!(kind: "advisories", scope: {}, state: "queued") # a re-matching run not finished
    get tab
    expect(kev_badge.()).to eq(pending)
    EvaluationRun.update_all(state: "superseded", finished_at: Time.current)
    TriageSignalChange.record!(:epss, cve_ids: [ "CVE-2026-98002" ]) # EPSS decides no KEV finding's bucket
    get tab
    expect(kev_badge.()).to eq("No known exploited exposure")
    { tracker: { cve_ids: [ "CVE-2026-98002" ], tracker: "debian" }, advisory: { advisory_ids: [ fixable.advisory_id ] } }.each do |kind, target|
      TriageSignalChange.record!(kind, **target) # waits for the daily run
      get tab
      expect(kev_badge.()).to eq(pending), kind.to_s
      TriageSignalChange.where(kind: kind.to_s).delete_all
    end
  end

  # #355, owner decision 2026-12-06: while a re-triage waits, runs, or failed, the tier and points can read lower than
  # the stored data makes them, so the tab's score says so, from Status#retriage in the statement the page already
  # runs. The tiles and the fleet list stay unchanged. The tab's statements are the same with the note and without, and
  # the freshness is read twice, as before #355 (the controller, before the summary, and the tiles' qualifiers): a
  # third read, in every state, fails here (review of #362, S3).
  it "notes a re-check beside the tab's tier and points while a re-triage waits, runs, or failed, in the same statements" do
    note = -> { words(page.at_css("#score #score_retriage")) }
    reads = 0
    allow(Signals::Freshness).to receive(:statuses).and_wrap_original { |m, *a, **k| (reads += 1) && m.call(*a, **k) }
    statements = lambda do
      reads = 0
      count_queries { get tab }.tap { expect(reads).to eq(2) }
    end
    retriaged!
    fixable = findings!(host, "high", rule: "F1", kev: false).first
    fixable.advisory.update!(advisory_id: "DEBIAN-CVE-2026-98001")
    get tab
    expect(words(page.at_css("#score_heading"))).to eq("Why 10 points: Fixes waiting")
    expect(page.at_css("#score_retriage")).to be_nil
    quiet = statements.()

    # KEV lists the Fix available finding's CVE, and the run has not reached the host: it still reads Fixes waiting.
    allow(EvaluationRun).to receive(:after_commit_start)
    import_kev(kev_file("CVE-2026-99999", "CVE-2026-98001"))
    pending = statements.()
    expect(note.()).to eq("Tier and points: re-check in progress, may read lower.")
    expect(page.at_css("#score_heading + #score_retriage.state-note")).not_to be_nil # beside the tier and points, under the heading
    expect(words(page.at_css("#score_heading"))).to eq("Why 10 points: Fixes waiting") # the heading is unchanged
    expect(words(page.at_css("#host_summary"))).not_to include("re-check") # not on the tiles
    expect(pending).to eq(quiet)

    TriageSignalChange.delete_all
    run = EvaluationRun.create!(kind: "triage", scope: { "reason" => "kev" }, state: "running", started_at: Time.current)
    expect(statements.()).to eq(quiet)
    expect(note.()).to eq("Tier and points: re-check in progress, may read lower.")
    run.update!(state: "failed", finished_at: Time.current) # not in progress: it waits for a retry
    expect(statements.()).to eq(quiet)
    expect(note.()).to eq("Tier and points: re-check failed, may read lower until it is retried.")
    get "/"
    expect(words(page.at_css("tr#row_host_#{host.id}"))).not_to include("re-check") # nor on the fleet list

    run.update!(state: "finished")
    fixable.update!(kev: true) # what the run's transitions write
    get tab
    expect(page.at_css("#score_retriage")).to be_nil
    expect(words(page.at_css("#score_heading"))).to eq("Why 20 points: Known exploited")
    # Review of #362, S2: an EPSS change waiting for the daily run can move findings between buckets (rules N2 and I5),
    # so the tier and points can read lower too; the Risk page's known exploited count leaves it out (risk_spec.rb).
    TriageSignalChange.record!(:epss, cve_ids: [ "CVE-2026-98002" ])
    expect(statements.()).to eq(quiet)
    expect(note.()).to eq("Tier and points: re-check in progress, may read lower.")
    TriageSignalChange.delete_all
    get tab
    expect(page.at_css("#score_retriage")).to be_nil
  end

  # #364, owner decision 2026-12-06: a report that changes the host's running kernel or listener evidence queues its
  # re-triage and stamps the evaluation row's marker (HostFacts.changed!). Until the host's transitions clear it, the
  # tab's score says the host's own re-check waits and the "No known exploited exposure" badge is withheld, from the row
  # HostSummary already loads: the statements are the same with the marker and without. A marker older than the job's
  # retries says how long it has waited and where a failed job shows; it never drops on age.
  it "notes the host's own queued re-triage beside the tier and points and withholds No known exploited exposure, in the same statements" do
    note = -> { words(page.at_css("#score #score_retriage")) }
    kev_badge = -> { words(page.at_css("#progress #kev_badge")) }
    statements = -> { count_queries { get tab } }
    retriaged!
    findings!(host, "critical", rule: "I1", kev: true) # Ignorable now; a kernel change can move it out (rule I1)
    findings!(host, "high", rule: "N4")
    get tab
    expect(page.at_css("#score_retriage")).to be_nil
    expect(kev_badge.()).to eq("No known exploited exposure")
    quiet = statements.()
    # As on main before #364 (the marker is read from the evaluation row HostSummary loads). UB-OSV adds the refused records'
    # read to Advisories::Freshness.statuses, which the tier qualifier reuses (honesty rule 9), and fetches the held-back
    # refreshes in one statement instead of two.
    expect(quiet).to eq(47)

    allow(VulnerabilityMatchJob).to receive(:perform_later)
    HostVulnerabilityEvaluation.transaction { VulnerabilityTriage::HostFacts.changed!(host.id) }
    expect(VulnerabilityMatchJob).to have_received(:perform_later).with(having_attributes(arguments: [ { host_ids: [ host.id ] } ]))
    expect(statements.()).to eq(quiet)
    expect(note.()).to eq("Tier and points: this host's re-check after its kernel or listeners changed is queued, may read lower.")
    expect(kev_badge.()).to eq("Known exploited badge withheld: this host's findings wait for a re-triage after its kernel or listeners changed")
    expect(page.at_css("#kev_badge.withheld")).not_to be_nil
    expect(words(page.at_css("#host_summary"))).not_to include("re-check") # not on the tiles
    get "/"
    expect(words(page.at_css("tr#row_host_#{host.id}"))).not_to include("re-check") # nor on the fleet list

    # The job failed, was dropped, or waits behind a long queue: the marker stays, and the note says how long.
    travel HostVulnerabilityEvaluation::RETRIAGE_EXPECTED + 1.minute do
      get tab # the sign-in session's last_seen_at moves once after the clock jump, which is no statement of the page's
      expect(statements.()).to eq(quiet)
      expect(note.()).to eq("Tier and points: this host's re-check after its kernel or listeners changed has been queued for 16 minutes, " \
                            "may read lower until it runs (if its job failed, it is listed on Failed jobs ).")
      expect(page.at_css("#score_retriage a")["href"]).to eq("/jobs/failed")
      expect(kev_badge.()).to start_with("Known exploited badge withheld: this host's findings wait")
    end
    travel 100.minutes do # never dropped on age, only by the host's transitions (within the sign-in idle limit)
      get tab
      expect(note.()).to start_with("Tier and points: this host's re-check after its kernel or listeners changed has been queued for about 2 hours")
      expect(kev_badge.()).to start_with("Known exploited badge withheld:")
    end

    # A failed fleet-wide run comes first (only a retry ends it), then the host's new package report.
    run = EvaluationRun.create!(kind: "triage", scope: { "reason" => "kev" }, state: "failed", started_at: Time.current, finished_at: Time.current)
    get tab
    expect(note.()).to eq("Tier and points: re-check failed, may read lower until it is retried.")
    run.update!(state: "finished")
    reported = HostPackageSet.find_by!(host_id: host.id).package_set_id
    set = PackageSet.create!(content_hash: SecureRandom.bytes(32), chunk_ids: Array.new(64, 0), package_count: 0, last_used_at: Time.current)
    HostPackageSet.where(host_id: host.id).update_all(package_set_id: set.id) # a new report waits for its match job
    get tab
    expect(note.()).to eq("Tier and points: the latest package report is not evaluated yet, may read lower.")
    HostPackageSet.where(host_id: host.id).update_all(package_set_id: reported)

    HostVulnerabilityEvaluation.where(host_id: host.id).update_all(retriage_requested_at: nil) # what the host's transitions write
    expect(statements.()).to eq(quiet)
    expect(page.at_css("#score_retriage")).to be_nil
    expect(kev_badge.()).to eq("No known exploited exposure")
  end

  # Review of #352, S1: a new package report moves the host's set at once and queues its match job; until the job has
  # run, the summary still counts the old set, and the report reads as fresh. The badge is withheld meanwhile.
  it "withholds No known exploited exposure while the latest package report waits for its match job" do
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-97001", package: "glibc", fixed: "2.41-12"))
    import_kev(kev_file("CVE-2026-99999", "CVE-2026-97001"))
    reported = debian_host(name: "Build server", packages: [ [ "openssl", "3.5.0-1", "openssl" ] ])
    VulnerabilityMatcher.match!([ reported.id ])
    retriaged!
    tab = "/hosts/#{reported.id}/vulnerabilities"
    get tab
    expect(words(page.at_css("#kev_badge"))).to eq("No known exploited exposure")

    report_packages(reported, [ [ "openssl", "3.5.0-1", "openssl" ], [ "libc6", "2.41-11", "glibc" ] ]) # glibc's CVE is in KEV
    expect(VulnerabilityMatchJob).to have_received(:perform_later).at_least(:once) # queued, not run
    expect(HostPackageSet.find_by(host: reported).package_set_id).not_to eq(HostVulnerabilityEvaluation.find_by(host: reported).package_set_id)
    get tab
    expect(words(page.at_css("#kev_badge"))).to eq("Known exploited badge withheld: the latest package report is not evaluated yet")
    # Review of #362, S1: the score says so too, as it still counts the old set (no statement: the summary's rows).
    expect(words(page.at_css("#score_heading"))).to eq("Why 0 points: Minimal")
    expect(words(page.at_css("#score_retriage"))).to eq("Tier and points: the latest package report is not evaluated yet, may read lower.")

    VulnerabilityMatcher.match!([ reported.id ]) # the job runs: the KEV advisory is counted, and the tier says so
    get tab
    expect(HostComplianceSummary.find_by(host_id: reported.id)).to have_attributes(exposure_tier: 4, vuln_kev_advisories: 1)
    expect(page.at_css("#kev_badge")).to be_nil
    expect(words(page.at_css("#score_heading"))).to eq("Why 2 points: Known exploited") # an advisory of unknown severity, doubled
    expect(page.at_css("#score_retriage")).to be_nil
  end

  # Re-check of #352, N2: freshness first, so KEV's retriage never reads older than the summary's count.
  it "reads the signals' freshness before the host's summary" do
    calls = []
    allow(Signals::Freshness).to receive(:statuses).and_wrap_original { |m, *a, **k| calls << :statuses && m.call(*a, **k) }
    allow(HostSummary).to receive(:new).and_wrap_original { |m, *a, **k| calls << :summary && m.call(*a, **k) }
    get tab
    expect(calls.first(2)).to eq(%i[statuses summary])
  end

  it "names a stale or never-imported KEV source beside the tier, never a lower tier" do
    findings!(host, "high", rule: "F1", kev: true)
    SignalImport.where(signal: "kev").update_all(finished_at: Time.utc(2026, 11, 1, 9))
    get tab
    expect(words(page.at_css("#glance_exposure"))).to eq("Vulnerability exposure Known exploited 20 points · 1 known exploited · 0 need attention · not re-checked against KEV since 2026-11-01")
    expect(page.at_css("#score_tier").text.squish).to include("The tier and points are not re-checked against KEV since 2026-11-01: findings those sources would move to Needs attention or Fix available may be counted lower until they are.")
    get "/"
    expect(words(page.at_css("tr#row_host_#{host.id} td:nth-child(6)"))).to eq("Known exploited 20 points · 0 need attention not re-checked against KEV since 2026-11-01")
  end

  it "shows no tier, points, or score breakdown on a host that is not evaluated or not triaged yet" do
    findings!(host, "high") # no bucket yet
    get tab
    expect(words(page.at_css("#glance_exposure"))).to eq("Vulnerability exposure Not triaged yet The re-triage after an upgrade has not reached this host yet")
    expect(page.at_css("#score")).to be_nil
    expect(page.at_css("#run_badge")).to be_nil
    get "/"
    expect(page.css("tr#row_host_#{host.id} td").map { |td| words(td) }[5..6]).to eq([ "Not triaged yet", "Not counted yet" ])
  end

  it "lists the reboot the agent reports as required as a work item, with the packages that asked for it" do
    HostApplicability.create!(host:, reboot_required: true, reboot_packages: [ "libc6", "<b>dbus</b>" ], reboot_changed_at: Time.current)
    get tab
    expect(words(page.at_css("#work_reboot_flag"))).to start_with("Reboot : the host reports that one is required, for libc6 , <b>dbus</b> .")
    expect(page.at_css("#work_reboot_flag b")).to be_nil # escaped
    expect(words(page.at_css("#glance_work"))).to eq("Work remaining 1 work item a reboot · clears 0 findings 0 of 1 0 of 1 done in 30 days")
  end

  # #503: the agent sent null with a warning, so it could not tell. The words are a task result's (#501).
  describe "a host whose agent could not tell whether a reboot is required" do
    let(:reason) { "libc-at-boot.json was damaged; <b>a reboot clears this</b>" }
    let(:row) { "tr#row_host_#{host.id}" }
    let(:work_cell) { words(page.at_css("#{row} td:nth-child(7)")) }

    def inventory(warnings: [ { "field" => "reboot_required", "message" => reason } ], **fields)
      record_inventory(host, warnings:, reboot_required: nil, reboot_required_packages: nil, **fields)
    end

    it "says so with the agent's reason, and shows no count of 0, Nothing to install or progress" do
      VulnerabilityWorkEvent.create!(host:, kind: "reboot", subject: "6.12.57", findings_cleared: 3, occurred_at: 2.days.ago)
      inventory
      get "/hosts/#{host.id}"
      expect(words(page.at_css("dd#reboot_unknown"))).to eq("Not known #{reason}")
      expect(page.at_css("dd#reboot_unknown").previous_element.text).to eq("Reboot required")
      expect(page.at_css("#reboot_unknown b")).to be_nil # escaped
      expect(words(page.at_css("#glance_work"))).to eq("Work remaining Not known Reboot required: Not known")
      get tab
      expect(words(page.at_css("#work_heading"))).to eq("Work remaining: not known")
      expect(words(page.at_css("#reboot_unknown"))).to eq("Reboot required: Not known #{reason}")
      expect(page.at_css("#work").text).not_to include("Nothing to install")
      expect(words(page.at_css("#progress_withheld"))).to eq("Withheld: it is not known whether a reboot is required.")
      expect(page.at_css("#progress_meter")).to be_nil # it would read 1 of 1
      get "/"
      expect(work_cell).to eq("Not known Reboot required: Not known")
    end

    it "keeps what still needs attention beside it, with no other work" do
      findings!(host, "medium", rule: "N4")
      inventory
      get tab
      expect(words(page.at_css("#work_none"))).to eq("1 finding still needs attention (below).")
      expect(words(page.at_css("#glance_work"))).to eq("Work remaining Not known Reboot required: Not known · 1 finding needs attention, no fix yet")
      get "/"
      expect(work_cell).to eq("Not known Reboot required: Not known 1 finding needs attention, no fix yet")
    end

    it "says so beside the work that is known" do
      findings!(host, "high", rule: "F1", source: "openssl")
      inventory
      get tab
      expect(words(page.at_css("#work_heading"))).to eq("Work remaining: 1 work item")
      expect(words(page.at_css("#reboot_unknown"))).to eq("Reboot required: Not known #{reason}")
      expect(words(page.at_css("#progress_text"))).to eq("0 of 1 work item done. 1 is left.")
      expect(words(page.at_css("#glance_work"))).to eq("Work remaining 1 work item 1 upgrade · clears 1 finding · Reboot required: Not known 0 of 1 0 of 1 done in 30 days")
      get "/"
      expect(work_cell).to eq("1 work item 1 upgrade Reboot required: Not known")
    end

    it "says nothing of it when a reboot is work already: a newer kernel is installed" do
      findings!(host, "high", rule: "K1", source: "linux")
      inventory
      [ "/hosts/#{host.id}", tab, "/" ].each do |path|
        get path
        expect(words(page.at_css("main"))).not_to include("Reboot required"), path
      end
      expect(work_cell).to eq("1 work item a reboot")
    end

    it "leaves the host out of the fleet list's Nothing to install filter until its agent can tell" do
      listed = -> { get("/", params: { vulns: "nothing_to_install" }) && !page.at_css(row).nil? }
      inventory(warnings: [])
      expect(listed.call).to be(true)
      inventory
      expect(listed.call).to be(false)
      inventory(warnings: [])
      expect(listed.call).to be(true)
    end

    # An older agent sends neither the value nor a warning about it. A flag that is not set is null too, with no warning.
    it "leaves a host whose agent sent no warning as it was" do
      record_inventory(host, warnings: [ { "field" => "kernel_build", "message" => "timed out" } ])
      get "/hosts/#{host.id}"
      expect(words(page.at_css("main"))).not_to include("Reboot required")
      expect(words(page.at_css("#glance_work"))).to start_with("Work remaining 0 work items Nothing to install")
      get tab
      expect(words(page.at_css("#work"))).to include("Work remaining: 0 work items Nothing to install.").and include("Nothing to install, and nothing done in the last 30 days.")
      get "/"
      expect(work_cell).to start_with("Nothing to install")
    end

    it "keeps every page's statements" do
      paths = [ "/hosts/#{host.id}", tab, "/" ]
      inventory(warnings: [])
      statements = -> { paths.map { |path| count_queries { get path } } }
      statements.call # warm up
      known = statements.call
      inventory
      expect(statements.call.zip(known)).to all(satisfy { |now, before| now <= before })
    end
  end

  it "reads the fleet list sorted by exposure or work in a fixed number of statements" do
    sort = ->(name) { count_queries { get "/", params: { sort: name } } }
    3.times { |i| enrolled_host.first.tap { |h| package_set!(h) && vulns_evaluated!(h) && findings!(h, "high", rule: i.even? ? "N4" : "F1") } }
    get "/" # warm up
    few = %w[exposure work].map(&sort)
    20.times { enrolled_host.first.tap { |h| package_set!(h) && vulns_evaluated!(h) && findings!(h, "low", rule: "F1") } }
    expect(%w[exposure work].map(&sort)).to eq(few)
  end
end
