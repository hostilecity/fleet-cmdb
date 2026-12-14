require "rails_helper"

# Triage freshness and words per distribution's tracker (UB-TRACKERS #402, FR-S.7, FR-2.5; ADR 0036 honesty rules 3 and
# 8, DEC-22; approved mockups docs/mockups/ubuntu/states.html, data-sources-states.html#s-tna, app-vulns.html,
# app-vuln-package.html). Every page and the operator API read the host's own tracker: a stale Debian tracker never
# marks a Ubuntu host, and the reverse; with no Ubuntu triage, Ubuntu hosts say it is not available and the tier says
# "not checked against Ubuntu's triage". A Ubuntu tracker row is written by hand (UB-TRIAGE-SOURCE writes them).
RSpec.describe "Triage per tracker", :signed_in, type: :request do
  include ActiveJob::TestHelper

  let(:ubuntu_os) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" } }
  let(:debian) { evaluated_host("Debian box", "vm-01.example.lan", nil, "Debian:13") }
  let(:ubuntu) { evaluated_host("Ubuntu box", "vm-02.example.lan", ubuntu_os, "Ubuntu:26.04:LTS") }

  def evaluated_host(name, hostname, os, ecosystem)
    host = enrolled_host(name:, hostname:).first
    record_inventory(host, **(os ? { os: } : {}))
    package_set!(host)
    vulns_evaluated!(host, ecosystem:)
    findings!(host, "medium", rule: "N4", source: "tar") # scored, with nothing to install and a run
    HostComplianceSummary.where(host_id: host.id).update_all(no_fixable_critical_since: 20.days.ago)
    host
  end

  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  def tab(host) = get("/hosts/#{host.id}/vulnerabilities")

  # The data caveats this issue moves: the advisory data's and the triage data's.
  def caveats(host) = HostComplianceRead.new(host).as_json.dig("vulnerabilities", "caveats").map { |caveat| caveat["code"] } & %w[advisory_data_stale tracker_data_stale]

  def fleet_cells(host) = (get("/") && page.css("tr#row_host_#{host.id} td").map { |td| words(td) }[5..6])

  def ubuntu_triage!(at: 1.hour.ago)
    TriageImport.create!(tracker: "ubuntu", origin: "file", source: "vex-all.tar.xz", state: "succeeded", releases: UbuntuTriage.pockets("resolute"), started_at: at, finished_at: at)
  end

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-99001", package: "nothing-installed"), full: true)
    at = 1.hour.ago
    AdvisoryImport.create!(origin: "file", source: "ubuntu.zip", full: true, state: "succeeded", ecosystems: %w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS],
                           started_at: at, finished_at: at)
    import_kev(kev_file("CVE-2026-99999"))
    import_epss(epss_file([ [ "CVE-2026-99998", "0.01", "0.5" ] ], date: Date.current.iso8601))
    import_triage(tracker_document("nothing-installed" => { "CVE-2026-99001" => { "trixie" => tracker_release } }))
    debian && ubuntu
  end

  # Option B of owner decision 2 (a server with no Ubuntu triage source): no longer this server's state since
  # UB-TRIAGE-SOURCE, so drawn with Ubuntu taken out of SOURCED.
  it "says Ubuntu's triage is not available on a Ubuntu host's tab and package page, and qualifies its tier, with no Debian chip" do
    stub_const("DebianTriage::Trackers::SOURCED", %w[debian])
    tab(ubuntu)
    # As the approved mockup draws it (states.html#no-triage, review of #428): no notice, the qualified tier and the legend.
    expect(page.css("#triage_stale, #triage_not_available, .notice").map { |n| n.text.squish }.grep(/triage/i)).to be_empty
    expect(words(page.at_css("#triage_freshness"))).to start_with("Ubuntu's triage: not available.")
    expect(page.at_css("#triage_freshness a")["href"]).to eq("/data-sources#ubuntu_triage") # Ubuntu's panel, not Debian's
    expect(words(page.at_css("#glance_exposure"))).to end_with("not checked against Ubuntu's triage")
    expect(words(page.at_css("#glance_work"))).to include("not checked against Ubuntu's triage")
    expect(words(page.at_css("#run_badge"))).to eq("Run withheld: Ubuntu's triage data is out of date or not imported")
    expect(page.at_css("#triage_filter")).to be_nil # Debian's chip is on Debian hosts only
    expect(page.at_css("#finding_filters input[name=q]")["placeholder"]).to eq("openssl or USN-1234-1")
    expect(page.at_css("#triage_legend").text.squish).to eq("Ubuntu's triage for resolute is not available on this server, so no Ubuntu line is shown beside findings. " \
                                                            "The rules that need it (F2, I3, I4, N3 for ignored, L4) do not apply, which is more cautious.")
    expect(page.at_css("#triage_legend q").text).to eq("ignored") # quoted by its q element
    line = page.at_css(".triage.na")
    expect([ line.children.first.text, words(line.at_css(".why")) ]).to eq([ "Ubuntu triage not available", "This server has no triage source for Ubuntu yet." ])
    # No Debian triage words on a Ubuntu host (the score and Ignorable notes are UB-TRIAGE-RULES', the freshness keys UB-DASH's).
    expect(page.text.squish).not_to match(/Debian(: | triage|'s triage|'s tracker| Security Tracker)/)
    get "/hosts/#{ubuntu.id}/vulnerabilities", params: { debian: "no_dsa" } # Debian's chip filter does not apply here
    expect(page.css(".triage.na").size).to eq(1)

    package = VulnerabilityFinding.where(host: ubuntu).pick(:package)
    report_packages(ubuntu, [ [ package, "1.0-1", "tar" ] ])
    get "/hosts/#{ubuntu.id}/vulnerabilities/package", params: { package: }
    facts = page.css("#installed_package dt").map { |dt| dt.text.squish }.zip(page.css("#installed_package dd").map { |dd| dd.text.squish }).to_h
    expect(facts).to include("Ubuntu triage for" => "resolute (Ubuntu 26.04). Ubuntu's triage is not available")
    expect(page.at_css("#package_findings .triage.na .why").text.squish).to eq("This server has no triage source for Ubuntu yet.")
    expect(page.css("#package_findings th").map { |th| th.text.squish }).to include("Ubuntu's triage (resolute)")
    # Opened from a link carrying Debian's chip filter (review of #428): the filter is dropped, so the page never names it
    # and its links never carry it on.
    get "/hosts/#{ubuntu.id}/vulnerabilities/package", params: { package:, state: "open", debian: "no_dsa" }
    expect(response).to have_http_status(:ok)
    filters = page.at_css("#package_filters").text.squish
    expect(filters).to include("open and reopened")
    expect(filters).not_to include("Debian")
    expect(page.css("a[href]").map { |a| a["href"] }.grep(/debian=/)).to be_empty

    tab(debian) # Debian's tab, words and chip as before
    expect(words(page.at_css("#triage_freshness"))).to start_with("Debian's triage for trixie:")
    expect(page.at_css("#triage_freshness a")["href"]).to eq("/data-sources#tracker")
    expect(words(page.at_css("#triage_filter"))).to eq("Debian: no security update planned 0")
    expect(page.at_css("#finding_filters input[name=q]")["placeholder"]).to eq("openssl or DSA-1234-1")
    expect(page.at_css("#triage_legend").text.squish).to start_with("Debian: … lines are the Debian security team's own note for this host's release (trixie), from the Debian Security Tracker.")
    expect(words(page.at_css("#glance_exposure"))).not_to include("checked against")
    expect(words(page.at_css("#run_badge"))).to eq("No fixable critical for 20 days")
  end

  it "keeps a stale Debian tracker off a Ubuntu host, and a stale Ubuntu one off a Debian host, on every page and the operator API" do
    # No Ubuntu triage: the Ubuntu host is qualified, withheld and flagged; the Debian host is not.
    expect(fleet_cells(ubuntu)).to eq([ "Low 8 points · 1 finding needs attention not checked against Ubuntu's triage",
                                        "Nothing to install 1 finding needs attention, no fix yet not checked against Ubuntu's triage" ])
    expect(fleet_cells(debian)).to eq([ "Low 8 points · 1 finding needs attention",
                                        "Nothing to install 1 finding needs attention, no fix yet No fixable critical for 20 days" ])
    expect([ caveats(debian), caveats(ubuntu) ]).to eq([ [], [ "tracker_data_stale" ] ])
    get "/risk"
    expect(words(page.at_css("#tier_qualifiers"))).to eq("Tiers and points: not checked against Ubuntu's triage (resolute). A tier is never shown lower for that.")
    expect(words(page.at_css("#runs_text"))).to include("1 host is withheld and not counted: a package report older than", "or out-of-date advisory or triage data.")

    # Ubuntu's triage imported, Debian's stale: only the Debian host is marked.
    ubuntu_triage!
    TriageImport.where(tracker: "debian").update_all(finished_at: Time.utc(2026, 11, 1, 9))
    expect(fleet_cells(ubuntu)).to eq([ "Low 8 points · 1 finding needs attention",
                                        "Nothing to install 1 finding needs attention, no fix yet No fixable critical for 20 days" ])
    expect(fleet_cells(debian)).to eq([ "Low 8 points · 1 finding needs attention not re-checked against Debian's tracker since 2026-11-01",
                                        "Nothing to install 1 finding needs attention, no fix yet not re-checked against Debian's tracker since 2026-11-01" ])
    expect([ caveats(debian), caveats(ubuntu) ]).to eq([ [ "tracker_data_stale" ], [] ])
    get "/risk"
    expect(words(page.at_css("#tier_qualifiers"))).to eq("Tiers and points: not re-checked against Debian's tracker since 2026-11-01 (trixie). A tier is never shown lower for that.")
    expect(words(page.at_css("#longest_run"))).to start_with("Longest run: Ubuntu box")
    tab(ubuntu)
    expect(words(page.at_css("#run_badge"))).to eq("No fixable critical for 20 days")
    expect(words(page.at_css("#triage_freshness"))).to start_with("Ubuntu's triage for resolute: about 1 hour ago.")
    expect(page.at_css("#triage_legend").text.squish).to start_with("Ubuntu: … lines are Ubuntu Security's own status for this host's release (resolute), from Canonical's VEX data.")
    expect(page.at_css(".triage.na").text.squish).to eq("Ubuntu triage not availableThis advisory names no CVE, so there is nothing to look up.") # a line of its own tracker
    tab(debian)
    expect(words(page.at_css("#run_badge"))).to eq("Run withheld: Debian's triage data is out of date or not imported")

    # The reverse: Debian's current, Ubuntu's stale.
    import_triage(tracker_document("nothing-installed" => { "CVE-2026-99001" => { "trixie" => tracker_release } }))
    TriageImport.where(tracker: "ubuntu").update_all(finished_at: Time.utc(2026, 11, 2, 9))
    expect(fleet_cells(debian)).to eq([ "Low 8 points · 1 finding needs attention",
                                        "Nothing to install 1 finding needs attention, no fix yet No fixable critical for 20 days" ])
    expect(fleet_cells(ubuntu)).to eq([ "Low 8 points · 1 finding needs attention Ubuntu's triage data is out of date",
                                        "Nothing to install 1 finding needs attention, no fix yet Ubuntu's triage data is out of date" ])
    expect([ caveats(debian), caveats(ubuntu) ]).to eq([ [], [ "tracker_data_stale" ] ])
    get "/risk"
    expect(words(page.at_css("#tier_qualifiers"))).to eq("Tiers and points: Ubuntu's triage data is out of date (resolute); Ubuntu 26.04 LTS hosts are scored with the last imported data. A tier is never shown lower for that.")
    expect(words(page.at_css("#longest_run"))).to start_with("Longest run: Debian box")
  end

  it "draws Ubuntu's triage panel on Data sources as not available once a host uses it, and none on a Debian-only server" do
    stub_const("DebianTriage::Trackers::SOURCED", %w[debian]) # option B, as above
    get "/data-sources"
    expect(words(page.at_css("#ubuntu_triage_heading"))).to eq("Ubuntu's triage")
    expect(words(page.at_css("#ubuntu_triage_not_available"))).to eq("Ubuntu's triage: not available. This server has no triage source for Ubuntu. Ubuntu hosts are triaged from the " \
                                                                     "advisory data alone, with \"no tracker entry\" everywhere: the rules that need a distribution's triage do not apply, which is more cautious.")
    expect(words(page.at_css("#tracker_heading"))).to eq("Debian Security Tracker Triage only")
    expect(page.css("#tracker_releases tbody tr").map { |tr| tr.at_css("td").text.squish }).to eq([ "trixieDebian 13, Debian:13" ])
    expect(words(page.at_css("#triage_freshness"))).to include("Debian's triage for trixie:", "Ubuntu's triage: not available.")
    with_ubuntu = count_queries { get "/data-sources" }

    ubuntu.retire!(actor: Audit::SYSTEM)
    # Ubuntu's "not available" panel costs no statement (review of #428): Debian's page is as before.
    expect(count_queries { get "/data-sources" }).to eq(with_ubuntu)
    expect(page.at_css("#ubuntu_triage")).to be_nil
    expect(page.at_css("#triage_freshness").text).not_to include("Ubuntu")
    ubuntu_triage! # stored Ubuntu data is shown even with no host using it
    get "/data-sources"
    expect(page.at_css("#ubuntu_triage_not_available")).not_to be_nil
    expect(page.at_css("#triage_freshness").text).not_to include("Ubuntu") # no active host uses it
  end

  it "names each triage import's tracker in the audit log, Debian's for entries recorded before trackers were named" do
    debian_entry = AuditEntry.where(action: Audit::Actions::ADVISORY_TRIAGE_IMPORTED).sole
    expect(debian_entry.changeset["tracker"]).to eq("debian")
    DebianTriage::Import.record_failure(reason: "the tracker answered HTTP 500", origin: "feed", source: "security-tracker.example.org/json")
    expect(AuditEntry.where(action: Audit::Actions::ADVISORY_TRIAGE_IMPORT_FAILED).sole.changeset["tracker"]).to eq("debian")
    Audit.record(actor: Audit::SYSTEM, action: Audit::Actions::ADVISORY_TRIAGE_IMPORTED, target: ubuntu_triage!, changes: { "tracker" => "ubuntu", "origin" => "file" })
    Audit.record(actor: Audit::SYSTEM, action: Audit::Actions::ADVISORY_TRIAGE_IMPORT_HELD_BACK, target: TriageImport.first, changes: { "origin" => "feed" })
    get "/audit"
    labels = page.css("table tbody tr td:nth-child(3)").map { |td| td.text.squish }
    expect(labels).to include("Ubuntu triage imported", "Debian triage imported", "Debian triage import failed", "Debian triage import held back (would drop too many entries)")
    expect(labels).not_to include("Ubuntu triage import failed")
    # The filter's labels name no distribution (UB-TRIAGE-SOURCE, review of #428).
    options = page.css("select[name=action] option").map(&:text)
    expect(options).to include("Distribution triage imported", "Distribution triage import failed", "Distribution triage import held back (would drop too many entries)")
    expect(options.grep(/Debian triage/)).to be_empty
  end
end
