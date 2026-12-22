require "rails_helper"

# Ubuntu's triage in the dashboard (UB-TRIAGE-SOURCE, UB-S14; approved mockups docs/mockups/ubuntu/app-vulns.html,
# app-vuln-package.html, data-sources.html, data-sources-states.html, states.html and words.html): Ubuntu's status,
# priority and Pro note beside each Ubuntu finding, its chip, and its Data sources panel. An annotation: no state,
# severity or count changes because of it.
RSpec.describe "Ubuntu's triage in the dashboard", :signed_in, type: :request do
  include ActiveJob::TestHelper

  let(:ubuntu_os) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" } }
  # One source per Ubuntu status in UB-SPIKE's fixtures, each installed and named by a Ubuntu advisory with no fix.
  let(:packages) do
    [ [ "dokuwiki", "2025-05-14.b+dfsg-5", "dokuwiki" ], [ "libphp-adodb", "5.22.11-1", "libphp-adodb" ], [ "matanza", "0.13+ds2-2build1", "matanza" ],
      [ "node-postcss", "8.5.8+~cs9.3.30-1ubuntu0.1~esm1", "node-postcss" ], [ "ocsinventory-server", "2.8.1+dfsg1+~2.11.1-1build1", "ocsinventory-server" ],
      [ "tar", "1.35+dfsg-4", "tar" ], [ "libjava-xmlbuilder-java", "0.4-3build1", "java-xmlbuilder" ] ]
  end
  let(:advisories) do
    { "dokuwiki" => "CVE-2011-3727", "libphp-adodb" => "CVE-2011-3699", "matanza" => "CVE-2015-1283", "node-postcss" => "CVE-2023-44270",
      "ocsinventory-server" => "CVE-2014-4722", "tar" => "CVE-2026-5704", "java-xmlbuilder" => "CVE-2014-125087" }
  end
  let(:host) { debian_host(name: "Ubuntu box", os: ubuntu_os, packages:) }

  around do |example|
    saved = UbuntuTriage.config.url
    UbuntuTriage.config.url = "https://security-metadata.example.lan/vex/vex-all.tar.xz"
    example.run
  ensure
    UbuntuTriage.config.url = saved
  end

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
    host
    import_advisories(*advisories.map { |source, cve| osv_record(id: "UBUNTU-#{cve}", ecosystem: "Ubuntu:26.04:LTS", package: source, fixed: nil, upstream: [ cve ]) },
                      full: true, feed: "ubuntu")
    VulnerabilityMatcher.match!([ host.id ])
    VulnerabilityFinding.where(host:).update_all(bucket: nil, bucket_rule: nil, kev: nil) # drawn in the not-triaged list, as the Debian spec does
  end

  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  # [what a line says, the line under it] for each triage line under each package on the tab.
  def tab_lines
    page.css("#untriaged_list > tbody").each_with_object({}) do |body, lines|
      package = body.at_css("tr.pkg-group a").text.split(":").first
      lines[package] = body.css("tr.nested .triage").map { |node| [ node.dup.tap { |n| n.css(".why").each(&:remove) }.text.squish, node.at_css(".why")&.text&.squish ] }
    end
  end

  it "shows Ubuntu's status, priority, reason and Pro note beside each finding, and changes no count" do
    get "/hosts/#{host.id}/vulnerabilities"
    before = [ page.at_css("#state_filters").text.squish, VulnerabilityFinding.where(host:).pluck(:state, :bucket).sort_by(&:to_s) ]
    import_ubuntu_triage(vex_archive(vex_fixture_entries))
    get "/hosts/#{host.id}/vulnerabilities"
    expect(tab_lines).to eq(
      "dokuwiki" => [ [ "Ubuntu: needed · priority low", nil ] ],
      "libjava-xmlbuilder-java" => [ [ "Ubuntu: needs triage · priority medium", nil ] ],
      "libphp-adodb" => [ [ "Ubuntu: deferred", nil ] ],
      "matanza" => [ [ "Ubuntu: ignored, will not fix in resolute", "Ubuntu's reason: cmake 3.20.5 and forward uses expat 2.2.10+." ] ], # quoted by its q element
      # This host has no Ubuntu Pro: esm-apps' not-affected describes another build, so the honest line is "no entry"
      # (review of #460).
      "node-postcss" => [ [ "Ubuntu triage not available", "Ubuntu's triage has no entry for CVE-2023-44270 in resolute." ] ],
      "ocsinventory-server" => [ [ "Ubuntu: does not exist in resolute", nil ] ],
      "tar" => [ [ "Ubuntu: released in 1.35+dfsg-4ubuntu0.4", nil ] ]
    )
    expect(page.at_css("#triage_legend").text.squish).to start_with("Ubuntu: … lines are Ubuntu Security's own status for this host's release (resolute), from Canonical's VEX data.")
    expect([ page.at_css("#state_filters").text.squish, VulnerabilityFinding.where(host:).pluck(:state, :bucket).sort_by(&:to_s) ]).to eq(before)
    expect(page.text).not_to match(/Debian(: | triage|'s triage|'s tracker)/)

    # No status but a released fix of a pocket the host does not read is shown (review of #460): ignored and dne neither.
    %w[ignored dne].each do |status|
      TriageEntry.where(tracker: "ubuntu", package: "node-postcss").update_all(status:)
      get "/hosts/#{host.id}/vulnerabilities"
      expect(tab_lines["node-postcss"]).to eq([ [ "Ubuntu triage not available", "Ubuntu's triage has no entry for CVE-2023-44270 in resolute." ] ]), status
    end

    # The chip: deferred and ignored, read from the host's own pockets, counted and filtering as Debian's does. An ESM
    # pocket's row never counts on a host without Pro.
    TriageEntry.where(tracker: "ubuntu", package: "node-postcss").update_all(status: "ignored")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(page.at_css("#triage_filter"))).to eq("Ubuntu: fix deferred or not planned 2")

    # On a Pro host the esm-apps row is its own, and is named by its pocket (review of #460).
    VulnerabilityFinding.where(host:).update_all(last_ecosystem: "Ubuntu:26.04:LTS+pro")
    HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS+pro")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(tab_lines["node-postcss"]).to eq([ [ "Ubuntu: ignored, will not fix in esm-apps/resolute (Ubuntu Pro)", nil ] ])
    expect(words(page.at_css("#triage_filter"))).to eq("Ubuntu: fix deferred or not planned 3")
    TriageEntry.where(tracker: "ubuntu", package: "node-postcss").update_all(status: "needs_triage", priority: "medium")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(tab_lines["node-postcss"]).to eq([ [ "Ubuntu: needs triage in esm-apps/resolute (Ubuntu Pro) · priority medium", nil ] ])
    VulnerabilityFinding.where(host:).update_all(last_ecosystem: "Ubuntu:26.04:LTS")
    HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS")
    TriageEntry.where(tracker: "ubuntu", package: "node-postcss").update_all(status: "ignored", priority: nil)
    get "/hosts/#{host.id}/vulnerabilities", params: { triage: "deferred_or_ignored" }
    expect(tab_lines.keys).to eq(%w[libphp-adodb matanza])
    expect(page.at_css("#triage_filter a")["aria-current"]).to eq("true")
    expect(page.at_css("#finding_filters input[name=triage]")["value"]).to eq("deferred_or_ignored")
    get "/hosts/#{host.id}/vulnerabilities", params: { debian: "no_dsa" } # Debian's filter does nothing on a Ubuntu host
    expect(tab_lines.size).to eq(7)

    # A fixed number of statements: the lines are one query for the page and the chip one count, whatever the rows.
    fresh = count_queries { get "/hosts/#{host.id}/vulnerabilities" }
    TriageEntry.where(tracker: "ubuntu").where.not(package: "tar").delete_all
    expect(count_queries { get "/hosts/#{host.id}/vulnerabilities" }).to eq(fresh)
  end

  it "shows a fix in an ESM pocket with its Pro note and Ubuntu's CVE page on the package page" do
    pro = vex_document(vex_statement("CVE-2023-44270", "fixed", [ vex_purl("node-postcss", "8.5.8+~cs9.3.30-1ubuntu0.1~esm1", distro: "esm-apps/resolute") ]))
    import_ubuntu_triage(vex_archive(vex_fixture_entries.merge("vex/cve/2023/CVE-2023-44270.json" => pro)))
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "node-postcss" }
    line = page.at_css("#package_findings .triage")
    expect(line.dup.tap { |n| n.css(".why").each(&:remove) }.text.squish).to eq("Ubuntu: released for Ubuntu Pro (esm-apps) in 8.5.8+~cs9.3.30-1ubuntu0.1~esm1")
    expect(line.at_css(".why").text.squish).to eq("Fix needs Ubuntu Pro. Ubuntu's page for CVE-2023-44270") # the advisory is the CVE's own record
    # A Pro host lacking esm-apps needs that service, not Pro (review of #460); one reading the pocket needs nothing.
    { "Ubuntu:26.04:LTS+pro-infra" => "Fix needs esm-apps. Ubuntu's page for CVE-2023-44270", "Ubuntu:26.04:LTS+pro-apps" => "Ubuntu's page for CVE-2023-44270" }.each do |profile, why|
      VulnerabilityFinding.where(host:).update_all(last_ecosystem: profile)
      HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: profile)
      get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "node-postcss" }
      expect(page.at_css("#package_findings .triage .why").text.squish).to eq(why), profile
    end
    VulnerabilityFinding.where(host:).update_all(last_ecosystem: "Ubuntu:26.04:LTS")
    HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS")
    expect(line.at_css(".why a")["href"]).to eq("https://ubuntu.com/security/CVE-2023-44270")
    expect(UbuntuTriage.cve_url_for("CVE-2023-44270\"><script>")).to be_nil
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "matanza", state: "open", triage: "deferred_or_ignored" }
    expect(page.at_css("#package_filters").text.squish).to include("Ubuntu: fix deferred or not planned")
    expect(page.css("#package_findings tbody tr").size).to eq(1)
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "tar", state: "open", triage: "deferred_or_ignored" }
    expect(page.css("#package_findings .triage")).to be_empty # tar is released: the chip filters it out
    # Rows in two pockets (none in the real data yet): a host without Pro reads its own pocket's, never the ESM row, even
    # at an ~esm version (installed while it had Pro).
    TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "node-postcss", cve_id: "CVE-2023-44270", status: "needed", priority: "medium")
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "node-postcss" }
    expect(page.at_css("#package_findings .triage").text.squish).to start_with("Ubuntu: needed · priority medium")
    TriageEntry.where(tracker: "ubuntu", package: "dokuwiki").delete_all
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "dokuwiki" }
    expect(page.at_css("#package_findings .triage.na .why").text.squish).to eq("Ubuntu's triage has no entry for CVE-2011-3727 in resolute.")
  end

  it "draws Ubuntu's panel on Data sources with its counts, and each state the approved mockups draw" do
    get "/data-sources"
    expect(words(page.at_css("#ubuntu_triage_freshness"))).to start_with("Not imported yet, so not shown beside findings. resolute not imported yet. Ubuntu hosts are triaged without it: " \
                                                                         "the rules that need it (F2, I3, I4, N3 for ignored , L4) do not apply, which is more cautious")
    travel_to(Time.utc(2026, 12, 8, 9, 27)) do
      import_ubuntu_triage(vex_archive(vex_fixture_entries), last_modified: "Tue, 08 Dec 2026 06:58:36 GMT")
    end
    travel_to(Time.utc(2026, 12, 8, 12)) do
      get "/data-sources"
      expect(words(page.at_css("#ubuntu_triage_heading"))).to eq("Ubuntu Security (VEX) Triage only")
      row = page.at_css("#ubuntu_triage_releases tbody tr")
      expect(row.css("td").map { |td| td.dup.tap { |t| t.css("details p").each(&:remove) }.text.squish }[0..3])
        .to eq([ "resoluteUbuntu 26.04 LTS", "Fresh", "2026-12-08 09:27 UTC", "81 entriesStatuses" ])
      expect(row.at_css("details p").text.squish).to start_with("not affected ").and include("needed ", "released ", "deferred 1", "ignored 1", "does not exist ")
                                                                                .and end_with("3 are in esm-apps (Ubuntu Pro).")
      expect(page.at_css("#ubuntu_triage_counts").text.squish).to eq("Last import: 0 malformed; 1 statements about single binary packages skipped (they name no source package, " \
                                                                    "so they are not used); 0 held back. File date 2026-12-08 06:58 UTC.")
      expect(page.at_css("#ubuntu_triage_schedule").text.squish).to eq("From security-metadata.example.lan/vex/vex-all.tar.xz, every 6 hours, 15 minutes after Ubuntu's advisories; " \
                                                                      "Ubuntu's \"Refresh now\" refreshes it too. Ubuntu Security Notices data © Canonical Ltd., CC BY-SA 4.0.")
      expect(page.at_css("#ubuntu_triage_import_list td:nth-child(4)").text.squish).to start_with("esm-apps/resolute: 3 kept; resolute: 78 kept; 14 documents read")
      expect(page.at_css("#ubuntu_triage_freshness, #ubuntu_triage_not_available")).to be_nil
    end
    # Counts come from the import (review of #460), and a read past half the limit warns.
    import = TriageImport.where(tracker: "ubuntu").sole
    import.update!(counts: import.counts.merge("read_seconds" => 1_000))
    expect(TriageImport.where(tracker: "ubuntu").sole.counts["stored_statuses"]).to include("resolute" => a_hash_including("needed" => 21), "esm-apps/resolute" => a_hash_including("not_affected" => 2))
    TriageEntry.where(tracker: "ubuntu").delete_all # the panel reads the import's counts, not the rows
    get "/data-sources"
    expect(page.at_css("#ubuntu_triage_releases tbody tr td:nth-child(4)").text).to start_with("81 entries")
    expect(words(page.at_css("#ubuntu_triage_slow"))).to start_with("The last import took 17 minutes to read, more than half its 30-minute limit.")
    # A held-back import says why for each pocket held, a drop or a growth (second review of #460).
    TriageImport.create!(tracker: "ubuntu", origin: "feed", source: "x", state: "held_back", releases: [], started_at: Time.current, finished_at: Time.current,
                         counts: { "releases" => { "resolute" => { "stored" => 20, "in_file" => 5, "dropped" => 15, "cause" => "dropped", "outcome" => "held_back" },
                                                   "esm-infra/resolute" => { "stored" => 0, "in_file" => 999_600, "dropped" => 0, "cause" => "growth", "outcome" => "held_back" } } })
    get "/data-sources"
    expect(words(page.at_css("#ubuntu_triage_held"))).to start_with("The last refresh was held back. It would have grown esm-infra/resolute from 0 to 999,600 entries " \
                                                                   "and removed 75% of resolute's entries; the previous data is kept.")
    UbuntuTriage.config.url = nil
    get "/data-sources"
    expect(words(page.at_css("#ubuntu_triage_off"))).to start_with("Ubuntu's triage: turned off on this server. FLEET_UBUNTU_TRIAGE_URL is empty.")
  end

  # Stale and "not available" agree (review of #428): a stale Ubuntu import reads stale on the tab, Data sources and the
  # Risk page, with the Risk page's suffix.
  it "says a stale Ubuntu triage is out of date on the tab, Data sources and the Risk page alike" do
    import_ubuntu_triage(vex_archive(vex_fixture_entries))
    TriageImport.where(tracker: "ubuntu").update_all(finished_at: Time.utc(2026, 11, 2, 9))
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(page.at_css("#triage_stale"))).to start_with("Ubuntu's triage is out of date, so it is not shown.")
    expect(page.at_css("#triage_filter")).to be_nil # no chip from data that is out of date
    expect(page.text).not_to include("no triage source")
    expect(page.at_css(".triage.na .why").text.squish).to eq("Ubuntu's triage data is older than 48 hours (last imported 2026-11-02 09:00 UTC).")
    # The chip's filter, from a bookmark made while the data was current, is ignored while the chip is hidden (review of
    # #460): every open finding is listed, and the form does not carry the filter on.
    get "/hosts/#{host.id}/vulnerabilities", params: { triage: "deferred_or_ignored" }
    expect(page.css("#untriaged_list > tbody").size).to eq(7)
    expect(page.at_css("#finding_filters input[name=triage]")).to be_nil
    get "/data-sources"
    expect(words(page.at_css("#ubuntu_triage_freshness"))).to start_with("Out of date since 2026-11-02 09:00 UTC, so not shown beside findings. resolute last imported")
    expect(page.text).not_to include("Ubuntu's triage: not available")
    get "/risk"
    expect(words(page.at_css("#tier_qualifiers"))).to include("Ubuntu's triage data is out of date (resolute); Ubuntu 26.04 LTS hosts are scored with the last imported data")
  end
end
