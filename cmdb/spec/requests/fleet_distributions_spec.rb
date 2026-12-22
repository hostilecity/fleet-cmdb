require "rails_helper"

# Distributions in the fleet views (UB-DASH #392, ADR 0036 decision 3, owner 2026-12-07: "I want a unified view
# regardless of the distro"; approved mockups docs/mockups/ubuntu/fleet.html, compliance.html, risk.html, states.html,
# words.html, approved 2026-12-08). One fleet: each host's distribution shown, filterable on the fleet list and
# Compliance, and totalled per distribution on Compliance and Risk, from the summaries' indexed copy (ADR 0026, NFR-3).
RSpec.describe "Distributions in the fleet views", :signed_in, type: :request do
  let(:ubuntu_os) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" } }
  let(:off_profile_os) { { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" } }

  def words(node) = node.text.squish
  def cell_words(node) = node.xpath(".//text()").map(&:text).map(&:strip).reject(&:empty?)
  def query(link) = Rack::Utils.parse_query(URI(link["href"]).query)
  def fleet_names = page.css("tbody tr td:first-child > a:first-child").map(&:text)
  def fleet_cells(host) = page.css("tr#row_host_#{host.id} td").map { |td| cell_words(td) }

  # The SQL statements a block sends.
  def capture_sql
    statements = []
    callback = ->(*, payload) { statements << payload[:sql] unless payload[:name] == "SCHEMA" }
    ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { yield }
    statements
  end

  let!(:rules) { compliance_rules(1).values.flatten }

  def reporting_host(name, os: nil, ecosystem: "Debian:13", evaluated: true, cis: "pass")
    host = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan").first
    record_heartbeat(host)
    os ? record_inventory(host, os:) : record_inventory(host)
    host_config!(host)
    cis_results!(host, rules.index_with { cis })
    package_set!(host)
    evaluated ? vulns_evaluated!(host, ecosystem:) : vulns_evaluated!(host, state: "not_evaluated", reason: "unmapped_distribution", ecosystem: nil)
    host
  end

  let!(:debian) { reporting_host("Media server").tap { |h| findings!(h, "high", rule: "F1") && findings!(h, "low", rule: "L5") } }
  # A Pro host is matched on a +pro profile (UB-PRO) but is a host of its release everywhere here (owner, 2026-12-12).
  let!(:ubuntu) { reporting_host("Reports", os: ubuntu_os, ecosystem: "Ubuntu:26.04:LTS+pro").tap { |h| findings!(h, "medium", rule: "N4") } }
  # Upgraded in place to a release outside the profile (owner decision 16): not evaluated, its findings kept.
  let!(:sandbox) { reporting_host("Sandbox", os: off_profile_os, evaluated: false, cis: "not_applicable").tap { |h| findings!(h, "high", "low", "low", rule: "L5") } }
  let!(:fresh) { enrolled_host(name: "New VM", hostname: "new-vm.example.lan").first }
  let!(:pending) { create(:host, name: "Lab sandbox") }

  describe "the fleet list" do
    it "shows each host's distribution by the fleet profile's name, a Pro host under its release" do
      get "/"
      expect(page.css("thead th").map { |th| words(th) }).to eq([ "Name", "Status", "Last seen", "Distribution", "CIS pass rate", "Exposure", "Work", "Agent" ])
      expect(fleet_cells(debian)[3]).to eq([ "Debian 13", "Baseline not known" ]) # no config report (UB-DEVIATIONS)
      expect(fleet_cells(ubuntu)[3]).to eq([ "Ubuntu 26.04 LTS", "Baseline not known" ])
      expect(page.at_css("tr#row_host_#{ubuntu.id}").text).not_to include("Pro")
      expect(fleet_cells(fresh)[3]).to eq([ "Not reported", "Baseline not known" ])
      expect(page.at_css("tr#row_host_#{pending.id} td:nth-child(4) .unavailable").text).to eq("Not reported")
    end

    it "says a host outside the fleet profile is not evaluated, with its release, its kept findings and no tier" do
      get "/"
      cells = fleet_cells(sandbox)
      expect(cells[3]).to eq([ "Ubuntu 26.10: not in the fleet profile" ])
      expect(page.at_css("tr#row_host_#{sandbox.id} td:nth-child(4) .dist.off")).to be_present
      expect(cells[4]).to eq([ "Not evaluated", "No rule applies to Ubuntu 26.10" ])
      expect(cells[5]).to eq([ "Not evaluated", ": not in the fleet profile", "Ubuntu 26.10: not in the fleet profile", "3 findings kept", "from its last evaluation,", "not re-checked" ])
      expect(page.at_css("tr#row_host_#{sandbox.id} td:nth-child(6) .tier")).to be_nil
      expect(cells[6]).to eq([ "Not known", "not in the", "fleet profile" ])
      expect(HostComplianceSummary.find(sandbox.id)).to have_attributes(exposure_tier: nil, exposure_points: nil, work_items: nil, vuln_open: 3)
    end

    it "keeps the other reasons as before for a host outside the profile with no config report, and no kept findings line without findings" do
      HostConfig.where(host: sandbox).delete_all
      VulnerabilityFinding.where(host: sandbox).delete_all
      get "/"
      cells = fleet_cells(sandbox)
      expect(cells[4]).to eq([ "Not evaluated", ": no config report yet" ])
      expect(cells[5]).to eq([ "Not evaluated", ": not in the fleet profile", "Ubuntu 26.10: not in the fleet profile" ])
    end

    it "filters by distribution from the select, the hosts outside the profile and those not reported included" do
      get "/"
      select = page.at_css("#distribution_filter select[name=distribution]")
      expect(select.css("option").map { |o| [ o.text, o["value"] ] }).to eq([ [ "All distributions", "" ], [ "Debian 13", "debian-13" ], [ "Ubuntu 26.04 LTS", "ubuntu-26.04" ],
                                                                             [ "Not in the fleet profile", "not_in_profile" ], [ "Not reported", "not_reported" ] ])
      expect(page.css("form.filters label").map { |l| l.children.first.text.strip }.first(4)).to eq([ "Search name or hostname", "Tag", "Status", "Distribution" ])
      { "debian-13" => [ "Media server" ], "ubuntu-26.04" => [ "Reports" ], "not_in_profile" => [ "Sandbox" ], "not_reported" => [ "Lab sandbox", "New VM" ] }.each do |value, names|
        get "/", params: { distribution: value }
        expect(fleet_names).to eq(names), value
        expect(page.at_css("#distribution_filter option[selected]")["value"]).to eq(value)
      end
      get "/", params: { distribution: "Debian:13" } # not a value: the whole fleet
      expect(fleet_names.size).to eq(5)
      # The tiles and the compliance panel keep counting every host, with or without the filter.
      get "/", params: { distribution: "ubuntu-26.04" }
      expect(page.css("#fleet_counts .count").map(&:text)).to eq(%w[3 0 0 1 1 0])
      expect(words(page.at_css("#compliance_summary"))).to include("on 2 of 4 hosts evaluated")
      stub_const("FleetList::PER_PAGE", 1)
      get "/", params: { distribution: "not_reported" }
      expect(words(page.at_css("#fleet_pager"))).to eq("Previous 1 host shown of 2 matching Next")
      get page.at_css("#fleet_pager a[rel=next]")["href"]
      expect(fleet_names).to eq([ "New VM" ])
    end

    it "keeps the filter in sort and page links, and names it when no host matches" do
      get "/", params: { distribution: "ubuntu-26.04", tag: "none" }
      expect(words(page.at_css(".sheet.empty strong"))).to eq(%(No hosts match tag "none" with distribution "Ubuntu 26.04 LTS".))
      get "/", params: { distribution: "ubuntu-26.04" }
      expect(query(page.at_css("thead th a[href*='sort=distribution']"))).to eq("distribution" => "ubuntu-26.04", "sort" => "distribution", "dir" => "asc")
      Host.where(id: ubuntu.id).update_all(enrollment_state: "retired")
      get "/", params: { distribution: "ubuntu-26.04" }
      expect(words(page.at_css(".sheet.empty strong"))).to eq(%(No hosts match distribution "Ubuntu 26.04 LTS".))
    end

    it "sorts by the distribution's display name, then host name, in either direction (approved mockup fleet.html)" do
      get "/", params: { sort: "distribution" }
      # Debian 13, Not reported, Ubuntu 26.04 LTS, Ubuntu 26.10: not in the fleet profile.
      expect(fleet_names).to eq([ "Media server", "Lab sandbox", "New VM", "Reports", "Sandbox" ])
      expect(page.at_css("thead th[aria-sort=ascending]").text).to eq("Distribution")
      get "/", params: { sort: "distribution", dir: "desc" }
      expect(fleet_names).to eq([ "Sandbox", "Reports", "Lab sandbox", "New VM", "Media server" ])
    end

    it "says in the compliance panel how many findings the hosts outside the profile add, kept and not re-checked" do
      get "/"
      line = page.at_css("#fleet_buckets #off_profile_kept")
      expect(words(line)).to eq("1 host not in the fleet profile adds 3 findings kept from before its upgrade, not re-checked.")
      expect(line.at_css("a")["href"]).to eq("/?distribution=not_in_profile")
      second = reporting_host("Lab old", os: { "id" => "debian", "version_id" => "14", "pretty_name" => "Debian 14" }, evaluated: false)
      findings!(second, "low", rule: "L5")
      get "/"
      expect(words(page.at_css("#off_profile_kept"))).to eq("2 hosts not in the fleet profile add 4 findings kept from before their upgrades, not re-checked.")
      VulnerabilityFinding.where(host: [ sandbox, second ]).delete_all
      get "/"
      expect(page.at_css("#off_profile_kept")).to be_nil
    end

    it "names each distribution's advisory data on the freshness line, and only the stale one in the notice" do
      AdvisoryImport.create!(origin: "feed", source: "feeds.example.lan/osv/all.zip", full: true, state: "succeeded", ecosystems: %w[Debian:13 Ubuntu:26.04:LTS],
                             started_at: 3.hours.ago, finished_at: 3.hours.ago, counts: {})
      get "/"
      expect(words(page.at_css("#advisory_freshness"))).to start_with("Advisory data last updated: Debian 13 about 3 hours ago, Ubuntu 26.04 LTS about 3 hours ago.")
      AdvisoryImport.create!(origin: "feed", source: "feeds.example.lan/osv/all.zip", full: true, state: "succeeded", ecosystems: %w[Debian:13],
                             started_at: 1.hour.ago, finished_at: 1.hour.ago, counts: {})
      AdvisoryImport.where("finished_at < ?", 2.hours.ago).update_all(finished_at: 3.days.ago)
      get "/"
      notice = page.at_css("#advisory_freshness")
      expect(words(notice)).to include("Ubuntu 26.04 LTS advisory data was last updated 3 days ago", "so findings on Ubuntu hosts may be missing.")
      expect(words(notice)).not_to include("Debian")
      # The fresh distribution stays named under the notice (states.html#fleet-stale, review of #437).
      expect(words(page.at_css("#advisory_fresh"))).to eq("Advisory data last updated: Debian 13 about 1 hour ago.")
    end

    it "reads the same number of statements with the distribution filter on or off, whatever the fleet size" do
      get "/"
      few = FleetDistributions.values.keys.map { |value| count_queries { get "/", params: { distribution: value } } }
      6.times { |i| reporting_host("More #{i}", os: [ ubuntu_os, off_profile_os, nil ][i % 3], evaluated: i % 3 != 1) }
      3.times { |i| create(:host, name: "Waiting #{i}") }
      expect(FleetDistributions.values.keys.map { |value| count_queries { get "/", params: { distribution: value } } }).to eq(few)
      sql = capture_sql { get "/", params: { distribution: "not_in_profile" } }.join("\n")
      expect(sql).to include("summaries.distribution = 'other'")
      expect(sql).not_to match(/host_inventories/)
    end

    # Review of #437 (should-fix 4): "of N" for the distribution alone comes from the status strip's grouped count; with a
    # filter on the summaries too, it counts the summaries alone; with one on hosts' own columns, the list's scope.
    it "takes the filtered total from the grouped count, or counts the summaries without hosts where that is enough" do
      # The list's "of N" (the "Likely terminated" note's count is the page's own, filter or not).
      counts = ->(params) { capture_sql { get "/", params: }.grep(/\ASELECT COUNT\(\*\) FROM (host_compliance_summaries summaries|"hosts")/).reject { |sql| sql.include?("offline_last_seen_at <") } }
      expect(counts.call(distribution: "debian-13")).to be_empty # the strip's grouped count answers it
      expect(page.css("#fleet_counts .count").map(&:text)).to eq(%w[3 0 0 1 1 0]) # the strip itself is unchanged
      expect(page.css("tbody tr").size).to eq(1)
      strip = ->(params) { capture_sql { get "/", params: }.grep(/GROUP BY "host_compliance_summaries"."status_rank"/).sole }
      expect(strip.call(distribution: "debian-13")).to include('"host_compliance_summaries"."distribution"')
      expect(strip.call({})).not_to include("distribution") # by status alone, an index-only scan, when no filter needs it
      stub_const("FleetList::PER_PAGE", 1)
      get "/", params: { distribution: "not_reported" }
      expect(words(page.at_css("#fleet_pager"))).to eq("Previous 1 host shown of 2 matching Next")
      summaries_only = counts.call(distribution: "not_reported", status: "pending")
      expect(summaries_only.size).to eq(1)
      expect(summaries_only.first).to include("FROM host_compliance_summaries summaries").and(not_include('"hosts"'))
      expect(fleet_names).to eq([ "Lab sandbox" ])
      with_hosts = counts.call(distribution: "not_reported", q: "lab")
      expect(with_hosts.sole).to include('FROM "hosts"')
      expect(fleet_names).to eq([ "Lab sandbox" ])
    end
  end

  describe "the Compliance page" do
    it "shows the distribution under each host's name, and says why a host outside the profile has no result" do
      get "/compliance", params: { sort: "name" }
      lines = page.css("#compliance_table tbody th[scope=row]").to_h { |th| [ th.at_css("a").text, th.at_css(".dist")&.then { |d| [ d.text, d["class"] ] } ] }
      expect(lines).to eq("Media server" => [ "Debian 13", "dist" ], "New VM" => [ "Not reported", "dist unavailable" ],
                          "Reports" => [ "Ubuntu 26.04 LTS", "dist" ], "Sandbox" => [ "Ubuntu 26.10: not in the fleet profile", "dist off" ])
      reason = page.at_css("tr#compliance_host_#{sandbox.id} td .reason-line")
      expect(words(reason)).to eq("No rule applies to Ubuntu 26.10: it is not in the fleet profile. This is not zero failures.")
    end

    it "says how many hosts of each distribution the totals count, from one grouped sum" do
      get "/compliance"
      expect(words(page.at_css("#cis_counted"))).to eq("2 of 4 hosts evaluated: 1 Debian 13, 1 Ubuntu 26.04 LTS. Not evaluated hosts are not counted (1 not in the fleet profile).")
      expect(words(page.at_css("#fleet_pass_rate"))).to end_with("Each host is counted against the rules for its own distribution.")
      cis_results!(fresh, rules.index_with { "fail" })
      get "/compliance"
      expect(words(page.at_css("#cis_counted"))).to eq("3 of 4 hosts evaluated: 1 Debian 13, 1 Ubuntu 26.04 LTS, 1 not reported. Not evaluated hosts are not counted (1 not in the fleet profile).")
      CisResult.where(host: sandbox).update_all(result: "pass")
      get "/compliance"
      expect(words(page.at_css("#cis_counted"))).to eq("4 of 4 hosts evaluated: 1 Debian 13, 1 Ubuntu 26.04 LTS, 1 not in the fleet profile, 1 not reported.")
      expect(capture_sql { FleetCompliance.cis_totals }.size).to eq(1)
    end

    it "counts a filtered list over the summaries alone unless it searches hosts' own columns" do
      sql = capture_sql { get "/compliance", params: { distribution: "debian-13", status: "clean" } }.grep(/\ASELECT COUNT\(\*\) FROM (host_compliance_summaries summaries|"hosts")/)
      expect(sql.sole).to include("FROM host_compliance_summaries summaries").and(not_include('"hosts"'))
      expect(page.css("#compliance_table tbody th[scope=row] > a").map(&:text)).to eq([ "Media server" ])
      sql = capture_sql { get "/compliance", params: { distribution: "debian-13", q: "media" } }.grep(/\ASELECT COUNT\(\*\) FROM (host_compliance_summaries summaries|"hosts")/)
      expect(sql.sole).to include('FROM "hosts"')
    end

    it "filters by every value with the same statements, and Data sources' links set the filter" do
      get "/compliance"
      plain = count_queries { get "/compliance" }
      counts = FleetDistributions.values.keys.map { |value| count_queries { get "/compliance", params: { distribution: value } } }
      expect(counts.uniq).to eq([ plain ]) # the filtered "of N" comes from the grouped sum the page reads anyway
      get "/compliance", params: { distribution: "ubuntu-26.04" }
      expect(page.css("#compliance_table tbody th[scope=row] > a").map(&:text)).to eq([ "Reports" ])
      reporting_host("Second Ubuntu", os: ubuntu_os)
      stub_const("FleetCompliance::PER_PAGE", 1)
      get "/compliance", params: { distribution: "ubuntu-26.04" }
      expect(words(page.at_css("#compliance_pager"))).to include("1 host shown of 2 matching") # from the grouped totals
      get "/data-sources"
      expect(page.css("#ecosystems tbody td:nth-child(5) a").map { |a| [ a.text, a["href"] ] }).to include([ "1 host", "/compliance?distribution=debian-13" ])
    end
  end

  describe "the host Overview" do
    # O18 (approved mockup ubuntu/edge-overview.html, review of #437).
    it "has a Distribution row beside Operating system: the profile's name and whether the host is in it" do
      { ubuntu => "Ubuntu 26.04 LTS in the fleet profile", sandbox => "Ubuntu 26.10 not in the fleet profile", debian => "Debian 13 in the fleet profile" }.each do |host, text|
        get "/hosts/#{host.id}"
        expect(page.css("dl.facts dt").map(&:text)).to include("Operating system", "Distribution")
        expect(words(page.at_css("#inventory_distribution"))).to eq(text)
      end
      record_inventory(fresh, os: { "pretty_name" => "Something" })
      get "/hosts/#{fresh.id}"
      expect(words(page.at_css("#inventory_distribution .unavailable"))).to eq("Not reported")
    end
  end

  # Verification review of #437 (should-fix 2): the host's own pages say why it is not evaluated from the inventory's
  # commit on, in the approved mockup's words (ubuntu/states.html#off-profile), not "Not triaged yet" until its next
  # match; with no statement more than before.
  describe "a host whose release leaves the fleet profile" do
    let(:reason) { "Ubuntu 26.10 is not in the fleet profile (Debian 13 and Ubuntu 26.04 LTS on x86_64), so no advisory data is matched for it." }

    it "says so on the Overview's and the Vulnerabilities tab's tiles and in the tab's notice, before its next match" do
      paths = %W[/hosts/#{debian.id} /hosts/#{debian.id}/vulnerabilities]
      get paths.first
      expect(words(page.at_css("#glance_exposure"))).not_to include("Not evaluated")
      record_inventory(debian, os: off_profile_os)
      expect(HostVulnerabilityEvaluation.find_by!(host: debian).state).to eq("evaluated") # matching has not run
      statements = paths.map { |path| capture_sql { get path }.size }
      paths.each do |path|
        get path
        expect(cell_words(page.at_css("#glance_exposure"))).to include("Not evaluated", reason)
        expect(cell_words(page.at_css("#glance_work"))).to include("Not known", reason)
        expect(page.at_css("#host_summary").text).not_to include("Not triaged yet", "Not counted yet", "re-triage")
      end
      expect(words(page.at_css("#not_evaluated"))).to start_with("Not evaluated. #{reason} This is not \"no findings\". Inventory, package and config reports go on as before. " \
                                                                 "The 2 findings below are kept from its last evaluation as Debian 13 (#{HostVulnerabilityEvaluation.find_by!(host: debian).evaluated_at.utc.strftime('%Y-%m-%d %H:%M UTC')}) and are not re-checked")
      expect(page.at_css("#score")).to be_nil
      # After the match, the same words: the tab no longer depends on which of the two said it first.
      HostVulnerabilityEvaluation.where(host_id: debian.id).update_all(state: "not_evaluated", reason: "unmapped_distribution", detail: "ubuntu 26.10 is not in the fleet profile (DEC-01).")
      expect(paths.map { |path| capture_sql { get path }.size }).to eq(statements) # the same statements as once matching says so
      expect(words(page.at_css("#not_evaluated"))).to start_with("Not evaluated. #{reason}")
      expect(cell_words(page.at_css("#glance_exposure"))).to include(reason)
    end
  end

  # #447 (approved mockups ubuntu/fleet.html, risk.html, states.html#off-profile): a host not evaluated now keeps the time
  # and profile of the evaluation its findings are from, through matching's own writes.
  describe "the date of kept findings" do
    let(:evaluated_on) { Time.utc(2026, 11, 30, 6, 10) }

    # Matched on 2026-11-30 as os, then upgraded in place to a release outside the profile and matched again, twice.
    def upgraded_host(name, os: ubuntu_os, at: evaluated_on)
      host = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan").first
      record_heartbeat(host)
      record_inventory(host, os:)
      report_packages(host, [ [ "openssl", "3.5.0-1", "openssl" ] ])
      VulnerabilityMatcher.match!([ host.id ], now: at)
      record_inventory(host, os: off_profile_os)
      [ 1.day, 2.days ].each { |later| VulnerabilityMatcher.match!([ host.id ], now: at + later) }
      host
    end

    def risk_row = words(page.css("#by_distribution tbody tr").find { |tr| tr.text.include?("Not in the fleet profile") }.at_css(".reason-line"))

    before do
      allow(VulnerabilityMatchJob).to receive(:perform_later)
      import_advisories(osv_record(id: "UBUNTU-CVE-2026-94471", ecosystem: "Ubuntu:26.04:LTS", package: "openssl", fixed: "3.5.1-1"),
                        osv_record(id: "DEBIAN-CVE-2026-94472", package: "openssl", fixed: "3.5.1-1"))
    end

    it "shows it on the fleet list, the Risk page and the host's tab, and clears it once the host is evaluated again" do
      VulnerabilityFinding.where(host: sandbox).delete_all # its date was never stored (below)
      host = upgraded_host("Upgraded")
      expect(HostVulnerabilityEvaluation.find_by!(host:)).to have_attributes(state: "not_evaluated", evaluated_at: evaluated_on + 2.days, kept_from: [ evaluated_on, "Ubuntu:26.04:LTS" ])
      get "/"
      expect(fleet_cells(host)[5].last(3)).to eq([ "1 finding kept", "from 2026-11-30,", "not re-checked" ])
      get "/risk"
      expect(risk_row).to eq("Releases outside the fleet profile. Findings kept from each host's last evaluation as Ubuntu 26.04 LTS (2026-11-30), not re-checked")
      get "/hosts/#{host.id}/vulnerabilities"
      expect(words(page.at_css("#not_evaluated"))).to include("The 1 finding below is kept from its last evaluation as Ubuntu 26.04 LTS (2026-11-30 06:10 UTC) and is not re-checked")
      expect(page.css("#bucket_strip .what").map { |n| words(n) }.uniq).to eq([ "as of 2026-11-30, not re-checked" ])
      expect(page.css("#bucket_strip .act").map { |n| words(n) }).to eq([ "Check by hand", "None then", "Watch", "Nothing to do" ])

      # The next release that is in the profile: evaluated, and nothing is kept from before.
      record_inventory(host, os: ubuntu_os)
      VulnerabilityMatcher.match!([ host.id ], now: evaluated_on + 3.days)
      expect(HostVulnerabilityEvaluation.find_by!(host:)).to have_attributes(state: "evaluated", kept_from_at: nil, kept_from_ecosystem: nil)
      get "/hosts/#{host.id}/vulnerabilities"
      expect(page.at_css("#bucket_strip").text).not_to include("re-checked", "Check by hand")
    end

    it "gives the first and last day of several hosts, no release when they differ, and says how many have no date" do
      upgraded_host("Upgraded")
      upgraded_host("Upgraded too", os: { "id" => "debian", "version_id" => "13", "pretty_name" => "Debian GNU/Linux 13 (trixie)" }, at: evaluated_on + 2.days)
      get "/risk" # sandbox was not evaluated before the date was stored
      expect(risk_row).to eq("Releases outside the fleet profile. Findings kept from each host's last evaluation (2026-11-30 to 2026-12-02; no date for 1 host), not re-checked")
    end

    it "gives no date for a host never evaluated, or that stopped being evaluated before the date was stored" do
      get "/"
      expect(fleet_cells(sandbox)[5].last(3)).to eq([ "3 findings kept", "from its last evaluation,", "not re-checked" ])
      get "/hosts/#{sandbox.id}/vulnerabilities"
      expect(words(page.at_css("#not_evaluated"))).to include("kept from its last evaluation and are not re-checked")
      expect(page.css("#bucket_strip .what").map { |n| words(n) }.uniq).to eq([ "from its last evaluation, not re-checked" ])
      never = enrolled_host(name: "Never", hostname: "never.example.lan").first
      2.times { VulnerabilityMatcher.match!([ never.id ]) }
      expect(HostVulnerabilityEvaluation.find_by!(host: never).kept_from).to eq([ nil, nil ])
    end

    it "keeps it through a re-enrollment: its start, a match while pending, a new distribution's inventory, and a second one" do
      host = enrolled_host(name: "Rebuilt", hostname: "rebuilt.example.lan").first
      record_inventory(host, os: ubuntu_os)
      report_packages(host, [ [ "openssl", "3.5.0-1", "openssl" ] ])
      VulnerabilityMatcher.match!([ host.id ], now: evaluated_on)
      kept = -> { HostVulnerabilityEvaluation.find_by!(host:).then { |row| [ row.state, row.reason, *row.kept_from ] } }
      from = [ "not_evaluated", "reenrolled", evaluated_on, "Ubuntu:26.04:LTS" ]

      token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
      expect(kept.call).to eq(from)
      VulnerabilityMatcher.match!([ host.id ], now: evaluated_on + 1.day)
      expect(kept.call).to eq(from)
      Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
      record_inventory(host.reload, os: { "id" => "debian", "version_id" => "13", "pretty_name" => "Debian GNU/Linux 13 (trixie)" })
      VulnerabilityMatcher.match!([ host.id ], now: evaluated_on + 2.days)
      expect(kept.call).to eq(from)
      Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
      expect(kept.call).to eq(from)
      get "/hosts/#{host.id}/vulnerabilities"
      expect(words(page.at_css("#not_evaluated"))).to include("They were last checked as Ubuntu 26.04 LTS (2026-11-30 06:10 UTC).")
      expect(page.css("#bucket_strip .what").map { |n| words(n) }.uniq).to eq([ "as of 2026-11-30, not re-checked" ])
    end

    it "gives the day in UTC, as every time here" do
      host = upgraded_host("Late", at: Time.utc(2026, 11, 30, 23, 30))
      late, early = [ "Pacific/Auckland", "America/Los_Angeles" ].map { |zone| Time.use_zone(zone) { get("/") && fleet_cells(host)[5][-2] } }
      expect([ late, early ]).to eq([ "from 2026-11-30," ] * 2)
      expect(ExposureHelper.instance_method(:kept_date).bind_call(Object.new, Time.utc(2026, 11, 30, 23, 30).in_time_zone("Pacific/Auckland"))).to eq("2026-11-30")
      expect(ExposureHelper.instance_method(:kept_date).bind_call(Object.new, Time.utc(2026, 11, 30, 0, 30).in_time_zone("America/Los_Angeles"))).to eq("2026-11-30")
    end

    it "names it for a host not evaluated for another reason" do
      host = upgraded_host("Unread")
      record_inventory(host, os: ubuntu_os)
      VulnerabilityMatcher.match!([ host.id ], now: evaluated_on + 3.days)
      report_packages(host, [], manager: "unreadable", unsupported_reason: "dpkg: status database area is locked")
      VulnerabilityMatcher.match!([ host.id ], now: evaluated_on + 4.days)
      get "/hosts/#{host.id}/vulnerabilities"
      expect(words(page.at_css("#not_evaluated"))).to include("They were last checked as Ubuntu 26.04 LTS (2026-12-03 06:10 UTC). They may be out of date")
    end
  end

  # Verification review of #437 (should-fix 3): while the backfill after the upgrade has rows left, Data sources never
  # shows the hosts it has copied so far as the count.
  describe "Data sources during the backfill" do
    def hosts_cell(row) = cell_words(row.css("td").last)
    def ecosystem_row(ecosystem) = page.css("#ecosystems tbody tr").find { |tr| tr.at_css("td").text.include?(ecosystem) }
    def tracker_row(release) = page.css("#tracker_releases tbody tr").find { |tr| tr.at_css("td").text.include?(release) }

    it "says the count is not known yet, with how many hosts are not counted, from the same statements" do
      get "/data-sources"
      expect(hosts_cell(ecosystem_row("Debian:13"))).to eq([ "1 host" ])
      statements = capture_sql { get "/data-sources" }.size
      HostComplianceSummary.where(host_id: [ debian.id, ubuntu.id ]).update_all(distribution: "unsynced", distribution_name: "Not known yet", os_id: nil, os_version_id: nil)
      expect(capture_sql { get "/data-sources" }.size).to eq(statements)
      expect(hosts_cell(ecosystem_row("Debian:13"))).to eq([ "Not known yet", "at least", "0 hosts", "(2 hosts not counted yet)" ])
      expect(hosts_cell(ecosystem_row("Ubuntu:26.04:LTS"))).to eq([ "Not known yet", "at least", "0 hosts", "(2 hosts not counted yet)" ])
      expect(ecosystem_row("Debian:13").at_css("td:last-child a")["href"]).to eq("/compliance?distribution=debian-13")
      expect(hosts_cell(tracker_row("trixie"))).to eq([ "Not known yet", "at least", "0 hosts", "(2 hosts not counted yet)" ])
      SummaryDistributionBackfill.run!
      get "/data-sources"
      expect(hosts_cell(ecosystem_row("Debian:13"))).to eq([ "1 host" ])
      expect(hosts_cell(tracker_row("trixie"))).to eq([ "1 host" ])
    end
  end

  describe "the Risk page" do
    def table_rows = page.css("#by_distribution tbody tr").map { |tr| cell_words(tr) }

    before do
      AdvisoryImport.create!(origin: "feed", source: "feeds.example.lan/osv/all.zip", full: true, state: "succeeded", ecosystems: %w[Debian:13],
                             started_at: 3.hours.ago, finished_at: 3.hours.ago, counts: {})
      TriageImport.create!(tracker: "debian", origin: "feed", source: "tracker.example.lan/data/json", state: "succeeded", releases: %w[trixie],
                           started_at: 3.hours.ago, finished_at: 3.hours.ago, counts: {})
    end

    it "says how many hosts of each distribution it counts, and their totals and data per distribution, adding up to the strip" do
      get "/risk"
      expect(words(page.at_css(".page-head p"))).to start_with("Open vulnerability findings on the 4 active hosts (1 Debian 13, 1 Ubuntu 26.04 LTS, " \
                                                               "1 not in the fleet profile, 1 not reported), by what can be done about them.")
      expect(page.css("#by_distribution thead th").map { |th| words(th) }).to eq([ "Distribution", "Active hosts", "Evaluated", "Fix available", "Needs attention", "Low risk", "Ignorable", "Data" ])
      expect(table_rows).to eq([
        [ "Debian 13", "1", "1", "1", "0", "1", "0", "Advisories about 3 hours ago (OSV, Debian)", "Triage: Debian's tracker for trixie, about 3 hours ago" ],
        [ "Ubuntu 26.04 LTS", "1", "1", "0", "1", "0", "0", "Advisories: not imported yet", "Triage: Ubuntu's VEX data for resolute, not imported yet" ],
        [ "Not in the fleet profile", "1", "0", "0", "0", "3", "0", "Not evaluated", "Releases outside the fleet profile. Findings kept from each host's last evaluation, not re-checked" ],
        [ "Not reported", "1", "0", "0", "0", "0", "0", "Not evaluated", "No inventory names the distribution, or it is the previous machine's while a re-enrollment is pending or not yet reported" ]
      ])
      expect(page.css("#by_distribution tbody th a").map { |a| a["href"] }).to eq(%w[/?distribution=debian-13 /?distribution=ubuntu-26.04 /?distribution=not_in_profile /?distribution=not_reported])
      expect(cell_words(page.at_css("#by_distribution tfoot tr"))).to eq([ "All", "4", "2", "1", "1", "4", "0" ])
      strip = page.css("#fleet_buckets > a .count").map { |c| c.text.delete(",").to_i }
      expect(strip).to eq([ 1, 1, 4, 0 ])
      expect(words(page.at_css("#fleet_tiers"))).to include("(2 of 4 active hosts scored; 2 not evaluated or not triaged yet, with no tier)")
    end

    it "dates each distribution from its own sources only, stale ones in words, and says when a source has no refresh" do
      saved = DebianTriage.config.tracker_url
      stale_at = 4.days.ago # once: read again after the page is drawn, it can be in the next minute (#462)
      AdvisoryImport.create!(origin: "feed", source: "feeds.example.lan/osv/all.zip", full: true, state: "succeeded", ecosystems: %w[Ubuntu:26.04:LTS],
                             started_at: stale_at, finished_at: stale_at, counts: {})
      TriageImport.update_all(finished_at: stale_at)
      get "/risk"
      rows = table_rows
      expect(rows[0].last(2)).to eq([ "Advisories about 3 hours ago (OSV, Debian)", "Triage: Debian's tracker for trixie, out of date since #{stale_at.utc.strftime('%Y-%m-%d %H:%M')} UTC" ])
      expect(rows[1].last(2)).to eq([ "Advisories out of date since #{stale_at.utc.strftime('%Y-%m-%d %H:%M')} UTC (Canonical OSV)", "Triage: Ubuntu's VEX data for resolute, not imported yet" ])
      TriageImport.delete_all
      DebianTriage.config.tracker_url = nil
      feed = Advisories.config.feed_url
      ubuntu_feed = Advisories.config.ubuntu_feed_url
      Advisories.config.feed_url = Advisories.config.ubuntu_feed_url = nil
      get "/risk"
      expect(table_rows[0].last(2)).to eq([ "Advisories about 3 hours ago (OSV, Debian); feed turned off on this server", "Triage: Debian's tracker for trixie, turned off on this server" ])
      expect(table_rows[1][-2]).to end_with("(Canonical OSV); feed turned off on this server")
    ensure
      DebianTriage.config.tracker_url = saved
      Advisories.config.feed_url = feed if feed
      Advisories.config.ubuntu_feed_url = ubuntu_feed if ubuntu_feed
    end

    it "says a tracker release with no import yet is not imported, and leaves the rows out for distributions with no active host" do
      TriageImport.delete_all
      Host.where(id: [ ubuntu.id, sandbox.id, fresh.id ]).update_all(enrollment_state: "retired")
      get "/risk"
      expect(table_rows).to eq([ [ "Debian 13", "1", "1", "1", "0", "1", "0", "Advisories about 3 hours ago (OSV, Debian)", "Triage: Debian's tracker for trixie, not imported yet" ] ])
      expect(words(page.at_css(".page-head p"))).to start_with("Open vulnerability findings on the 1 active host (1 Debian 13),")
    end

    it "names the distribution on the Most exposed ranks (approved mockup risk.html, review of #437)" do
      get "/risk"
      ranks = page.css("#exposed_panel ol li").to_h { |li| [ li.at_css("a").text, li.css(".rate-detail").first.text ] }
      expect(ranks).to eq("Media server" => "10 points · 0 need attention · Debian 13", "Reports" => "8 points · 1 finding needs attention · Ubuntu 26.04 LTS")
    end

    it "gives the not reported row the reason that holds when an inventory names no distribution, evaluated or not" do
      record_inventory(fresh, os: { "pretty_name" => "Something" })
      package_set!(fresh)
      vulns_evaluated!(fresh)
      get "/risk"
      row = page.css("#by_distribution tbody tr").map { |tr| cell_words(tr) }.find { |cells| cells.first == "Not reported" }
      expect(row).to eq([ "Not reported", "1", "1", "0", "0", "0", "0", "No inventory names the distribution, or it is the previous machine's while a re-enrollment is pending or not yet reported" ]) # evaluated: no "Not evaluated"
    end

    # A row the upgrade's backfill has not copied yet (SummaryDistributionBackfill): named so, linked to no filter.
    it "names a summary row not copied yet as not known yet, never as not reported" do
      HostComplianceSummary.where(host_id: ubuntu.id).update_all(distribution: "unsynced", distribution_name: "Not known yet")
      get "/risk"
      row = page.css("#by_distribution tbody tr").find { |tr| tr.at_css("th").text == "Not known yet" }
      expect(row.at_css("th a")).to be_nil
      expect(cell_words(row)).to eq([ "Not known yet", "1", "1", "0", "1", "0", "0", "Being copied into the summaries after the upgrade; not counted by distribution yet" ])
      get "/"
      expect(fleet_cells(ubuntu)[3]).to eq([ "Not known yet", "Baseline not known" ])
      expect(page.at_css("tr#row_host_#{ubuntu.id} td:nth-child(4) .unavailable")).to be_present
    end

    it "names quick wins by the distribution's name, by source package and distribution" do
      VulnerabilityQuickWin.create!(kind: "upgrade", position: 1, ecosystem: "Ubuntu:26.04:LTS+pro", source: "tar", fixed_version: "1.35+dfsg-4ubuntu0.1",
                                    findings: 14, hosts: 7, critical: 0, high: 0, built_at: Time.current)
      VulnerabilityQuickWin.create!(kind: "upgrade", position: 2, ecosystem: "Debian:12", source: "curl", fixed_version: "1",
                                    findings: 1, hosts: 1, critical: 0, high: 0, built_at: Time.current)
      get "/risk"
      expect(page.css("#quick_wins > li .line").map { |l| words(l) }).to eq([ "clears 14 findings on 7 hosts · Ubuntu 26.04 LTS (Pro)", "clears 1 finding on 1 host · Debian:12" ])
      expect(words(page.at_css("#quick_wins_as_of"))).to start_with("By source package and distribution, so one row is one upgrade on hosts that share the same fixed version")
    end

    it "reads its totals per distribution in the one statement it had, whatever the fleet size" do
      get "/risk"
      few = count_queries { get "/risk" }
      3.times { |i| reporting_host("More #{i}", os: off_profile_os, evaluated: false) }
      expect(count_queries { get "/risk" }).to eq(few)
      expect(capture_sql { FleetRisk.new.by_distribution }.grep(/GROUP BY summaries.distribution/).size).to eq(1)
    end
  end
end
