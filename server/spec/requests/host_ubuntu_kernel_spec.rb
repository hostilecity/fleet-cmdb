require "rails_helper"

# UB-KERNEL's views (#384; approved mockups ubuntu/states.html#hwe and ubuntu/app-vulns.html#fix, words.html): the
# kernel_not_matched notice above the buckets, the running kernel's image and modules package as one row (#464)
# with one work item, and the kernel fix note read from the host's family's applicability table.
RSpec.describe "A Ubuntu host's kernel on the Vulnerabilities tab", :signed_in, type: :request do
  before { allow(VulnerabilityMatchJob).to receive(:perform_later) }

  def ubuntu_os = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }
  def image(abi) = [ "linux-image-7.0.0-#{abi}-generic", "7.0.0-#{abi}.#{abi}", "linux-signed" ]
  def modules(abi) = [ "linux-modules-7.0.0-#{abi}-generic", "7.0.0-#{abi}.#{abi}", "linux" ]
  def page = Nokogiri::HTML(response.body)
  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  def import_kernel(records)
    import_advisories(*records.map { |number, fixed| osv_record(id: "UBUNTU-CVE-2026-#{number}", ecosystem: "Ubuntu:26.04:LTS", package: "linux", fixed:) }, full: true)
  end

  def ubuntu_host(packages, running:, records: { 84_001 => "7.0.0-28.28" })
    host = enrolled_host.first
    record_inventory(host, os: ubuntu_os, kernel_version: running)
    report_packages(host, packages)
    import_kernel(records)
    VulnerabilityMatcher.match!([ host.id ])
    host
  end

  def kernel_rows = page.css("#kernel_list tr.pkg-group")
  def nested = page.css("#kernel_list tr.nested.finding").map { |row| row.css("td").map { |cell| words(cell) } }
  def finding(host, name, number) = VulnerabilityFinding.joins(:advisory).find_by!(host:, package: name, advisories: { advisory_id: "UBUNTU-CVE-2026-#{number}" })

  it "draws the running image and its modules package as one row, with both counts, one action and one work item (#464)" do
    host = ubuntu_host([ image(22), modules(22), image(28), modules(28) ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(page.at_css("#kernel_not_matched")).to be_nil
    expect(kernel_rows.sole.css("th a").to_h { |link| [ link.text, link["href"] ] }).to eq(
      "linux-image-7.0.0-22-generic:amd64" => "/hosts/#{host.id}/vulnerabilities/package?package=linux-image-7.0.0-22-generic",
      "linux-modules-7.0.0-22-generic:amd64" => "/hosts/#{host.id}/vulnerabilities/package?package=linux-modules-7.0.0-22-generic")
    expect(kernel_rows.sole.element_children.map { |cell| words(cell) }).to match(
      [ end_with("the running kernel and its modules, 7.0.0-22.22"), "1 advisory 2 findings, one work item", start_with("Unknown"), "Reboot into 7.0.0-28-generic (installed)" ])
    expect(words(page.at_css("#kernel_list summary"))).to eq("Show the 1 advisory Hide the 1 advisory for the running kernel")
    # The advisory once, with the mockup's reason, which speaks for both packages and so names neither.
    expect(nested.sole.last).to eq("Fixed in 7.0.0-28.28, which is installed. Reboot into it. The modules package linux-modules-7.0.0-22-generic takes the same fix and the same reboot. K1")
    expect(nested.sole.first).not_to include("linux-")
    expect(words(page.at_css("#work_items"))).to eq(
      "Reboot into the newer kernel, which is installed but not running. It clears 1 kernel advisory on the running kernel, and on its modules package: " \
      "an installed kernel does nothing until it is booted.")
  end

  # The row counts 2 advisories, and every other count is of findings: the row's own finding count is what they hold.
  it "keeps every count of findings as it was: the row, its bucket, the tab's filters, the summary, the fleet list and Risk read" do
    host = ubuntu_host([ image(22), modules(22), image(28), modules(28) ], running: "7.0.0-22-generic", records: { 84_001 => "7.0.0-28.28", 84_002 => "7.0.0-28.28" })
    open = VulnerabilityFinding.active.where(host:)
    kernel = open.where(bucket_rule: VulnerabilityTriage::RULE_IDS.fetch("K1"))
    expect([ open.count, kernel.count, kernel.distinct.count(:advisory_id) ]).to eq([ 4, 4, 2 ])
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(kernel_rows.sole.at_css("td"))).to eq("2 advisories 4 findings, one work item")
    expect(page.at_css("#bucket_strip a.fix .count").text).to eq("4")
    expect(words(page.at_css("#fix summary"))).to start_with("Fix available 4 findings ·")
    summary = HostComplianceSummary.find_by!(host_id: host.id)
    expect([ summary.vuln_fix, summary.work_reboot, HostVulnerabilityWork.new(host.id).remaining ]).to eq([ 4, true, 1 ])
    expect(HostComplianceSummary.drift).to be_empty
    get "/hosts/#{host.id}/vulnerabilities", params: { q: "84002" }
    expect(words(page.at_css("#fix summary"))).to include("4 findings (2 match the filters)")
    expect(words(kernel_rows.sole.at_css("td"))).to eq("1 advisory 2 findings, one work item")
  end

  it "asks for the new kernel package on one row when none is installed, and draws no row for other installed kernels" do
    host = ubuntu_host([ image(20), modules(20), image(22), modules(22) ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(kernel_rows.sole)).to include("linux-image-7.0.0-22-generic:amd64 , linux-modules-7.0.0-22-generic:amd64", "2 findings, one work item",
                                               "Install the new kernel package ( apt full-upgrade ), then reboot")
    expect(VulnerabilityFinding.active.where(host:).where("package LIKE '%-20-generic'").pluck(:bucket_rule).uniq).to eq([ VulnerabilityTriage::RULE_IDS.fetch("I1") ])
  end

  it "keeps the row of a running kernel with one package as it was: no modules package, or only the modules match" do
    host = ubuntu_host([ image(22), image(28) ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(kernel_rows.sole.element_children.first(2).map { |cell| words(cell) }).to eq([ "linux-image-7.0.0-22-generic:amd64 the running kernel, source linux , installed 7.0.0-22.22", "1 advisory" ])
    expect(nested.sole.last).to eq("Fixed in 7.0.0-28.28, which is installed. Reboot into it. K1")

    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities", params: { q: "linux-modules" }
    expect(kernel_rows.sole.element_children.first(2).map { |cell| words(cell) }).to eq([ "linux-modules-7.0.0-22-generic:amd64 the running kernel's modules, source linux , installed 7.0.0-22.22", "1 advisory" ])
    expect(nested.sole.last).to include("The modules package linux-modules-7.0.0-22-generic takes the same fix and the same reboot.")
  end

  it "shows both verdicts where the packages differ, the one with more to do first, each naming its package" do
    host = ubuntu_host([ image(22), modules(22), image(28), modules(28) ], running: "7.0.0-22-generic", records: { 84_001 => "7.0.0-28.28", 84_002 => "7.0.0-28.28" })
    # The modules package's fix is newer than the installed kernel for 84001, and 84002 is on the image only.
    fix = "7.0.0-31.31"
    finding(host, modules(22)[0], 84_001).update_columns(bucket_rule: VulnerabilityTriage::RULE_IDS.fetch("K2"), last_fixed_version: fix)
    ChunkMatch.where(package: modules(22)[0], advisory_id: finding(host, modules(22)[0], 84_001).advisory_id).update_all(fixed_version: fix, triage_fixed_version: fix)
    finding(host, modules(22)[0], 84_002).destroy!
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(kernel_rows.sole.at_css("td"))).to eq("2 advisories 3 findings, 2 work items")
    expect(words(kernel_rows.sole.element_children.last)).to eq("Reboot into 7.0.0-28-generic (installed) Install the new kernel package ( apt full-upgrade ), then reboot")
    expect(nested.map { |cells| [ cells.first[/UBUNTU-CVE-2026-\d+/], cells.first[/linux-\S+/], cells[2], cells.last ] }).to eq([
      [ "UBUNTU-CVE-2026-84001", "linux-modules-7.0.0-22-generic:amd64", "Fixed in #{fix}",
        "Fixed in #{fix}. Install the new kernel package (apt full-upgrade; the update task does not install new packages), then reboot. K2" ],
      [ "UBUNTU-CVE-2026-84001", "linux-image-7.0.0-22-generic:amd64", "Fixed in 7.0.0-28.28", "Fixed in 7.0.0-28.28, which is installed. Reboot into it. K1" ],
      [ "UBUNTU-CVE-2026-84002", "linux-image-7.0.0-22-generic:amd64", "Fixed in 7.0.0-28.28", "Fixed in 7.0.0-28.28, which is installed. Reboot into it. K1" ]
    ])
  end

  it "shows both fixes where only the fixed version differs" do
    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic")
    finding(host, modules(22)[0], 84_001).update_columns(last_fixed_version: "7.0.0-27.27")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(nested.map { |cells| [ cells.first[/linux-\S+/], cells[2] ] }).to eq([ [ "linux-image-7.0.0-22-generic:amd64", "Fixed in 7.0.0-28.28" ], [ "linux-modules-7.0.0-22-generic:amd64", "Fixed in 7.0.0-27.27" ] ])
    expect(words(kernel_rows.sole.at_css("td"))).to end_with("2 findings, one work item")
  end

  it "asks for a step that only a finding past the drawn ones needs, and says when its re-triage is pending" do
    stub_const("HostTriageSections::NESTED_MAX", 1)
    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic", records: (84_001..84_003).index_with("7.0.0-28.28"))
    last = VulnerabilityFinding.where(host:, package: image(22)[0]).order(:id).last
    VulnerabilityFinding.where(host:, advisory_id: last.advisory_id).update_all(first_seen_at: 1.minute.from_now) # drawn last
    last.update_columns(bucket_rule: VulnerabilityTriage::RULE_IDS.fetch("K2")) # its data still gives K1
    get "/hosts/#{host.id}/vulnerabilities"
    expect(nested.size).to eq(1)
    expect(words(kernel_rows.sole.at_css("td"))).to eq("3 advisories 6 findings, 2 work items")
    expect(words(kernel_rows.sole.element_children.last)).to eq("Reboot into the newer kernel Install the new kernel package ( apt full-upgrade ), then reboot #{HostVulnerabilitiesHelper::RETRIAGE_PENDING}")
  end

  it "keeps a reopened finding, and one whose re-triage is pending, apart from the other package's" do
    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic", records: { 84_001 => "7.0.0-28.28", 84_002 => "7.0.0-28.28" })
    finding(host, image(22)[0], 84_001).update_columns(state: "reopened", resolved_at: 4.days.ago, reopened_at: Time.utc(2026, 12, 1, 9, 30))
    # The data now gives 84002 a newer fix on the modules package only, which its stored rule and fix do not say yet.
    moved = finding(host, modules(22)[0], 84_002).id
    allow(VulnerabilityTriage::Explain).to receive(:load).and_wrap_original do |load, *arguments, **options|
      load.call(*arguments, **options).to_h { |id, inputs| [ id, id == moved ? inputs.with(fixed_version: "7.0.0-31.31") : inputs ] }
    end
    get "/hosts/#{host.id}/vulnerabilities"
    rows = nested.map { |cells| [ cells.first[/84\d{3}/], cells.first[/linux-[a-z]+/], cells.first[/Reopened \S+ \S+/], cells.last.include?("Re-triage pending") ] }
    expect(rows).to eq([ [ "84001", "linux-image", "Reopened 2026-12-01 09:30", false ], [ "84001", "linux-modules", nil, false ],
                         [ "84002", "linux-image", nil, false ], [ "84002", "linux-modules", nil, true ] ])
  end

  it "shows when each package's finding was reopened where the times differ, and the time once where they do not" do
    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic")
    findings = [ image(22), modules(22) ].map { |package| finding(host, package[0], 84_001) }
    findings.each { |each| each.update_columns(state: "reopened", resolved_at: Time.utc(2026, 11, 1), reopened_at: Time.utc(2026, 12, 1, 9, 30)) }
    notes = lambda do
      get "/hosts/#{host.id}/vulnerabilities"
      page.css("#kernel_list tr.nested.finding").sole.css(".state-note").map(&:text).grep(/Reopened/)
    end
    expect(notes.call).to eq([ "Reopened 2026-12-01 09:30 UTC" ])
    findings.last.update_columns(reopened_at: Time.utc(2026, 12, 3, 8, 0))
    expect(notes.call).to contain_exactly("Reopened 2026-12-01 09:30 UTC: linux-image-7.0.0-22-generic:amd64", "Reopened 2026-12-03 08:00 UTC: linux-modules-7.0.0-22-generic:amd64")
  end

  it "names the kernel to reboot into when a worse advisory needs an install, and gives each architecture's row its own id" do
    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic", records: { 84_001 => "7.0.0-31.31", 84_002 => "7.0.0-28.28" })
    [ image(22), modules(22) ].each { |package| finding(host, package[0], 84_002).update_columns(first_seen_at: 1.minute.from_now) } # drawn last
    get "/hosts/#{host.id}/vulnerabilities"
    expect(nested.map { |cells| cells.last[/K\d\z/] }).to eq(%w[K2 K1])
    expect(words(kernel_rows.sole.element_children.last)).to eq("Reboot into 7.0.0-28-generic (installed) Install the new kernel package ( apt full-upgrade ), then reboot")

    [ image(22), modules(22) ].each { |package| finding(host, package[0], 84_002).update_columns(architecture: "arm64") }
    get "/hosts/#{host.id}/vulnerabilities"
    expect(page.css("#kernel_list details.advisories").map { |details| details["id"] }.uniq.size).to eq(2)
  end

  it "names each package's version when they differ, and says so per advisory" do
    host = ubuntu_host([ image(22), [ modules(22)[0], "7.0.0-22.23", "linux" ], image(28) ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(kernel_rows.sole.at_css("th"))).to eq("linux-image-7.0.0-22-generic:amd64 7.0.0-22.22 , linux-modules-7.0.0-22-generic:amd64 7.0.0-22.23 the running kernel and its modules")
    expect(nested.map { |cells| cells.first[/linux-\S+/] }).to eq([ "linux-image-7.0.0-22-generic:amd64", "linux-modules-7.0.0-22-generic:amd64" ])
  end

  it "names no kernel to reboot into while a re-triage is pending, and draws a kernel's two images as the running kernel" do
    uc = [ "linux-image-uc-7.0.0-22-generic", "7.0.0-22.22", "linux-signed" ]
    host = ubuntu_host([ image(22), uc, image(28) ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(kernel_rows.sole.at_css("th"))).to end_with("the running kernel, 7.0.0-22.22")
    expect(nested.size).to eq(1)
    record_inventory(host, os: ubuntu_os, kernel_version: "7.0.0-28-generic") # booted, not matched yet
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(kernel_rows.sole.element_children.last)).to eq("Reboot into the newer kernel #{HostVulnerabilitiesHelper::RETRIAGE_PENDING}")
  end

  it "links each package's page from \"N more\", which lists every finding the row does not draw, whatever each package's first seen" do
    stub_const("HostTriageSections::NESTED_MAX", 2)
    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic", records: (84_001..84_005).index_with("7.0.0-28.28"))
    # The modules package's own order is the reverse of the row's.
    (84_001..84_005).each_with_index { |number, i| finding(host, modules(22)[0], number).update_columns(first_seen_at: Time.current + (10 - i).minutes) }
    get "/hosts/#{host.id}/vulnerabilities"
    expect(nested.map { |cells| cells.first[/UBUNTU-CVE-2026-\d+/] }).to eq(%w[UBUNTU-CVE-2026-84001 UBUNTU-CVE-2026-84002])
    more = page.at_css("#kernel_list tr.nested.more")
    expect(words(more)).to eq("The first 2 are shown, worst first. 3 more match: see all for linux-image-7.0.0-22-generic:amd64 , linux-modules-7.0.0-22-generic:amd64 .")
    listed = more.css("a").map { |link| link["href"] }.map do |path|
      get path
      expect(words(page.at_css("main"))).to include("Fix available, the kernel's steps (K1, K2)")
      response.body.scan(/UBUNTU-CVE-2026-84\d+/).uniq.sort
    end
    expect(listed).to eq([ (84_001..84_005).map { |number| "UBUNTU-CVE-2026-#{number}" } ] * 2)
  end

  it "lists from \"N more\" only what the row counts: its architecture, and the tab's signal filter" do
    stub_const("HostTriageSections::NESTED_MAX", 1)
    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic", records: (84_001..84_004).index_with("7.0.0-28.28"))
    VulnerabilityFinding.where(host:).where.not(advisory_id: finding(host, image(22)[0], 84_003).advisory_id).update_all(kev: true)
    [ image(22), modules(22) ].each { |package| finding(host, package[0], 84_004).update_columns(architecture: "arm64") }
    get "/hosts/#{host.id}/vulnerabilities", params: { signal: "kev" }
    expect(kernel_rows.map { |row| words(row.at_css("td")) }).to eq([ "2 advisories 4 findings, one work item", "1 advisory 2 findings, one work item" ])
    listed = page.css("#kernel_list tr.nested.more").sole.css("a").map { |link| link["href"] }.map do |path|
      get path
      response.body.scan(/UBUNTU-CVE-2026-84\d+/).uniq.sort
    end
    expect(listed).to eq([ %w[UBUNTU-CVE-2026-84001 UBUNTU-CVE-2026-84002] ] * 2)
  end

  it "sends the same statements for one kernel advisory and for many" do
    host = ubuntu_host([ image(22), modules(22), image(28) ], running: "7.0.0-22-generic")
    statements = lambda do
      count = 0
      ActiveSupport::Notifications.subscribed(->(*, payload) { count += 1 unless payload[:name] == "SCHEMA" || payload[:cached] }, "sql.active_record") { get "/hosts/#{host.id}/vulnerabilities" }
      count
    end
    statements.call
    few = statements.call
    import_kernel((84_001..84_030).index_with("7.0.0-28.28"))
    VulnerabilityMatcher.match!([ host.id ])
    expect(statements.call).to eq(few)
    expect(words(kernel_rows.sole.at_css("td"))).to eq("30 advisories 60 findings, one work item")
  end

  it "leaves Debian's kernel rows one per package" do
    host = debian_host(name: "vm-02.example.lan", packages: [ [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ], [ "linux-image-6.12.48+deb13-amd64-unsigned", "6.12.48-1", "linux" ] ])
    record_inventory(host, kernel_version: "6.12.48+deb13-amd64")
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-84001", package: "linux", fixed: "6.12.57-1"))
    VulnerabilityMatcher.match!([ host.id ])
    expect(HostKernelGroups).not_to receive(:new)
    get "/hosts/#{host.id}/vulnerabilities"
    expect(kernel_rows.map { |row| row.element_children.first(2).map { |cell| words(cell) } }).to contain_exactly(
      [ start_with("linux-image-6.12.48+deb13-amd64:amd64 the running kernel,"), "1 advisory" ],
      [ start_with("linux-image-6.12.48+deb13-amd64-unsigned:amd64 the running kernel,"), "1 advisory" ])
  end

  it "says above the buckets that a kernel it does not recognise may hide findings, and gives its packages no reboot" do
    host = ubuntu_host([ image(22), modules(22) ], running: "7.1.0-9-generic")
    get "/hosts/#{host.id}/vulnerabilities"
    notice = page.at_css("#kernel_not_matched")
    expect(notice.text.squish).to eq("This host runs a kernel this server does not recognise; its kernel findings may be incomplete. Running 7.1.0-9-generic, which no " \
                                "installed image of a known kernel source matches. Its kernel packages are triaged as ordinary packages, never Ignorable, and no reboot is suggested for them. See the baseline.")
    expect(response.body.index('id="kernel_not_matched"')).to be < response.body.index('id="buckets_heading"') # above the buckets
    expect(page.at_css("#kernel_list tr.pkg-group")).to be_nil
    expect(page.css("#fix_list tr.pkg-group th a").map(&:text)).to contain_exactly("linux-image-7.0.0-22-generic:amd64", "linux-modules-7.0.0-22-generic:amd64")
  end

  it "names the kernel this evaluation read, not a later inventory's" do
    host = ubuntu_host([ image(22), modules(22) ], running: "7.1.0-9-generic")
    record_inventory(host, os: ubuntu_os, kernel_version: "7.1.0-10-generic") # reported, not matched yet
    get "/hosts/#{host.id}/vulnerabilities"
    expect(page.at_css("#kernel_not_matched").text.squish).to include("Running 7.1.0-9-generic, which no installed image")
  end

  it "says what clears a per-kernel tools package: the new kernel's package and removing the old one, never the update task" do
    tools = [ "linux-tools-7.0.0-22-generic", "7.0.0-22.22", "linux" ]
    host = ubuntu_host([ image(22), modules(22), tools, [ "bpftool", "7.7.0+7.0.0-22.22", "linux" ] ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(page.at_css("#work_items li"))).to eq(
      "1 package upgrade clears 2 findings: linux ( bpftool , linux-tools-7.0.0-22-generic ). apt upgrade or the update task installs them. " \
      "Not linux-tools-7.0.0-22-generic : each belongs to one kernel, so no upgrade replaces it, and the update task installs no new package. " \
      "Install the new kernel's package ( apt full-upgrade ), then remove the old one ( apt autoremove ).")
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: tools[0] }
    expect(page.at_css(".kernel-fix").text.squish).to eq(
      "This package belongs to kernel 7.0.0-22, and each kernel has its own, so no upgrade replaces it: apt-get upgrade and the update task never clear its " \
      "findings. The fix comes in the new kernel's package (apt full-upgrade installs it where its metapackage is installed), then remove this one " \
      "(apt autoremove): it keeps its findings until then.")
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "bpftool" } # upgraded in place: no note
    expect(page.at_css(".kernel-fix")).to be_nil
    helpers = ApplicationController.helpers
    only = HostVulnerabilityWork::Upgrade.new(source: "linux", packages: [ tools[0] ], findings: 1, advisories: 1)
    expect(helpers.upgrades_install_words([ only ], "Ubuntu:26.04:LTS").then { |html| Nokogiri::HTML.fragment(html).text }).to start_with("Not linux-tools-7.0.0-22-generic:")
    expect(helpers.upgrades_install_words([ only ], "Debian:13").then { |html| Nokogiri::HTML.fragment(html).text }).to eq("apt upgrade or the update task installs them.")
    expect(helpers.upgrades_install_words([ only ], nil).then { |html| Nokogiri::HTML.fragment(html).text }).to eq("apt upgrade or the update task installs them.")
  end

  it "never names a modules package in a Debian host's kernel step" do
    host = debian_host(packages: [ [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ] ])
    record_inventory(host, kernel_version: "6.12.48+deb13-amd64")
    import_advisories(osv_record(id: "DEBIAN-CVE-2026-84201", package: "linux", fixed: "6.12.57-1"))
    VulnerabilityMatcher.match!([ host.id ])
    get "/hosts/#{host.id}/vulnerabilities"
    expect(words(page.at_css("#work_items"))).to eq(
      "Install the new kernel package ( apt full-upgrade ), then reboot. It clears 1 kernel advisory on the running kernel. The update task installs no new packages, so this step is manual.")
    expect(ApplicationController.helpers.kernel_modules_words(HostVulnerabilityWork::Step.new(findings: 1, advisories: 1, packages: [ "linux-image-6.12.48+deb13-amd64" ]), "Ubuntu:26.04:LTS")).to eq("")
  end

  it "reads the kernel fix note's table from the host's inventory when it has no evaluation row" do
    host = ubuntu_host([ image(22), modules(22) ], running: "7.0.0-22-generic")
    HostVulnerabilityEvaluation.where(host_id: host.id).delete_all
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: modules(22)[0] }
    expect(page.at_css(".kernel-fix").text.squish).to start_with("This modules package belongs to kernel 7.0.0-22;")
  end

  it "notes on a modules package that its findings clear when its kernel's packages are removed, and keeps Debian's note" do
    host = ubuntu_host([ image(22), modules(22) ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: modules(22)[0] }
    expect(words(page.at_css(".kernel-fix"))).to eq("This modules package belongs to kernel 7.0.0-22; its findings clear when that kernel's packages are removed after the reboot.")
    get "/hosts/#{host.id}/vulnerabilities/package", params: { package: image(22)[0] }
    expect(words(page.at_css(".kernel-fix"))).to start_with("A kernel fix comes in a new package")
    helpers = ApplicationController.helpers
    { "linux-image-uc-7.0.0-22-generic" => true, "linux-image-unsigned-7.0.0-22-generic" => true, "linux-modules-7.0.0-22-generic" => true,
      "linux-generic" => false, "linux-image-generic" => false, "linux-headers-7.0.0-22-generic" => false, "linux-tools-7.0.0-22-generic" => true, "bpftool" => false }.each do |name, note|
      expect(helpers.kernel_fix_note(name, 1, "Ubuntu:26.04:LTS+pro").present?).to be(note), name
    end
    expect([ helpers.kernel_fix_note(modules(22)[0], 1, "Debian:13"), helpers.kernel_fix_note(image(22)[0], 0, "Ubuntu:26.04:LTS"),
             helpers.kernel_fix_note(image(22)[0], 1, nil) ]).to eq([ nil, nil, nil ])
  end
end
