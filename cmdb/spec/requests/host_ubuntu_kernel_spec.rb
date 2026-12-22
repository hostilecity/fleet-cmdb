require "rails_helper"

# UB-KERNEL's views (#384; approved mockups ubuntu/states.html#hwe and ubuntu/app-vulns.html#fix, words.html): the
# kernel_not_matched notice above the buckets, the running kernel's modules package beside its image with the same
# action and one work item, and the kernel fix note read from the host's family's applicability table.
RSpec.describe "A Ubuntu host's kernel on the Vulnerabilities tab", :signed_in, type: :request do
  before { allow(VulnerabilityMatchJob).to receive(:perform_later) }

  def ubuntu_os = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }
  def image(abi) = [ "linux-image-7.0.0-#{abi}-generic", "7.0.0-#{abi}.#{abi}", "linux-signed" ]
  def modules(abi) = [ "linux-modules-7.0.0-#{abi}-generic", "7.0.0-#{abi}.#{abi}", "linux" ]
  def page = Nokogiri::HTML(response.body)
  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  def ubuntu_host(packages, running:)
    host = enrolled_host.first
    record_inventory(host, os: ubuntu_os, kernel_version: running)
    report_packages(host, packages)
    import_advisories(osv_record(id: "UBUNTU-CVE-2026-84001", ecosystem: "Ubuntu:26.04:LTS", package: "linux", fixed: "7.0.0-28.28"))
    VulnerabilityMatcher.match!([ host.id ])
    host
  end

  it "draws the modules package beside the running image, with the same reboot, its reason and one work item" do
    host = ubuntu_host([ image(22), modules(22), image(28), modules(28) ], running: "7.0.0-22-generic")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(page.at_css("#kernel_not_matched")).to be_nil
    rows = page.css("#kernel_list tr.pkg-group").to_h { |row| [ row.at_css("th a").text, words(row) ] }
    expect(rows.keys).to contain_exactly("linux-image-7.0.0-22-generic:amd64", "linux-modules-7.0.0-22-generic:amd64")
    expect(rows["linux-modules-7.0.0-22-generic:amd64"]).to include("the running kernel's modules,", "Reboot into 7.0.0-28-generic (installed)")
    expect(rows["linux-image-7.0.0-22-generic:amd64"]).to include("the running kernel,", "Reboot into 7.0.0-28-generic (installed)")
    expect(words(page.at_css("#kernel_list"))).to include("The modules package linux-modules-7.0.0-22-generic takes the same fix and the same reboot.")
    expect(words(page.at_css("#work_items"))).to eq(
      "Reboot into the newer kernel, which is installed but not running. It clears 1 kernel advisory on the running kernel, and on its modules package: " \
      "an installed kernel does nothing until it is booted.")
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
