require "rails_helper"

# What the pages say of a host with Ubuntu Pro (UB-PRO #389; approved mockups docs/mockups/ubuntu/reports-vulns.html,
# queue-vulns.html, app-vuln-package.html, risk.html and words.html), above all when Pro was attached or detached after
# its findings were created (review of #467): the text follows the profile a finding was last matched on.
RSpec.describe "A host with Ubuntu Pro", :signed_in, type: :request do
  include ActiveJob::TestHelper

  before do
    with_pro_facts
    allow(CisEvaluationJob).to receive(:perform_later)
    import_advisories(ubuntu_fixture("USN-9386-1"), ubuntu_fixture("USN-8477-1"))
  end

  let(:host) do
    enrolled_host.first.tap do |host|
      record_inventory(host, os: UbuntuProHelpers::UBUNTU_OS, kernel_version: "7.0.0-44-generic")
      report_packages(host, [ [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ], [ "tar", "1.35+dfsg-4", "tar" ] ])
    end
  end

  def pro_fix = "8.5.8+~cs9.3.30-1ubuntu0.1~esm1"
  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish
  def match = VulnerabilityMatcher.match!([ host.id ])
  def tab(**params) = get("/hosts/#{host.id}/vulnerabilities", params:)
  def package_page(name = "node-postcss") = get("/hosts/#{host.id}/vulnerabilities/package", params: { package: name })

  # The host moves as in production: a config report, then the match it queued.
  def pro!(services, **)
    clear_enqueued_jobs
    services ? report_pro(host, services:, **) : report_pro(host, attached: false, services: [])
    perform_enqueued_jobs(only: ProProfileMoveJob)
  end

  let(:f1_pro) { "Ubuntu fixed it for 26.04 in Ubuntu Pro (%<service>s) in 8.5.8+~cs9.3.30-1ubuntu0.1~esm1; this host has %<service>s and 8.5.8+~cs9.3.30-1." }
  let(:no_pro) { "No security fix for this host without Ubuntu Pro (fixed in 8.5.8+~cs9.3.30-1ubuntu0.1~esm1 for Ubuntu Pro)." }
  let(:no_apps) { "No security fix for this host without esm-apps (fixed in 8.5.8+~cs9.3.30-1ubuntu0.1~esm1 in esm-apps)." }
  let(:attach) { "Its fix is only in Ubuntu Pro. Attach Ubuntu Pro" }
  let(:enable) { "Its fix is in an ESM service this host does not have enabled." }
  let(:without_pro) { "a security fix only in Ubuntu Pro, which this host does not have." }
  let(:without_apps) { "a security fix in esm-apps, which this host does not have enabled." }

  # Every Pro sentence the tab and the package page can say, and which of them each state must say.
  def said
    tab
    open = page.text.squish
    controls = page.css("#controls li").map { |li| words(li) }.join(" ")
    package_page
    text = page.text.squish
    { reason: [ format(f1_pro, service: "esm-apps"), no_pro, no_apps ].select { |s| open.include?(s) && text.include?(s) },
      control: [ attach, enable ].select { |s| controls.include?(s) }, count: [ without_pro, without_apps ].select { |s| open.include?(s) },
      pending: [ open, text ].any? { |t| t.include?("Re-triage pending") } }
  end

  # The date a host's kept findings were last checked (#447), when the host also moves between profiles.
  it "keeps the date of its last evaluation, on the profile it had moved to by then, through a change of Pro while it is not evaluated" do
    day = Time.utc(2026, 11, 30, 6, 10)
    row = -> { HostVulnerabilityEvaluation.find_by!(host:) }
    at = ->(days) { VulnerabilityMatcher.match!([ host.id ], now: day + days.days) }
    at.call(0)
    report_pro(host)
    at.call(1) # moved to the Pro profile: still evaluated, so nothing is kept
    expect(row.call).to have_attributes(state: "evaluated", kept_from_at: nil, kept_from: [ day + 1.day, "Ubuntu:26.04:LTS+pro" ])

    report_packages(host, [], manager: "unreadable", unsupported_reason: "locked")
    at.call(2)
    report_pro(host, attached: false, services: [])
    at.call(3)
    expect(row.call).to have_attributes(state: "not_evaluated", ecosystem: "Ubuntu:26.04:LTS+pro", kept_from: [ day + 1.day, "Ubuntu:26.04:LTS+pro" ])
    tab
    expect(words(page.at_css("#not_evaluated"))).to include("They were last checked as Ubuntu 26.04 LTS (2026-12-01 06:10 UTC).")

    report_packages(host, [ [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ] ])
    at.call(4)
    expect(row.call).to have_attributes(state: "evaluated", ecosystem: "Ubuntu:26.04:LTS", kept_from_at: nil, kept_from_ecosystem: nil)
  end

  it "is one release with a host without Pro in the Risk page's kept date" do
    day = Time.utc(2026, 11, 30, 6, 10)
    plain = enrolled_host(name: "Plain", hostname: "plain.example.lan").first
    record_inventory(plain, os: UbuntuProHelpers::UBUNTU_OS)
    report_packages(plain, [ [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ] ])
    report_pro(host)
    VulnerabilityMatcher.match!([ host.id, plain.id ], now: day)
    [ host, plain ].each { |h| record_inventory(h, os: UbuntuProHelpers::UBUNTU_OS.merge("version_id" => "26.10")) }
    VulnerabilityMatcher.match!([ host.id, plain.id ], now: day + 1.day)
    expect(HostVulnerabilityEvaluation.where(host: [ host, plain ]).pluck(:kept_from_ecosystem)).to contain_exactly("Ubuntu:26.04:LTS+pro", "Ubuntu:26.04:LTS")
    get "/risk"
    expect(words(page.at_css("#by_distribution"))).to include("last evaluation as Ubuntu 26.04 LTS (2026-11-30), not re-checked")
  end

  it "gets the right text through every attach and detach after its findings were created" do
    match
    plain = { reason: [ no_pro ], control: [ attach ], count: [ without_pro ], pending: false }
    fixed = { reason: [ format(f1_pro, service: "esm-apps") ], control: [], count: [], pending: false }
    lacking = { reason: [ no_apps ], control: [ enable ], count: [ without_apps ], pending: false }
    expect(said).to eq(plain)
    [ [ %w[esm-apps esm-infra], fixed ], [ nil, plain ], [ %w[esm-infra], lacking ], [ nil, plain ], [ %w[esm-apps], fixed ], [ %w[esm-infra], lacking ],
      [ %w[esm-apps esm-infra], fixed ], [ nil, plain ] ].each do |services, expected|
      pro!(services)
      expect([ services, said ]).to eq([ services, expected ])
      expect(response.body).not_to include("+pro")
    end
  end

  it "keeps a Pro host's words after it moves to an unsupported release and is matched again" do
    match
    pro!(%w[esm-infra])
    record_inventory(host, os: UbuntuProHelpers::UBUNTU_OS.merge("version_id" => "26.10", "pretty_name" => "Ubuntu 26.10"))
    2.times do
      match
      tab
      expect(words(page.at_css("#pro_fix_count"))).to include(without_apps)
      expect(page.at_css("#pro_state")).to be_nil # its services are not read on a release outside the profile
    end
  end

  it "marks a Pro fix (Pro) and says what the host's Pro state is, and marks no standard fix" do
    match
    tab
    expect(page.at_css("#pro_state")).to be_nil
    pro!(%w[esm-apps esm-infra])
    tab
    expect(words(page.at_css("#pro_state"))).to eq("Ubuntu Pro: attached, esm-infra and esm-apps. Fixes from both ESM services count as this host's fixes. Contract expiry is not checked yet. Baseline")
    actions = page.css("#fix_list tr.pkg-group").to_h { |tr| [ tr.at_css("a").text, words(tr.css("td").last) ] }
    expect(actions).to eq("node-postcss:all" => "Upgrade to #{pro_fix} (Pro)", "tar:amd64" => "Upgrade to 1.35+dfsg-4ubuntu0.1")
    expect(page.css("#fix_list tr.finding td:nth-child(3)").map { |td| words(td) }).to contain_exactly("Fixed in #{pro_fix} (Pro)", "Fixed in 1.35+dfsg-4ubuntu0.1")
    expect(page.text).to include("Ubuntu fixed it for 26.04 in 1.35+dfsg-4ubuntu0.1; this host has 1.35+dfsg-4.")
    package_page
    expect(words(page.at_css("#package_findings tbody td:nth-child(5)"))).to eq("#{pro_fix} (Pro)")
    expect(page.at_css("#installed_package").text.squish).to include("EcosystemUbuntu:26.04:LTS Ubuntu triage")

    pro!(%w[esm-apps], expires: "2027-01-31")
    tab
    expect(words(page.at_css("#pro_state"))).to eq("Ubuntu Pro: attached, esm-apps only. Contract expires 2027-01-31. Baseline")
  end

  # UB-DEVIATIONS (#388): the panel's count comes from the verdicts of the profile the host is matched on.
  it "counts in the Baseline panel the fixes that wait for the service the host lacks, and links to it" do
    match
    pro!(%w[esm-infra])
    get "/hosts/#{host.id}"
    expect(words(page.at_css("#baseline"))).to include("Ubuntu Pro: attached, esm-infra only.", "Ubuntu Pro is attached without esm-apps.", "their findings stay in Needs attention (1 now).")
    tab
    expect(page.at_css("#pro_state a")["href"]).to eq("/hosts/#{host.id}#baseline")
    pro!(%w[esm-apps])
    get "/hosts/#{host.id}"
    expect(words(page.at_css("#baseline"))).to include("Ubuntu Pro is attached without esm-infra.", "(0 now)")
    pro!(%w[esm-apps esm-infra], expires: 1.day.ago.to_date.iso8601)
    get "/hosts/#{host.id}"
    expect(words(page.at_css("#baseline"))).to include("so this host is matched as a host without Ubuntu Pro and their findings are in Needs attention (1 now).")
  end

  # Review of #499: between a lapse, or a service switched off, and the match that moves the host.
  it "gives no number, and one Pro state on both pages, until a host whose evidence changed is matched again" do
    both = "Ubuntu Pro: attached, esm-infra and esm-apps"
    pages = lambda do
      get "/hosts/#{host.id}"
      panel = page.at_css("#baseline")
      state, means = words(panel.at_css(".pro-state")), words(panel)[/their findings (?:are|stay) in Needs attention.*?\./]
      tab
      [ state, means, words(page.at_css("#pro_state"))&.delete_suffix(" Baseline") ]
    end
    travel_to(Time.utc(2026, 12, 20, 12))
    match
    pro!(%w[esm-apps esm-infra], expires: "2026-12-21")
    expect(pages.call).to eq([ "#{both}. Contract expires 2026-12-21.", nil, "#{both}. Fixes from both ESM services count as this host's fixes. Contract expires 2026-12-21." ])

    travel_to(Time.utc(2026, 12, 21, 0, 1))
    lapsed = "#{both} listed; contract expired 2026-12-21."
    expect(pages.call).to eq([ lapsed, "their findings are in Needs attention.", lapsed ])
    clear_enqueued_jobs
    ProEvidenceExpiryJob.perform_now
    perform_enqueued_jobs(only: ProProfileMoveJob)
    expect(pages.call).to eq([ lapsed, "their findings are in Needs attention (1 now).", nil ])

    pro!(%w[esm-apps esm-infra])
    report_pro(host, services: %w[esm-infra])
    infra = "Ubuntu Pro: attached, esm-infra only. Contract expiry is not checked yet."
    expect(pages.call).to eq([ infra, "their findings stay in Needs attention.", infra ])
    perform_enqueued_jobs(only: ProProfileMoveJob)
    expect(pages.call).to eq([ infra, "their findings stay in Needs attention (1 now).", infra ])
  end

  it "names the Pro fix on its own line where the host has none, on the package page" do
    import_advisories(osv_record(id: "UBUNTU-CVE-2026-95001", ecosystem: "Ubuntu:26.04:LTS", package: "node-postcss", fixed: nil))
    match
    cells = lambda do
      package_page
      page.css("#package_findings tbody tr").to_h { |tr| [ tr.text[/USN-9386-1|UBUNTU-CVE-2026-95001/], words(tr.at_css("td:nth-child(5)")) ] }
    end
    expect(cells.call).to eq("USN-9386-1" => "No fix for Ubuntu 26.04 LTS Ubuntu Pro (esm-apps): #{pro_fix}", "UBUNTU-CVE-2026-95001" => "No fix for Ubuntu 26.04 LTS")
    ChunkMatch.where.not(pro_pocket: nil).update_all(pro_pocket: "other")
    expect(cells.call["USN-9386-1"]).to eq("No fix for Ubuntu 26.04 LTS Ubuntu Pro: #{pro_fix}")
  end

  it "marks a fix only Ubuntu's triage has, from an ESM pocket (F2)" do
    record = ubuntu_fixture("USN-9386-1").merge("modified" => "2026-12-20T00:00:00Z")
    record["affected"].each { |a| a["ranges"] = [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" } ] } ] }
    import_advisories(record)
    %w[CVE-2023-44270 CVE-2024-55565 CVE-2026-45623].each { |cve_id| TriageEntry.create!(tracker: "ubuntu", release: "esm-apps/resolute", package: "node-postcss", cve_id:, status: "released", fixed_version: pro_fix) }
    match
    pro!(%w[esm-apps])
    tab
    row = page.css("#fix_list tr.pkg-group").find { |tr| tr.text.include?("node-postcss") }
    expect(words(row.css("td").last)).to eq("Upgrade to #{pro_fix} (Pro)")
    package_page
    expect(words(page.at_css("#package_findings tbody td:nth-child(5)"))).to eq("No fix available") # as before: the reason beside it names F2's version
  end

  it "says what was matched by the ecosystem's name, never by a Pro profile's key" do
    report_packages(host, [ [ "bash", "5.2-1", "bash" ] ])
    pro!(%w[esm-apps esm-infra])
    match
    tab
    expect(page.at_css("#no_open_findings").text.squish).to include("1 package matched against 1 Ubuntu:26.04:LTS advisory.")
    AdvisoryImport.delete_all
    match
    [ "/hosts/#{host.id}/vulnerabilities", "/compliance", "/hosts" ].each do |path|
      get path
      expect(response.body).not_to include("+pro"), path
    end
    expect(HostVulnerabilityEvaluation.sole.detail).to eq("No advisory data has been imported for Ubuntu:26.04:LTS.")
  end

  it "sends one statement more for a Pro host's tab, whatever its findings" do
    match
    tab # warm
    plain = count_queries { tab }
    pro!(%w[esm-apps esm-infra])
    expect(count_queries { tab }).to be <= plain + 1
  end

  it "counts a Pro host under Ubuntu 26.04 LTS on the Risk page, and marks a Pro quick win" do
    match
    pro!(%w[esm-apps esm-infra])
    VulnerabilityQuickWins.build!
    get "/risk"
    wins = page.css("#quick_wins li").map { |li| words(li) }
    expect(wins).to contain_exactly(end_with("Ubuntu 26.04 LTS (Pro)").and(include("node-postcss")), end_with("on 1 host · Ubuntu 26.04 LTS").and(include("tar")))
    expect(response.body).not_to include("+pro")
  end
end
