require "rails_helper"

# Ubuntu's statuses in the triage rules, end to end (UB-TRIAGE-RULES #386, FR-2.6, FR-S.7, AC-4.3; ADR 0036 section 5 and
# Amendments 1 and 3; approved mockups docs/mockups/ubuntu/app-vulns.html and words.html): a fix only Ubuntu Pro
# publishes puts the finding in Needs attention as N3, flags it pro_fix, counts it on the host's summary and draws the
# Pro-only fix line; Ubuntu's own statuses, read from its triage rows, decide the rules; and the tab never says Debian.
# Triage rows are created directly (importing a VEX archive needs xz; spec/requests/ubuntu_triage_views_spec.rb does).
RSpec.describe "Ubuntu's statuses in the triage rules", :signed_in, type: :request do
  include ActiveJob::TestHelper

  def ubuntu_os = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }
  def fixture(name) = JSON.parse(Rails.root.join("spec/fixtures/ubuntu/osv/#{name}.json").read)
  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish

  let(:host) do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
    enrolled_host.first.tap do |host|
      record_inventory(host, os: ubuntu_os, kernel_version: "7.0.0-44-generic")
      report_packages(host, [ [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ], [ "matanza", "0.13+ds2-2build1", "matanza" ] ])
    end
  end

  def match = VulnerabilityMatcher.match!([ host.id ], now: Time.current)
  def finding(package) = VulnerabilityFinding.where(host:, package:).sole

  before do
    host
    import_advisories(fixture("USN-9386-1"), fixture("UBUNTU-CVE-2009-3560"))
  end

  it "puts a Pro-only fix in Needs attention as N3, counts it, and draws the Pro-only fix line and its filter" do
    match
    postcss = finding("node-postcss")
    expect([ postcss.bucket, VulnerabilityTriage.rule_for(postcss.bucket_rule), postcss.pro_fix, postcss.fixable ]).to eq([ 2, "N3", true, false ])
    expect(finding("matanza").pro_fix).to be(false)
    expect(HostComplianceSummary.find_by(host_id: host.id).pro_fix_count).to eq(1)

    get "/hosts/#{host.id}/vulnerabilities"
    line = page.at_css("#pro_fix_count")
    expect(words(line)).to start_with("Pro-only fix: 1 1 of the")
    expect(words(line)).to include("a security fix only in Ubuntu Pro, which this host does not have. They are counted in Needs attention, never as fixable.")
    expect(line.at_css("a")["href"]).to include("pro_fix=only").and include("bucket=attention")
    expect(page.text).to include("No security fix for this host without Ubuntu Pro (fixed in 8.5.8+~cs9.3.30-1ubuntu0.1~esm1 for Ubuntu Pro).")
    expect(page.text.squish).to include("Pro-only fix: counted above. Ubuntu's fix is in esm-apps, the ESM service that carries universe's fixes.")
    expect(page.text).not_to include("Debian")

    # On a Pro profile (UB-PRO) the line names what the host lacks: the missing ESM service, or none at all.
    { "Ubuntu:26.04:LTS+pro-infra" => "a security fix in esm-apps, which this host does not have enabled",
      "Ubuntu:26.04:LTS+pro" => "a security fix only outside the ESM services this fleet allows" }.each do |profile, says|
      HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: profile)
      get "/hosts/#{host.id}/vulnerabilities"
      expect(words(page.at_css("#pro_fix_count"))).to include(says), profile
    end
    HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS")

    get "/hosts/#{host.id}/vulnerabilities", params: { state: "open", pro_fix: "only", bucket: "attention" }
    expect(page.at_css("#pro_fix_filter")).to be_present
    expect(page.text).to include("node-postcss")
    expect(page.text).not_to include("matanza")
  end

  it "reads Ubuntu's statuses from the host's own pocket, and the daily re-triage after a Ubuntu change touches Ubuntu hosts only" do
    # A Debian host with a finding on the same CVE: the Ubuntu tracker's change must leave it as it was (test notes).
    debian = debian_host(name: "Debian box", packages: [ [ "expat", "2.7.1-2", "expat" ] ])
    import_advisories(osv_record(id: "DEBIAN-CVE-2009-3560", package: "expat", fixed: nil))
    VulnerabilityMatcher.match!([ debian.id ], now: Time.current)
    debian_before = VulnerabilityFinding.where(host: debian).pluck(:id, :bucket, :bucket_rule, :updated_at)
    expect(debian_before.size).to eq(1)

    statuses = { "ignored" => [ 2, "N3" ], "deferred" => [ 3, "L4" ], "dne" => [ 4, "I3" ], "needed" => [ 3, "L5" ] }
    statuses.each_with_index do |(status, expected), i|
      TriageEntry.where(tracker: "ubuntu").delete_all
      TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "matanza", cve_id: "CVE-2009-3560", status:,
                          reason: ("cmake 3.20.5 and forward uses expat 2.2.10+." if status == "ignored"))
      if i.zero?
        match
      else # as the Ubuntu triage import records it (UB-TRIAGE-SOURCE): only the changed CVE's chunks are re-triaged
        TriageSignalChange.record!(:tracker, cve_ids: %w[CVE-2009-3560], tracker: "ubuntu")
        perform_evaluation_jobs { EvaluationRun.start!("triage", { "reason" => "daily" }) }
      end
      matanza = finding("matanza")
      expect([ matanza.bucket, VulnerabilityTriage.rule_for(matanza.bucket_rule) ]).to eq(expected), status
      get "/hosts/#{host.id}/vulnerabilities", params: { state: "open" }
      expect(page.text).not_to include("Debian"), status # Needs attention, Low risk and Ignorable, with their notes
      expect(page.text).to include("Ubuntu or this host's own state says it does not apply here") if status == "dne"
    end
    expect(VulnerabilityFinding.where(host: debian).pluck(:id, :bucket, :bucket_rule, :updated_at)).to eq(debian_before)
  end

  it "never flags a finding the archive fixes: Ubuntu's triage released in resolute is F2, not a Pro-only fix" do
    %w[CVE-2023-44270 CVE-2024-55565 CVE-2026-45623].each do |cve_id| # every CVE of USN-9386-1
      TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "node-postcss", cve_id:, status: "released", fixed_version: "8.5.8+~cs9.3.30-1ubuntu0.2")
    end
    match
    postcss = finding("node-postcss")
    expect([ VulnerabilityTriage.rule_for(postcss.bucket_rule), postcss.pro_fix ]).to eq([ "F2", false ])
    expect(HostComplianceSummary.find_by(host_id: host.id).pro_fix_count).to eq(0)
    get "/hosts/#{host.id}/vulnerabilities"
    expect(page.at_css("#pro_fix_count")).to be_nil
    expect(page.text).to include("Ubuntu's triage says it is fixed for 26.04 in 8.5.8+~cs9.3.30-1ubuntu0.2")
    expect(page.text).not_to include("Debian") # Fix available, its section note and the score note
    # A flagged finding a host rule moved out of Needs attention is not counted, so the filter does not list it either.
    VulnerabilityFinding.where(id: postcss.id).update_all(pro_fix: true)
    get "/hosts/#{host.id}/vulnerabilities", params: { state: "open" }
    expect(page.text).to include("USN-9386-1")
    get "/hosts/#{host.id}/vulnerabilities", params: { state: "open", pro_fix: "only" }
    expect(page.at_css("#pro_fix_filter")).to be_present
    expect(page.text).not_to include("USN-9386-1")
  end

  def ubuntu_import(at) = TriageImport.create!(tracker: "ubuntu", origin: "file", source: "vex", state: "succeeded",
                                               releases: UbuntuTriage.pockets("resolute"), started_at: at, finished_at: at)

  it "keeps using stale Ubuntu triage data, and says it is out of date (B1)" do
    TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "matanza", cve_id: "CVE-2009-3560", status: "ignored")
    ubuntu_import(30.days.ago)
    match
    expect(VulnerabilityTriage.rule_for(finding("matanza").bucket_rule)).to eq("N3")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(page.at_css("#triage_stale").text.squish).to start_with("Ubuntu's triage is out of date")
    expect(page.text.squish).to include("Ubuntu's triage data is out of date")
  end

  it "says the host is not checked against Ubuntu's triage while none was imported, and still uses the rows it has" do
    TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "matanza", cve_id: "CVE-2009-3560", status: "ignored")
    match
    expect(VulnerabilityTriage.rule_for(finding("matanza").bucket_rule)).to eq("N3")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(page.text.squish).to include("not checked against Ubuntu's triage")
  end

  it "never reads an ESM pocket's row on a host without Ubuntu Pro" do
    TriageEntry.create!(tracker: "ubuntu", release: "esm-apps/resolute", package: "matanza", cve_id: "CVE-2009-3560", status: "not_affected")
    match
    expect(VulnerabilityTriage.rule_for(finding("matanza").bucket_rule)).not_to eq("I3")
  end

  let(:postcss_cves) { %w[CVE-2023-44270 CVE-2024-55565 CVE-2026-45623] } # every CVE of USN-9386-1

  # The host is on this profile, everywhere its os is read (UB-PRO #389 is what sets a Pro one).
  def on_profile(ecosystem) = allow(Ecosystems).to(receive(:for_os).and_wrap_original { |original, os| original.call(os) && ecosystem })
  def triage_run(reason) = perform_evaluation_jobs { EvaluationRun.start!("triage", { "reason" => reason }) }
  def list_in_kev(cve_id) = KevEntry.create!(cve_id:, date_added: Date.current)
  def score_high(cve_id) = EpssScore.create!(cve_id:, score: 0.31, percentile: 0.97, band: "high", score_date: Date.current)
  def pro_fix_count = HostComplianceSummary.find_by(host_id: host.id).pro_fix_count
  def pro_state(package = "node-postcss")
    f = VulnerabilityFinding.find_by!(host:, package:)
    [ f.bucket_rule && VulnerabilityTriage.rule_for(f.bucket_rule), f.pro_fix, pro_fix_count ]
  end

  describe "a Pro-only finding through a re-triage" do
    it "stays N3 and counted after a tracker and an EPSS change on its CVE, and is N1 only while CISA lists it" do
      match
      expect(pro_state).to eq([ "N3", true, 1 ])

      TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "node-postcss", cve_id: postcss_cves.first, status: "needed", priority: "medium")
      EpssScore.create!(cve_id: postcss_cves.first, score: 0.01, percentile: 0.2, band: "normal", score_date: Date.current)
      TriageSignalChange.record!(:tracker, cve_ids: postcss_cves.first(1), tracker: "ubuntu")
      TriageSignalChange.record!(:epss, cve_ids: postcss_cves.first(1))
      triage_run("daily")
      expect(TriageSignalChange.count).to eq(0) # the run read both changes
      expect(pro_state).to eq([ "N3", true, 1 ])

      listed = list_in_kev(postcss_cves.last)
      TriageSignalChange.record!(:kev, cve_ids: postcss_cves.last(1))
      triage_run("kev")
      expect(pro_state).to eq([ "N1", true, 1 ])

      listed.destroy!
      TriageSignalChange.record!(:kev, cve_ids: postcss_cves.last(1))
      triage_run("kev")
      expect(pro_state).to eq([ "N3", true, 1 ])
    end
  end

  describe "the pro_fix flag and its count, as a finding changes" do
    def tracker_change = TriageSignalChange.record!(:tracker, cve_ids: postcss_cves, tracker: "ubuntu")

    # USN-9386-1 as an advisory of the archive with no fix there, with or without its Ubuntu Pro entries.
    def usn(pro:, modified:)
      fixture("USN-9386-1").tap do |record|
        record["modified"] = modified
        record["affected"].reject! { |a| a.dig("package", "ecosystem").include?("Pro") } unless pro
        record["affected"] << { "package" => { "ecosystem" => "Ubuntu:26.04:LTS", "name" => "node-postcss" },
                                "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" } ] } ] }
      end
    end

    it "clears when Ubuntu releases the fix in resolute (F2), and returns when it is withdrawn" do
      match
      expect(pro_state).to eq([ "N3", true, 1 ])
      postcss_cves.each do |cve_id|
        TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "node-postcss", cve_id:, status: "released", fixed_version: "8.5.8+~cs9.3.30-1ubuntu0.2")
      end
      tracker_change
      triage_run("daily")
      expect(pro_state).to eq([ "F2", false, 0 ])
      TriageEntry.where(tracker: "ubuntu").delete_all
      tracker_change
      triage_run("daily")
      expect(pro_state).to eq([ "N3", true, 1 ])
    end

    it "follows the advisory's Pro fix while the bucket and rule stay as they are" do
      TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "node-postcss", cve_id: postcss_cves.first, status: "ignored") # N3 without a Pro fix too
      { "2026-12-03T00:00:00Z" => false, "2026-12-04T00:00:00Z" => true, "2026-12-05T00:00:00Z" => false }.each do |modified, pro|
        import_advisories(usn(pro:, modified:))
        match
        expect(pro_state).to eq([ "N3", pro, pro ? 1 : 0 ]), modified
      end
    end

    it "is put right by a re-triage that changes nothing else (a flag still at 20261219386001's default)" do
      match
      VulnerabilityFinding.where(host:).update_all(pro_fix: false)
      expect(pro_fix_count).to eq(0)
      VulnerabilityMatcher.retriage!([ host.id ], advisory_ids: [ finding("node-postcss").advisory_id ])
      expect(pro_state).to eq([ "N3", true, 1 ])
    end

    it "is set from a verdict stored before its base was computed" do
      match
      ChunkMatch.where(package: "node-postcss").update_all(base_bucket: nil, base_rule: nil, kev: nil)
      VulnerabilityFinding.where(host:).update_all(bucket: nil, bucket_rule: nil, kev: nil, pro_fix: false)
      match
      expect(pro_state).to eq([ "N3", true, 1 ])
    end

    it "clears when the finding resolves: its package removed, or the advisory no longer naming it" do
      match
      report_packages(host, [ [ "matanza", "0.13+ds2-2build1", "matanza" ] ])
      match
      expect(finding("node-postcss")).to have_attributes(state: "resolved", resolution: "removed")
      expect(pro_state).to eq([ nil, false, 0 ])

      report_packages(host, [ [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ] ])
      match
      expect(finding("node-postcss").state).to eq("reopened")
      expect(pro_state).to eq([ "N3", true, 1 ])
      record = fixture("USN-9386-1").merge("modified" => "2026-12-05T00:00:00Z")
      record["affected"].each { |a| a["package"]["name"] = "node-other" }
      import_advisories(record)
      match
      expect(finding("node-postcss")).to have_attributes(state: "resolved", resolution: "not_affected")
      expect(pro_state).to eq([ nil, false, 0 ])
    end
  end

  describe "where a Pro-only finding is said to be counted" do
    let(:pocket_note) { "Ubuntu's fix is in esm-apps, the ESM service that carries universe's fixes." }

    it "says \"counted above\" only on the open list, under the line that counts it; the All view and the package page name the ESM service alone" do
      match
      get "/hosts/#{host.id}/vulnerabilities"
      expect(page.at_css("#pro_fix_count")).to be_present
      expect(page.css("#attention_list .reason + .state-note").map { |n| words(n) }).to eq([ "Pro-only fix: counted above. #{pocket_note}" ])

      get "/hosts/#{host.id}/vulnerabilities", params: { state: "all" }
      expect(page.at_css("#pro_fix_count")).to be_nil
      expect(page.css("#attention_list .reason + .state-note").map { |n| words(n) }).to eq([ pocket_note ])

      get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "node-postcss" }
      expect(page.css("#package_findings .reason + .state-note").map { |n| words(n) }).to eq([ pocket_note ])
      expect(page.text).not_to include("counted above")

      # A fix outside the ESM services has no service to name, so away from the count there is no note at all.
      ChunkMatch.where(package: "node-postcss").update_all(pro_pocket: "other")
      get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "node-postcss" }
      expect(page.text).to include("Fixed only outside the ESM services this fleet allows")
      expect(page.css("#package_findings .reason + .state-note")).to be_empty
    end

    it "lists only the package's Pro-only findings on its page under the filter" do
      import_advisories(osv_record(id: "UBUNTU-CVE-2026-95001", ecosystem: "Ubuntu:26.04:LTS", package: "node-postcss", fixed: nil))
      match
      listed = -> { page.css("#package_findings tbody tr").map { |tr| tr.text[/USN-9386-1|UBUNTU-CVE-2026-95001/] } }
      get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "node-postcss" }
      expect(listed.call).to contain_exactly("USN-9386-1", "UBUNTU-CVE-2026-95001")
      get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "node-postcss", state: "open", pro_fix: "only" }
      expect(listed.call).to eq([ "USN-9386-1" ])
      expect(page.text).to include("only fix in Ubuntu Pro, which this host cannot install")
    end
  end

  # Owner, 2026-12-21: an N1 or N2 finding whose only fix is in Ubuntu Pro also shows that Pro fix's control.
  describe "the suggested controls of a known or likely exploited finding" do
    let(:n1) { "Attackers are using this flaw. Until the package can be replaced or fixed, limit who can reach it: stop or disable the service if nothing needs it, restrict it to the hosts that must use it with a firewall rule, and watch its logs. (N1)" }
    let(:n2_start) { "Exploitation is likely soon. Restrict network access to the package's service to the hosts that need it, or stop it if nothing does" }
    let(:pro_only) { "Its fix is only in Ubuntu Pro. Attach Ubuntu Pro with esm-infra and esm-apps (op-works' baseline allows it), or remove the package, or keep it away from untrusted input." }
    let(:pro_service) { "Its fix is in an ESM service this host does not have enabled. Enable that service (the op-works baseline enables both esm-infra and esm-apps), or remove the package, or keep it away from untrusted input." }
    let(:pro_other) { "Its only fix is published outside the ESM services this fleet allows, so this host cannot install it. Plan to replace or remove the package; until then keep it away from untrusted input." }

    def controls
      get "/hosts/#{host.id}/vulnerabilities"
      page.css("#controls li").map { |li| words(li) }
    end

    it "adds the Pro control on a standard host, and drops only N2's wait for a fix" do
      listed = list_in_kev(postcss_cves.first)
      match
      expect(pro_state.first).to eq("N1")
      expect(controls).to eq([ n1, "#{pro_only} (N1)" ])

      listed.destroy!
      score_high(postcss_cves.first)
      VulnerabilityMatcher.match_again!
      expect(pro_state.first).to eq("N2")
      expect(controls).to eq([ "#{n2_start}. (N2)", "#{pro_only} (N2)" ])

      ChunkMatch.where(package: "node-postcss").update_all(pro_pocket: "other")
      expect(controls).to eq([ "#{n2_start}. (N2)", "#{pro_other} (N2)" ])
    end

    it "adds the missing service's control on a host with only the other ESM service" do
      on_profile("Ubuntu:26.04:LTS+pro-infra")
      listed = list_in_kev(postcss_cves.first)
      match
      expect(pro_state.first).to eq("N1")
      expect(controls).to eq([ n1, "#{pro_service} (N1)" ])

      listed.destroy!
      score_high(postcss_cves.first)
      VulnerabilityMatcher.match_again!
      expect(pro_state.first).to eq("N2")
      expect(controls).to eq([ "#{n2_start}. (N2)", "#{pro_service} (N2)" ])
    end

    %w[Ubuntu:26.04:LTS Ubuntu:26.04:LTS+pro-infra].each do |profile|
      it "leaves a finding with no Pro fix as it was on #{profile}, even one Ubuntu will not fix" do
        on_profile(profile)
        report_packages(host, [ [ "matanza", "0.13+ds2-2build1", "matanza" ] ])
        TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "matanza", cve_id: "CVE-2009-3560", status: "ignored")
        listed = list_in_kev("CVE-2009-3560")
        match
        expect(pro_state("matanza")).to eq([ "N1", false, 0 ])
        expect(controls).to eq([ n1 ])

        listed.destroy!
        score_high("CVE-2009-3560")
        VulnerabilityMatcher.match_again!
        expect(pro_state("matanza")).to eq([ "N2", false, 0 ])
        expect(controls).to eq([ "#{n2_start}, and check again when Ubuntu publishes a fix. (N2)" ])
      end
    end

    it "keeps N2's wait for a fix while another N2 finding listed has none, and names only the rules each control is for" do
      score_high(postcss_cves.first)
      score_high("CVE-2009-3560")
      match
      expect([ pro_state.first, pro_state("matanza").first ]).to eq(%w[N2 N2])
      expect(controls).to eq([ "#{n2_start}, and check again when Ubuntu publishes a fix. (N2)", "#{pro_only} (N2)" ])

      list_in_kev("CVE-2009-3560")
      VulnerabilityMatcher.match_again!
      expect(controls).to eq([ n1, "#{n2_start}. (N2)", "#{pro_only} (N2)" ])
    end

    # A move to a release outside the fleet profile, before the next match (the evaluation still names 26.04) and after it
    # (it names no profile, and the open findings stay; review of #467).
    [ false, true ].each do |matched|
      describe "on a host moved to an unsupported release, #{matched ? 'and matched again' : 'not matched yet'}" do
        let(:ignored) { "Ubuntu will not fix this package in this release. Plan to replace or remove it; until then keep it away from untrusted files, networks and input." }

        # The notices above them name the fleet profile's releases, and every release's advisory freshness.
        def sections = page.at_css("#bucket_sections").text.squish

        def move(matched)
          record_inventory(host, os: ubuntu_os.merge("version_id" => "27.04"))
          match if matched
          expect(HostVulnerabilityEvaluation.find_by(host:).ecosystem).to eq(matched ? nil : "Ubuntu:26.04:LTS")
        end

        it "shows every kind of Pro control for a flagged N2, and Ubuntu's own without the flag" do
          score_high(postcss_cves.first)
          match
          move(matched)
          expect(controls).to eq([ "#{n2_start}. (N2)", "#{pro_only} (N2)", "#{pro_service} (N2)", "#{pro_other} (N2)" ])
          expect(sections).not_to include("Debian")
          VulnerabilityFinding.where(host:, package: "node-postcss").update_all(pro_fix: false)
          expect(controls).to eq([ "#{n2_start}, and check again when Ubuntu publishes a fix. (N2)" ])
        end

        it "shows a flagged N3 the Pro controls only" do
          match
          move(matched)
          expect(pro_state).to eq([ "N3", true, 1 ])
          expect(controls).to eq([ "#{pro_only} (N3)", "#{pro_service} (N3)", "#{pro_other} (N3)" ])
        end

        it "shows an N3 Ubuntu ignores that control only" do
          report_packages(host, [ [ "matanza", "0.13+ds2-2build1", "matanza" ] ])
          TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "matanza", cve_id: "CVE-2009-3560", status: "ignored")
          match
          move(matched)
          expect(pro_state("matanza")).to eq([ "N3", false, 0 ])
          expect(controls).to eq([ "#{ignored} (N3)" ])
        end

        it "names Ubuntu, never Debian, in every section, the All view and the package page" do
          { "deferred" => "Ubuntu deferred the fix, or rates it negligible", "dne" => "Ubuntu or this host's own state says it does not apply here" }.each do |status, words|
            TriageEntry.where(tracker: "ubuntu").delete_all
            TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "matanza", cve_id: "CVE-2009-3560", status:)
            record_inventory(host, os: ubuntu_os)
            VulnerabilityMatcher.match_again!
            move(matched)
            [ {}, { state: "all" } ].each do |params|
              get "/hosts/#{host.id}/vulnerabilities", params: params
              expect(sections).to include(words)
              expect(sections).not_to include("Debian")
            end
            get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "matanza" }
            expect(page.css("#package_findings tbody tr").size).to eq(1)
            expect(page.css("#package_summary, #package_findings").text).not_to include("Debian")
          end
        end

        it "still names the missing ESM service in the Pro-only fix line of a host that had the other" do
          on_profile("Ubuntu:26.04:LTS+pro-infra")
          match
          allow(Ecosystems).to receive(:for_os).and_return(nil)
          match if matched
          get "/hosts/#{host.id}/vulnerabilities"
          expect(words(page.at_css("#pro_fix_count"))).to include("a security fix in esm-apps, which this host does not have enabled")
        end
      end
    end

    it "keeps Debian's control for a Debian host moved to an unsupported release and matched again" do
      debian = debian_host(name: "Debian box", packages: [ [ "expat", "2.7.1-2", "expat" ] ])
      import_advisories(osv_record(id: "DEBIAN-CVE-2026-95002", package: "expat", fixed: nil))
      TriageEntry.create!(tracker: "debian", release: "trixie", package: "expat", cve_id: "CVE-2026-95002", status: "open", urgency: "end-of-life")
      VulnerabilityMatcher.match!([ debian.id ])
      record_inventory(debian, os: { "id" => "debian", "version_id" => "14" })
      VulnerabilityMatcher.match!([ debian.id ])
      get "/hosts/#{debian.id}/vulnerabilities"
      expect(page.css("#controls li").map { |li| words(li) })
        .to eq([ "Debian no longer fixes this package in this release. Plan to remove or replace it; meanwhile keep it off untrusted networks and away from untrusted input. (N3)" ])
    end
  end
end
