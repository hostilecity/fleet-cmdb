require "rails_helper"
require "rake"

# bin/rails advisories:import, advisories:refresh, and advisories:status (P2-S10, P2-S13).
RSpec.describe "advisories rake tasks" do
  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "advisories:import" } }

  def run(task, env = {})
    Rake::Task[task].reenable
    original = env.keys.to_h { |key| [ key, ENV[key] ] }
    env.each { |key, value| ENV[key] = value }
    output = StringIO.new
    $stdout = output
    Rake::Task[task].invoke
    output.string
  ensure
    $stdout = STDOUT
    original&.each { |key, value| ENV[key] = value }
  end

  it "imports a directory, printing the counts and each malformed record, audited with the system actor" do
    output = run("advisories:import", "FILE" => AdvisoryHelpers::OSV_FIXTURES.to_s)
    expect(output).to include("osv: 4 records, 2 added, 0 updated, 0 unchanged, 0 older than stored, 1 for other ecosystems, 0 withdrawn, 1 malformed (0 oversized).",
                              "2 reference URLs were not http or https and were dropped.", "  malformed: malformed.json is not valid JSON")
    expect(AdvisoryImport.sole).to have_attributes(origin: "file", full: false)
    expect(AuditEntry.sole).to have_attributes(action: "advisory.imported", actor_type: "system")
  end

  # UB-OSV: Canonical's tar.xz archive offline, read by the bounded reader, keeping only the Ubuntu feed's ecosystems.
  it "imports a tar.xz archive with FEED=ubuntu, and refuses an unknown FEED" do
    allow(VulnerabilityMatchJob).to receive(:after_import)
    path = ubuntu_archive("osv/usn/USN-8477-1.json" => ubuntu_fixture("USN-8477-1"), "osv/lsn/LSN-0122-1.json" => ubuntu_fixture("LSN-0122-1"),
                          "osv/usn/DSA-1-1.json" => osv_record(id: "DSA-1-1"))
    output = run("advisories:import", "FEED" => "ubuntu", "FILE" => path.to_s, "FULL" => "1")
    expect(output).to include("osv-all.tar.xz: 3 records, 1 added", "1 for other ecosystems", "0 malformed (0 oversized)", "1 Livepatch notices skipped")
    expect(AdvisoryImport.sole).to have_attributes(feed: "ubuntu", full: true, ecosystems: [ "Ubuntu:26.04:LTS" ])
    expect(Advisory.pluck(:advisory_id)).to eq([ "USN-8477-1" ])
    expect { expect { run("advisories:import", "FEED" => "suse", "FILE" => path.to_s) }.to output(/FEED must be one of debian, ubuntu/).to_stderr }.to raise_error(SystemExit)
    broken = tar_xz_file(compressed: "\xFD7zXZ\x00junk".b)
    expect { expect { run("advisories:import", "FEED" => "ubuntu", "FILE" => broken.to_s) }.to output(/Nothing imported: osv-all.tar.xz/).to_stderr }.to raise_error(SystemExit)
    expect(AdvisoryImport.order(:id).last).to have_attributes(feed: "ubuntu", state: "failed")
  end

  it "marks a complete archive as full with FULL=1, and lists a malformed record's id" do
    stub_const("Advisories::Import::PROBLEM_LIMIT", 1)
    zip = osv_zip("a.json" => osv_record(id: "DSA-1-1"), "b.json" => osv_record(id: "DSA-2-1", package: "Bad"), "c.json" => "x")
    output = run("advisories:import", "FILE" => zip.to_s, "FULL" => "1")
    expect(output).to include("  malformed: b.json (DSA-2-1) has affected[0] with an invalid package name", "(only the first 1 are listed)")
    expect(AdvisoryImport.sole.full).to be(true)
  end

  it "imports nothing from unreadable input, records the failure, and explains usage" do
    expect { expect { run("advisories:import", "FILE" => "/nonexistent/all.zip") }.to output(/Nothing imported: all.zip is not a file or directory/).to_stderr }
      .to raise_error(SystemExit)
    expect(AdvisoryImport.sole).to have_attributes(state: "failed", reason: "all.zip is not a file or directory")
    expect { expect { run("advisories:import", "FILE" => nil) }.to output(/Usage/).to_stderr }.to raise_error(SystemExit)
  end

  # Owner decision on #129: a full import by hand is guarded like the feed, and needs ALLOW_WITHDRAWALS naming the
  # counts to withdraw more than the thresholds allow.
  describe "the withdrawal guard" do
    before { import_advisories(*(1..5).map { |i| osv_record(id: "DSA-#{i}-1") }, full: true) }

    let(:zip) { osv_zip("a.json" => osv_record(id: "DSA-1-1")) }

    it "refuses a full import that would withdraw too many, with the counts and the exact allowance, recording and auditing them" do
      expect { expect { run("advisories:import", "FILE" => zip.to_s, "FULL" => "1") }.to output(
        %r{Nothing imported: this full import would mark advisories withdrawn.*\n  Debian:13: 4 of 5 current advisories \(1 records in the import\)\nIf that is right, run it again with ALLOW_WITHDRAWALS=Debian:13:4 bin/rails advisories:import FILE=#{Regexp.escape(zip.to_s)} FULL=1}
      ).to_stderr }.to raise_error(SystemExit)
      refused = AdvisoryImport.order(:id).last
      expect(refused).to have_attributes(state: "held_back", full: true)
      expect(refused.counts["would_withdraw"]).to eq("Debian:13" => { "withdraw" => 4, "current" => 5, "records" => 1 })
      expect(AuditEntry.where(action: "advisory.import_held_back").sole.changeset["would_withdraw"]).to be_present
      expect(Advisory.current.count).to eq(5)
    end

    it "imports with an allowance that covers the counts, and refuses one that does not or cannot be read" do
      expect { expect { run("advisories:import", "FILE" => zip.to_s, "FULL" => "1", "ALLOW_WITHDRAWALS" => "Debian:13:3") }.to output(/ALLOW_WITHDRAWALS=Debian:13:4/).to_stderr }
        .to raise_error(SystemExit)
      expect { expect { run("advisories:import", "FILE" => zip.to_s, "FULL" => "1", "ALLOW_WITHDRAWALS" => "Debian:13") }.to output(/must be ecosystem:count pairs/).to_stderr }
        .to raise_error(SystemExit)
      expect(Advisory.current.count).to eq(5)

      output = run("advisories:import", "FILE" => zip.to_s, "FULL" => "1", "ALLOW_WITHDRAWALS" => "Debian:13:4, Other:1:2")
      expect(output).to include("4 withdrawn")
      expect(Advisory.current.pluck(:advisory_id)).to eq([ "DSA-1-1" ])
    end

    it "parses an allowance whose ecosystem name has colons in it" do
      expect(AdvisoriesTask.allowance("Debian:13:41,Some:Distro:9:3")).to eq("Debian:13" => 41, "Some:Distro:9" => 3)
      expect(AdvisoriesTask.allowance(nil)).to eq({})
    end
  end


  describe "refresh" do
    around do |example|
      saved = Advisories.config.feed_url
      Advisories.config.feed_url = "https://advisories.example.org/all.zip"
      example.run
    ensure
      Advisories.config.feed_url = saved
    end

    it "refreshes from the feed now, and says when the feed has not changed" do
      stub_request(:get, "https://advisories.example.org/all.zip").to_return(status: 200, body: osv_zip("a.json" => osv_record(id: "DSA-1-1")).binread, headers: { "ETag" => "x" })
      expect(run("advisories:refresh")).to include("advisories.example.org/all.zip: 1 records, 1 added")
      stub_request(:get, "https://advisories.example.org/all.zip").to_return(status: 304)
      expect(run("advisories:refresh")).to eq("advisories.example.org/all.zip: not modified since the last refresh.\n")
    end

    it "refuses a refresh that would withdraw too many advisories with the counts, then imports it with ALLOW_WITHDRAWALS (review of #129)" do
      import_advisories(*(1..5).map { |i| osv_record(id: "DSA-#{i}-1") }, full: true, origin: "feed", source: "advisories.example.org/all.zip")
      stub_request(:get, "https://advisories.example.org/all.zip").to_return(status: 200, body: osv_zip("a.json" => osv_record(id: "DSA-1-1")).binread)
      expect { expect { run("advisories:refresh") }.to output(/Debian:13: 4 of 5 current advisories.*ALLOW_WITHDRAWALS=Debian:13:4 bin\/rails advisories:refresh/m).to_stderr }
        .to raise_error(SystemExit)
      expect(Advisory.current.count).to eq(5)
      expect(run("advisories:refresh", "ALLOW_WITHDRAWALS" => "Debian:13:4")).to include("4 withdrawn")
      expect(Advisory.current.count).to eq(1)
    end

    it "says why a refresh failed, and when no feed is configured" do
      stub_request(:get, "https://advisories.example.org/all.zip").to_return(status: 404)
      expect { expect { run("advisories:refresh") }.to output(/Refresh failed: the advisory feed at advisories.example.org answered HTTP 404/).to_stderr }.to raise_error(SystemExit)
      # recorded and audited like the job's last attempt, so advisories:status shows it (review of #103)
      expect(AdvisoryImport.sole).to have_attributes(state: "failed", origin: "feed", reason: "the advisory feed at advisories.example.org answered HTTP 404")
      expect(AuditEntry.sole.action).to eq("advisory.import_failed")
      Advisories.config.feed_url = nil
      expect(run("advisories:refresh")).to include("The Debian advisory feed is not configured (FLEET_ADVISORY_FEED_URL is empty)")
    end

    it "is not held back by a manual refresh's cool-down, and starts one itself (P2-S15)" do
      stub_request(:get, "https://advisories.example.org/all.zip").to_return(status: 200, body: osv_zip("a.json" => osv_record(id: "DSA-1-1")).binread)
      operator = create(:operator)
      expect(Advisories::ManualRefresh.request!(actor: operator)).to be_accepted
      expect(run("advisories:refresh")).to include("1 records, 1 added")
      expect(AdvisoryRefreshAttempt.order(:id).pluck(:kind)).to eq(%w[manual task])
      task_started = AdvisoryRefreshAttempt.order(:id).last.started_at
      expect(Advisories::ManualRefresh.request!(actor: operator, now: task_started + 4.minutes))
        .to have_attributes(accepted?: false, next_allowed_at: task_started + 5.minutes)
    end
  end

  it "shows each ecosystem's freshness and the last import, then each release's Debian triage (P2-S16)" do
    never = %w[bookworm forky sid trixie].map { |r| "Debian triage, #{r}: never imported (older than 48 hours), 0 entries\n" }.join
    # Each tracker's (UB-TRACKERS): Ubuntu's has a source since UB-TRIAGE-SOURCE, so it is never imported yet.
    ubuntu_triage = "Ubuntu triage, resolute: never imported (older than 48 hours), 0 entries\n"
    debian = Advisories::Feeds.for("debian").source
    ubuntu = Advisories::Feeds.for("ubuntu").source
    expect(run("advisories:status")).to eq("Debian:13: never refreshed (older than 48 hours), 0 advisories\n" \
                                           "Ubuntu:26.04:LTS: never refreshed (older than 48 hours), 0 advisories\n" \
                                           "Debian feed, from #{debian}: never imported\nUbuntu feed, from #{ubuntu}: never imported\n#{never}#{ubuntu_triage}")
    travel_to(Time.utc(2026, 11, 6, 12)) do
      import_advisories(osv_record(id: "DSA-1-1"), full: true, source: "all.zip")
      import_triage(tracker_document("curl" => { "CVE-2026-0001" => { "trixie" => tracker_release } }))
    end
    travel_to(Time.utc(2026, 11, 6, 13)) do
      Advisories::Import.record_failure(origin: "feed", source: "example.org/all.zip", reason: "the advisory feed at example.org answered HTTP 500")
      saved = Advisories.config.ubuntu_feed_url
      Advisories.config.ubuntu_feed_url = nil
      expect(run("advisories:status")).to eq("Debian:13: last updated 2026-11-06T12:00:00Z, 1 advisories\n" \
                                              "Ubuntu:26.04:LTS: never refreshed (older than 48 hours), 0 advisories\n" \
                                              "Debian feed, from #{debian}: last import failed 2026-11-06T13:00:00Z from example.org/all.zip: the advisory feed at example.org answered HTTP 500\n" \
                                              "Ubuntu feed, turned off (FLEET_UBUNTU_ADVISORY_FEED_URL is empty): never imported\n" \
                                              "Debian triage, bookworm: last updated 2026-11-06T12:00:00Z, 0 entries\n" \
                                              "Debian triage, forky: last updated 2026-11-06T12:00:00Z, 0 entries\n" \
                                              "Debian triage, sid: last updated 2026-11-06T12:00:00Z, 0 entries\n" \
                                              "Debian triage, trixie: last updated 2026-11-06T12:00:00Z, 1 entries\n#{ubuntu_triage}")
      # A Ubuntu triage import is listed by its own tracker, with the rows of every pocket of the release.
      TriageImport.create!(tracker: "ubuntu", origin: "file", source: "vex", state: "succeeded", releases: UbuntuTriage.pockets("resolute"), started_at: Time.current, finished_at: Time.current)
      TriageEntry.create!(tracker: "ubuntu", release: "esm-apps/resolute", package: "node-postcss", cve_id: "CVE-2023-44270", status: "not_affected")
      expect(run("advisories:status")).to end_with("Debian triage, trixie: last updated 2026-11-06T12:00:00Z, 1 entries\n" \
                                                   "Ubuntu triage, resolute: last updated 2026-11-06T13:00:00Z, 1 entries\n")
    ensure
      Advisories.config.ubuntu_feed_url = saved
    end
  end

  # P2-S16: Debian's triage, by hand (a server without internet access) or from the tracker now.
  describe "triage_import and triage_refresh" do
    let(:sample) { DebianTrackerHelpers::FIXTURES.join("sample.json").to_s }
    let(:url) { "https://security-tracker.example.org/tracker/data/json" }

    before { hosts_on("12", "13", "14", nil) }

    around do |example|
      saved = DebianTriage.config.tracker_url
      DebianTriage.config.tracker_url = url
      example.run
    ensure
      DebianTriage.config.tracker_url = saved
    end

    it "imports a file, printing the counts per release and each malformed entry, audited with the system actor" do
      output = run("advisories:triage_import", "FILE" => sample)
      expect(output).to include("sample.json: 3 source packages, 5 entries (1 not CVE ids), 3 malformed, 1 for releases no active host reports.",
                                "  trixie: 3 entries in the file, 0 stored before, 0 dropped, replaced",
                                "  malformed: openssl CVE-2026-90012 is not an object with a releases object", "  malformed: Not A Package is not a valid source package name")
      expect(TriageImport.sole).to have_attributes(origin: "file", source: "sample.json", state: "succeeded")
      expect(AuditEntry.where("action LIKE 'advisory.%'").sole).to have_attributes(action: "advisory.triage_imported", actor_type: "system")
    end

    it "holds back a truncated file with the counts and the exact allowance, then imports it with ALLOW_DROPS" do
      run("advisories:triage_import", "FILE" => sample)
      empty = tracker_file("{}").to_s
      expect { expect { run("advisories:triage_import", "FILE" => empty) }.to output(
        /Held back: the document would drop 1 of 1 stored bookworm entries.*\nIf that is right, run it again with ALLOW_DROPS=bookworm:1,forky:1,sid:1,trixie:3 bin\/rails advisories:triage_import FILE=#{Regexp.escape(empty)}/m
      ).to_stderr }.to raise_error(SystemExit)
      expect(TriageEntry.count).to eq(6)
      expect { expect { run("advisories:triage_import", "FILE" => empty, "ALLOW_DROPS" => "trixie") }.to output(/ALLOW_DROPS must be release:count pairs separated by commas, such as trixie:120/).to_stderr }
        .to raise_error(SystemExit)
      expect(run("advisories:triage_import", "FILE" => empty, "ALLOW_DROPS" => "bookworm:1,forky:1,sid:1,trixie:3")).to include("trixie: 0 entries in the file, 3 stored before, 3 dropped, replaced")
      expect(TriageEntry.count).to eq(0)
    end

    it "deletes a release taken out of the table and says so", triage_releases: { [ "debian", "13" ] => "trixie" } do
      TriageEntry.create!(tracker: "debian", release: "bookworm", package: "curl", cve_id: "CVE-2026-0001", status: "open")
      expect(run("advisories:triage_import", "FILE" => sample)).to include("  bookworm: not imported (no longer in the release table), 1 entries deleted")
    end

    it "drops a release no active host reports, and says when no active host reports any" do
      run("advisories:triage_import", "FILE" => sample)
      Host.find_each { |host| host.retire!(actor: Audit::SYSTEM) unless host.inventory.stable.dig("os", "version_id") == "13" }
      expect(run("advisories:triage_import", "FILE" => sample)).to include("  bookworm: not imported (no active host reports it), 1 entries deleted")
      Host.active.find_each { |host| host.retire!(actor: Audit::SYSTEM) }
      expect(run("advisories:triage_import", "FILE" => sample))
        .to start_with("sample.json: no active host reports a release in the release table (config/triage_releases.yml), so nothing was imported.\n")
    end

    # UB-TRACKERS: TRACKER= names the tracker. Both have an importer since UB-TRIAGE-SOURCE, so a tracker with no source is
    # drawn with Ubuntu taken out of SOURCED (option B of owner decision 2).
    it "takes TRACKER=, importing Debian's and refusing a tracker this server has no source for, or an unknown one" do
      stub_const("DebianTriage::Trackers::SOURCED", %w[debian])
      expect(run("advisories:triage_import", "FILE" => sample, "TRACKER" => "debian")).to include("  trixie: 3 entries in the file")
      expect { expect { run("advisories:triage_import", "FILE" => sample, "TRACKER" => "ubuntu") }.to output(/Ubuntu's triage is not available: this server has no triage source for it yet/).to_stderr }
        .to raise_error(SystemExit)
      expect { expect { run("advisories:triage_refresh", "TRACKER" => "ubuntu") }.to output(/Ubuntu's triage is not available/).to_stderr }.to raise_error(SystemExit)
      expect { expect { run("advisories:triage_refresh", "TRACKER" => "redhat") }.to output(/TRACKER must be one of debian, ubuntu \(got "redhat"\)/).to_stderr }.to raise_error(SystemExit)
      expect(TriageImport.where(tracker: "ubuntu")).to be_empty
    end

    # UB-TRIAGE-SOURCE: Ubuntu's VEX archive by hand, through the bounded tar.xz reader, and its refresh when turned off.
    it "imports Ubuntu's VEX archive with TRACKER=ubuntu, and says when Ubuntu's refresh is turned off" do
      debian_host(os: { "id" => "ubuntu", "version_id" => "26.04" }, packages: nil)
      archive = vex_archive(vex_fixture_entries).to_s
      output = run("advisories:triage_import", "FILE" => archive, "TRACKER" => "ubuntu")
      expect(output).to include("osv-all.tar.xz: 14 CVE documents (0 for no kept release, 2 USN documents skipped), 81 rows, 1 statements about single binary packages skipped, 0 malformed.",
                                "  resolute: 78 entries in the file, 0 stored before, 0 dropped, replaced", "  esm-apps/resolute: 3 entries in the file")
      expect(TriageImport.where(tracker: "ubuntu").sole).to have_attributes(origin: "file", state: "succeeded")
      # Growth past the guard is held back with the exact ALLOW_GROWTH (review of #460).
      stub_const("UbuntuTriage::Import::GROWTH_FLOOR", 0)
      grown = vex_archive(vex_fixture_entries.merge("vex/cve/2026/CVE-2026-1.json" => vex_document(vex_statement("CVE-2026-0001", "affected", (1..10).map { |i| vex_purl("acme#{i}", "1.0") })))).to_s
      expect { expect { run("advisories:triage_import", "FILE" => grown, "TRACKER" => "ubuntu") }.to output(/ALLOW_GROWTH=resolute:10 bin\/rails advisories:triage_import TRACKER=ubuntu/).to_stderr }
        .to raise_error(SystemExit)
      expect(run("advisories:triage_import", "FILE" => grown, "TRACKER" => "ubuntu", "ALLOW_GROWTH" => "resolute:10")).to include("  resolute: 88 entries in the file, 78 stored before")
      saved = UbuntuTriage.config.url
      UbuntuTriage.config.url = nil
      expect(run("advisories:triage_refresh", "TRACKER" => "ubuntu")).to eq("No Ubuntu triage source is configured (FLEET_UBUNTU_TRIAGE_URL is empty).\n")
      expect { expect { run("advisories:triage_import", "FILE" => "/nonexistent/vex-all.tar.xz", "TRACKER" => "ubuntu") }.to output(/Nothing imported: vex-all.tar.xz is not a file/).to_stderr }
        .to raise_error(SystemExit)
      expect(TriageImport.where(tracker: "ubuntu", state: "failed").sole.reason).to eq("vex-all.tar.xz is not a file")
    ensure
      UbuntuTriage.config.url = saved
    end

    it "records an unreadable file as failed, and explains usage" do
      expect { expect { run("advisories:triage_import", "FILE" => "/nonexistent/json") }.to output(/Nothing imported: json is not a file/).to_stderr }.to raise_error(SystemExit)
      expect(TriageImport.sole).to have_attributes(state: "failed", origin: "file", reason: "json is not a file")
      expect { expect { run("advisories:triage_import", "FILE" => nil) }.to output(/Usage/).to_stderr }.to raise_error(SystemExit)
    end

    it "refreshes from the tracker now, says when it has not changed, why it failed, and when it is turned off" do
      clean = tracker_document("curl" => { "CVE-2026-0001" => { "trixie" => tracker_release } }).to_json
      stub_request(:get, url).to_return(status: 200, body: clean, headers: { "ETag" => '"t1"' })
      expect(run("advisories:triage_refresh")).to include("security-tracker.example.org/tracker/data/json: 1 source packages, 1 entries")
      stub_request(:get, url).to_return(status: 304)
      expect(run("advisories:triage_refresh")).to eq("security-tracker.example.org/tracker/data/json: not modified since the last refresh.\n")
      stub_request(:get, url).to_return(status: 404)
      expect { expect { run("advisories:triage_refresh") }.to output(/Refresh failed: the Debian Security Tracker at security-tracker.example.org answered HTTP 404/).to_stderr }
        .to raise_error(SystemExit)
      expect(TriageImport.order(:id).last).to have_attributes(state: "failed", origin: "feed")
      DebianTriage.config.tracker_url = nil
      expect(run("advisories:triage_refresh")).to include("No Debian Security Tracker is configured")
    end
  end
end

RSpec::Matchers.define_negated_matcher :not_output, :output

RSpec.describe "vulnerabilities rake tasks" do
  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "vulnerabilities:match" } }

  it "matches every host in the fleet now and prints the outcome" do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    debian_host
    enrolled_host
    import_advisories(osv_record(id: "DSA-1-1"))
    Rake::Task["vulnerabilities:match"].reenable
    expect { Rake::Task["vulnerabilities:match"].invoke }
      .to output("1 hosts evaluated, 1 not evaluated; 1 findings opened, 0 reopened, 0 resolved.\n").to_stdout
  end

  describe "vulnerabilities:rematch (#270: after a row is added to config/signed_sources.yml)" do
    include ActiveJob::TestHelper

    def rematch(sources, profile: nil)
      Rake::Task["vulnerabilities:rematch"].reenable
      saved = ENV.fetch("SOURCES", nil), ENV.fetch("PROFILE", nil)
      ENV["SOURCES"] = sources
      ENV["PROFILE"] = profile
      Rake::Task["vulnerabilities:rematch"].invoke
    ensure
      ENV["SOURCES"], ENV["PROFILE"] = saved
    end

    # UB-MATCH (from the review of #420): each profile gets the sources its family's signed-source rows map; linux is
    # mapped by both families' rows (linux-signed-amd64, linux-signed), shim by Debian's only.
    it "queues a background re-match of each source in the profiles whose family maps it, labelled as a matching change" do
      allow(VulnerabilityMatchJob).to receive(:perform_later)
      debian_host(packages: [ [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ], [ "shim-unsigned", "16.1-2~deb13u1", "shim" ] ])
      lines = "for linux, shim in Debian:13; linux in Ubuntu:26.04:LTS: its progress is on the Data sources page.\n" \
              "It names more than one distribution, so only a later re-match, never an advisory import, supersedes it.\n"
      expect { rematch(" shim , linux") }.to output(/\AQueued re-match \d+ #{Regexp.escape(lines)}\z/).to_stdout
        .and not_output.to_stderr
      run = EvaluationRun.sole
      expect(run).to have_attributes(kind: "advisories", scope: { "packages" => { "Debian:13" => %w[linux shim], "Ubuntu:26.04:LTS" => %w[linux] }, "reason" => "matching" })
      expect(EvaluationRunJob).to have_been_enqueued.with(run.id)
      expect { rematch("shim") }.to output(/\AQueued re-match \d+ for shim in Debian:13: its progress is on the Data sources page\.\n\z/).to_stdout
      expect(EvaluationRun.last.scope["packages"]).to eq("Debian:13" => %w[shim]) # Ubuntu's rows map no shim
    end

    it "queues a source no row maps in every profile, and PROFILE= limits it to one" do
      allow(VulnerabilityMatchJob).to receive(:perform_later)
      debian_host(packages: [ [ "openssl", "3.5.0-1", "openssl" ], [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ] ])
      expect { rematch("openssl") }.to output(/for openssl in Debian:13; openssl in Ubuntu:26.04:LTS: /).to_stdout
      expect { rematch("linux", profile: "Ubuntu:26.04:LTS") }.to output(/\AQueued re-match \d+ for linux in Ubuntu:26.04:LTS: its progress is on the Data sources page\.\n\z/).to_stdout
        .and output(/no stored package is built from linux/).to_stderr # only Debian's kernel is stored: PROFILE= scopes the check too
      expect(EvaluationRun.order(:id).last.scope["packages"]).to eq("Ubuntu:26.04:LTS" => %w[linux])
      expect { rematch("linux", profile: "Ubuntu:26.04:LTS+pro") }.to raise_error(SystemExit)
        .and output("PROFILE=Ubuntu:26.04:LTS+pro is not a profile of the fleet: use one of Debian:13, Ubuntu:26.04:LTS\n").to_stderr
      expect(EvaluationRun.count).to eq(2)
    end

    it "warns about a source no stored package is built from, and still queues the run" do
      expect { rematch("linx") }.to output(/Queued re-match/).to_stdout
        .and output("Warning: no stored package is built from linx; check the spelling (the re-match finds nothing to do for it).\n").to_stderr
      expect(EvaluationRun.count).to eq(1)
    end

    it "refuses no source, an empty item, or a name that is not a source package's" do
      expect { rematch("") }.to raise_error(SystemExit).and output(/Usage: bin\/rails vulnerabilities:rematch SOURCES=/).to_stderr
      expect { rematch(" ") }.to raise_error(SystemExit).and output(/Usage:/).to_stderr
      [ ",linux", "linux,,shim", "linux, " ].each do |sources|
        expect { rematch(sources) }.to raise_error(SystemExit).and output(/SOURCES has an empty name .*: separate source names with single commas/).to_stderr
      end
      expect { rematch("linux,Shim;rm") }.to raise_error(SystemExit).and output(/Not a source package name: Shim;rm/).to_stderr
      expect(EvaluationRun.count).to eq(0)
    end
  end

  describe "vulnerabilities:rematch_backports (#274)" do
    include ActiveJob::TestHelper

    def rematch_backports
      Rake::Task["vulnerabilities:rematch_backports"].reenable
      Rake::Task["vulnerabilities:rematch_backports"].invoke
    end

    it "queues a re-match of every stored backport's source under Debian:14, and refuses with none stored" do
      allow(VulnerabilityMatchJob).to receive(:perform_later)
      expect { rematch_backports }.to raise_error(SystemExit).and output("No backport is stored: nothing to re-match.\n").to_stderr
      debian_host(packages: [ [ "linux-image-7.0.9+deb13-amd64", "7.0.9-1~bpo13+1", "linux-signed-amd64" ], [ "openssl", "3.5.0-1", "openssl" ] ])
      expect { rematch_backports }.to output(/\AQueued re-match \d+ of the backports of 2 sources: its progress is on the Data sources page\.\n\z/).to_stdout
      run = EvaluationRun.sole
      expect(run).to have_attributes(kind: "advisories", scope: { "packages" => { "Debian:14" => %w[linux linux-signed-amd64] }, "reason" => "matching" })
      expect(EvaluationRunJob).to have_been_enqueued.with(run.id)
    end
  end

  it "vulnerabilities:validate_triage_checks says what it validated (VT-BUCKETS #259)" do
    Rake::Task["vulnerabilities:validate_triage_checks"].reenable
    expect { Rake::Task["vulnerabilities:validate_triage_checks"].invoke }
      .to output("chunk_matches_base_valid: already validated\nvulnerability_findings_bucket_valid: already validated\n" \
                  "vulnerability_findings_listener_valid: already validated\nchunk_matches_pro_pocket_valid: already validated\n" \
                  "advisory_packages_pocket_valid: already validated\n").to_stdout
  end

  describe "vulnerabilities:triage (VT-BUCKETS #259)" do
    include ActiveJob::TestHelper

    it "queues a background re-triage of every host" do
      Rake::Task["vulnerabilities:triage"].reenable
      expect { Rake::Task["vulnerabilities:triage"].invoke }.to output(/\AQueued re-triage \d+ of every host: its progress is on the Data sources page\.\n\z/).to_stdout
      run = EvaluationRun.sole
      expect(run).to have_attributes(kind: "triage", scope: { "reason" => "all" })
      expect(EvaluationRunJob).to have_been_enqueued.with(run.id)
    end
  end
end
