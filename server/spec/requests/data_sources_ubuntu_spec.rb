require "rails_helper"

# Data sources with two advisory feeds (UB-OSV; approved mockups docs/mockups/ubuntu/data-sources.html and
# data-sources-states.html): a panel per feed with its own refresh and cool-down, the Ubuntu Pro row, the refused-records
# error, Canonical's attribution and file date, the feed in Recent imports and the audit log, and a tar.xz upload refused
# with a pointer to the offline import.
RSpec.describe "Data sources for the Ubuntu feed", :signed_in, type: :request do
  include ActiveJob::TestHelper

  around do |example|
    config = Advisories.config
    saved = config.to_h.slice(:feed_url, :ubuntu_feed_url, :refresh_cooldown)
    saved_tracker = DebianTriage.config.tracker_url
    saved_ubuntu_triage = UbuntuTriage.config.url
    UbuntuTriage.config.url = "https://security-metadata.example.lan/vex/vex-all.tar.xz"
    config.feed_url = "https://feeds.example.lan/osv/Debian/all.zip"
    config.ubuntu_feed_url = "https://security-metadata.example.lan/osv/osv-all.tar.xz"
    config.refresh_cooldown = 300.seconds
    DebianTriage.config.tracker_url = "https://tracker.example.lan/tracker/data/json"
    example.run
  ensure
    config.feed_url, config.ubuntu_feed_url, config.refresh_cooldown = saved.values_at(:feed_url, :ubuntu_feed_url, :refresh_cooldown)
    DebianTriage.config.tracker_url = saved_tracker
    UbuntuTriage.config.url = saved_ubuntu_triage
  end

  before do
    allow(VulnerabilityMatchJob).to receive(:after_import)
    allow(ComplianceSummaryRecountJob).to receive(:after_import)
  end

  def import_ubuntu(entries, full: true, last_modified: "Tue, 08 Dec 2026 06:58:36 GMT")
    feed = Advisories::Feeds.for("ubuntu")
    Advisories::Import.new(origin: "feed", source: feed.source, full:, feed: "ubuntu", last_modified:)
                      .call(Advisories::Feeds.reader(feed, ubuntu_archive(entries)), time_limit: feed.time_limit)
  end

  def fixtures(*ids) = ids.to_h { |id| [ "osv/x/#{id}.json", ubuntu_fixture(id) ] }

  it "draws a panel per feed, Ubuntu's with its source, schedule, last full import, file date and attribution" do
    import_ubuntu(fixtures("USN-8477-1", "USN-9386-1", "LSN-0122-1", "UBUNTU-CVE-2016-9843"))
    get "/data-sources"
    expect(page.css("#feeds_title ~ .cols-2 h3").map(&:text)).to eq([ "Debian advisories (OSV)", "Ubuntu advisories (Canonical OSV)" ])
    ubuntu = page.at_css("#feed_sheet_ubuntu")
    facts = ubuntu.css("dt").map { |dt| dt.text.squish }.zip(ubuntu.css("dd").map { |dd| dd.text.squish }).to_h
    expect(facts).to include("Source" => "security-metadata.example.lan/osv/osv-all.tar.xz", "Stale after" => "48 hours",
                             "File date" => "Tue, 08 Dec 2026 06:58:36 GMT (Last-Modified)")
    expect(facts["Last full import"]).to match(/: 3 advisories \(2 Ubuntu 26.04 LTS \(resolute\), 1 Ubuntu Pro \(ESM\) fixes for Ubuntu 26.04 LTS\); 0 records for other releases skipped; 1 Livepatch notice \(LSN\) skipped; 0 malformed; 0 oversized; largest record about [\d,]+ JSON values\z/)
    expect(facts).not_to have_key("Access token")
    near = AdvisoryImport.new(finished_at: Time.current, counts: { "largest_values" => 800_000 })
    expect(ApplicationController.helpers.feed_last_full_text(near)).to end_with("largest record about 800,000 JSON values, near the reader's cap of 1,000,000")
    expect(page.at_css("#refresh_ubuntu a")["href"]).to eq("/data-sources/refresh?feed=ubuntu")
    # UB-TRIAGE-SOURCE: Ubuntu's refresh chains Ubuntu's triage (words.html, "Refresh hint").
    expect(ubuntu.at_css(".hint").text.squish).to start_with("Refreshes Ubuntu's advisories, then Ubuntu's triage, KEV and EPSS.")
    expect(page.at_css("#attribution_ubuntu").text).to eq("Ubuntu Security Notices data © Canonical Ltd., CC BY-SA 4.0.")
    expect(page.at_css("#feed_sheet .hint").text.squish).to start_with("Refreshes Debian's advisories, then Debian's tracker, KEV and EPSS.")
    expect(page.at_css("#last_full").text).to eq("None yet")
    pro = page.at_css("#freshness_ubuntu_pro_26_04_lts")
    expect(pro.text.squish).to include("Ubuntu:Pro:26.04:LTS", "Ubuntu Pro (ESM) fixes for Ubuntu 26.04 LTS", "Fresh", "1 current", "Read with Ubuntu 26.04 LTS (resolute)")
    expect(page.css("#imports tbody tr").first.css("td")[1].text).to eq("Ubuntu")
  end

  it "refreshes the Ubuntu feed on its own, with its own confirmation, cool-down and audit, chaining Ubuntu's triage and never Debian's" do
    get "/data-sources/refresh", params: { feed: "ubuntu" }
    dialog = page.at_css("#refresh_dialog")
    expect(dialog.text).to include("security-metadata.example.lan/osv/osv-all.tar.xz")
    expect(dialog.text).not_to include("Debian's triage")
    expect(dialog.text.squish).to include("Ubuntu's triage is refreshed right after it (Ubuntu's VEX data, security-metadata.example.lan/vex/vex-all.tar.xz); " \
                                          "if that fails, the advisory data is still imported.")
    expect(dialog.at_css("form input[name=feed]")["value"]).to eq("ubuntu")
    freeze_time do
      post "/data-sources/refresh", params: { feed: "ubuntu" }
      expect(response).to redirect_to("/data-sources#feed_ubuntu")
      expect(flash[:notice]).to start_with("Ubuntu advisory refresh started.")
      expect(flash[:notice]).not_to include("Debian's triage")
      expect(flash[:notice]).to include("Ubuntu's triage is refreshed right after it.")
      attempt = AdvisoryRefreshAttempt.sole
      expect(AdvisoryFeedRefreshJob).to have_been_enqueued.once.with(attempt_id: attempt.id, feed: "ubuntu", triage: true, signals: true)
      expect(AuditEntry.where(action: Audit::Actions::ADVISORY_REFRESH_REQUESTED).sole.changeset)
        .to include("feed" => "ubuntu", "source" => "security-metadata.example.lan/osv/osv-all.tar.xz", "triage_source" => "security-metadata.example.lan/vex/vex-all.tar.xz")
      get "/data-sources"
      expect(page.at_css("#refresh_ubuntu button")["disabled"]).to eq("disabled")
      expect(page.at_css("#cool_ubuntu").text).to start_with("Available again in 5 minutes")
      expect(page.at_css("#refresh a")["href"]).to eq("/data-sources/refresh") # Debian's is not held by Ubuntu's
      get "/data-sources/refresh", params: { feed: "ubuntu" }
      expect(response).to redirect_to("/data-sources#feed_ubuntu")
      post "/data-sources/refresh", params: { feed: "ubuntu" }
      expect(flash[:alert]).to start_with("Refresh refused: a Ubuntu advisory refresh started less than 5 minutes ago.")
    end
    get "/audit"
    expect(page.text).to include("Ubuntu advisory refresh started", "Ubuntu advisory refresh refused (cool-down)")
  end

  it "says when the Ubuntu feed is turned off, and refuses its refresh" do
    Advisories.config.ubuntu_feed_url = nil
    get "/data-sources"
    expect(page.at_css("#feed_off_ubuntu").text.squish).to include("Automatic Ubuntu advisory refresh is off.", "FLEET_UBUNTU_ADVISORY_FEED_URL is empty",
                                                                    "bin/rails advisories:import FEED=ubuntu FILE=…")
    expect(page.at_css("#refresh_ubuntu")).to be_nil
    get "/data-sources/refresh", params: { feed: "ubuntu" }
    expect(flash[:alert]).to eq("The Ubuntu advisory feed is not configured on the server (FLEET_UBUNTU_ADVISORY_FEED_URL is empty), so there is nothing to refresh. Upload a file instead.")
  end

  it "shows a held-back Ubuntu refresh after a later Debian success, and its confirmation acts on Ubuntu's feed" do
    refusal = Advisories::Import::WithdrawalsRefused.new("Ubuntu:26.04:LTS" => { "withdraw" => 21_904, "current" => 22_057, "records" => 12 })
    held = Advisories::Import.record_held_back(refusal, origin: "feed", source: "security-metadata.example.lan/osv/osv-all.tar.xz", full: true, feed: "ubuntu")
    AdvisoryImport.create!(origin: "feed", feed: "debian", source: "s", full: true, state: "succeeded", ecosystems: [ "Debian:13" ], started_at: Time.current, finished_at: Time.current)
    get "/"
    notice = page.at_css("#advisory_held_ubuntu")
    expect(notice.text.squish).to include("The last Ubuntu advisory refresh was held back.", "21,904 of 22,057 Ubuntu:26.04:LTS")
    expect(page.at_css("#advisory_held")).to be_nil
    get "/data-sources/imports/#{held.id}"
    expect(page.at_css("form#confirm_withdrawals")).to be_present
    Advisories.config.ubuntu_feed_url = nil
    get "/data-sources/imports/#{held.id}"
    expect(page.at_css("form#confirm_withdrawals")).to be_nil # its own feed is off; Debian's being on does not matter
    post "/data-sources/imports/#{held.id}/confirm-withdrawals", params: { confirm: "1", withdrawals: { "Ubuntu:26.04:LTS" => "21904" } }
    expect(flash[:alert]).to start_with("The Ubuntu advisory feed is not configured")
  end

  # ADR 0036 honesty rule 9: a refused record is an error on Data sources, counted per ecosystem, and the host tier
  # says "not fully checked" while the last full import of its ecosystem had any.
  it "shows refused records as an error per ecosystem, and qualifies a Ubuntu host's tier" do
    stub_const("Advisories::TarXzReader::UBUNTU_OSV", Advisories::TarXzReader::UBUNTU_OSV.with(record_bytes: 16.kilobytes))
    import_ubuntu(fixtures("USN-8477-1", "UBUNTU-CVE-2015-7837"))
    get "/data-sources"
    error = page.at_css("#refused_ubuntu_26_04_lts")
    expect(error["role"]).to eq("alert")
    expect(error.text.squish).to include("1 Ubuntu 26.04 LTS (resolute) record could not be read; findings may be missing.",
                                         "refused 1 record naming Ubuntu:26.04:LTS (UBUNTU-CVE-2015-7837), as malformed or over the feed's limits")
    expect(page.at_css("#last_full_ubuntu").text).to include("0 malformed; 1 oversized")

    host = enrolled_host(name: "Ubuntu A", hostname: "vm-04.example.lan").first
    record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" })
    HostVulnerabilityEvaluation.create!(host:, state: "evaluated", ecosystem: "Ubuntu:26.04:LTS", evaluated_at: Time.current)
    expect(HostSummary.new(host).qualifiers).to include("not fully checked (1 Ubuntu 26.04 LTS (resolute) record could not be read)")
    debian = enrolled_host(name: "Debian A", hostname: "vm-05.example.lan").first
    HostVulnerabilityEvaluation.create!(host: debian, state: "evaluated", ecosystem: "Debian:13", evaluated_at: Time.current)
    expect(HostSummary.new(debian).qualifiers.join).not_to include("not fully checked")

    import_ubuntu(fixtures("USN-8477-1"), full: false) # a partial import changes nothing of it
    expect(Advisories::Freshness.refused_counts).to eq("ubuntu" => { "Ubuntu:26.04:LTS" => 1 })
    import_ubuntu(fixtures("USN-8477-1", "UBUNTU-CVE-2016-9843"))
    get "/data-sources"
    expect(page.at_css("#refused_ubuntu_26_04_lts")).to be_nil
  end

  # #485, review of #495: such an entry may name any release of its feed, so the notice does not say it names this one, and
  # a clean import clears it for every release.
  it "says a record that could not be read may be about any release, beside those naming this one, until a clean import" do
    good = osv_record(id: "DSA-9002-1")
    bad = osv_record(id: "DSA-9003-1").merge("modified" => "yesterday")
    import = ->(path) { Advisories::Import.new(origin: "feed", source: "all.zip", full: true, feed: "debian").call(Advisories::Reader.new(path)).import }
    notice = -> { get("/data-sources") && page.css("[id^=refused_]").to_h { |n| [ n["id"], n.text.squish ] } }
    at = ->(record) { record.finished_at.utc.strftime("%Y-%m-%d %H:%M UTC") }
    whole = "1 record could not be read, and may be about any release this feed covers. Hosts' findings for them are missing until a full import reads them."

    alone = import.(damaged_zip("DSA-9001-1.json" => "x" * 5_000, "b.json" => good))
    expect(notice.call.keys).to eq([ "refused_debian_13" ])
    expect(notice.call.values.sole).to include("1 Debian 13 (trixie) record could not be read; findings may be missing.", "The last full Debian import was on #{at.(alone)}. #{whole}")
    expect(notice.call.values.sole).not_to include("naming")
    import.(damaged_zip("DSA-9001-1.json" => "x" * 5_000, "b.json" => good, "c.json" => bad))
    expect(notice.call.values.sole).to include("2 Debian 13 (trixie) records could not be read", "refused 1 record naming Debian:13 (DSA-9003-1), as malformed or over the feed's limits. #{whole}")
    import.(damaged_zip("DSA-9001-1.json" => "x" * 5_000, "b.json" => good, "c.json" => ""))
    expect(notice.call.values.sole).to include("2 records could not be read, and may be about any release this feed covers.")
    import.(osv_zip("b.json" => good))
    expect(notice.call).to eq({})
  end

  # Third review of #495: the import a count came from may have had no record for the release, or be the other feed's.
  it "names an earlier import a count came from by its time alone, which is true whatever it held" do
    good = osv_record(id: "DSA-9002-1")
    forky = osv_record(id: "DEBIAN-CVE-2026-94853", ecosystem: "Debian:14")
    import = lambda do |entries, at, **feed|
      record = Advisories::Import.new(origin: feed.any? ? "feed" : "file", source: "all.zip", full: true, allowed_withdrawals: { "Debian:14" => 1 }, **feed).call(Advisories::Reader.new(osv_zip(entries))).import
      record.update_columns(finished_at: at)
      record.finished_at.utc.strftime("%Y-%m-%d %H:%M UTC")
    end
    notice = -> { get("/data-sources") && page.css("[id^=refused_]").to_h { |n| [ n["id"], n.at_css("p").text.squish ] } }

    import.({ "b.json" => good, "c.json" => forky }, 4.days.ago, feed: "debian")
    empty = import.({ "a.json" => "", "b.json" => good }, 3.days.ago, feed: "debian") # nothing for Debian 14, which has stored advisories
    import.({ "b.json" => good }, 2.days.ago, feed: "debian")
    expect(notice.call.keys).to eq([ "refused_debian_14" ])
    expect(notice.call["refused_debian_14"]).to start_with("This count is from the full Debian import on #{empty}. 1 record could not be read, and may be about any release this feed covers.")

    cut = JSON.generate(osv_record(id: "USN-9001-1", ecosystem: "Ubuntu:26.04:LTS"))[0..-3]
    upload = import.({ "a.json" => cut, "b.json" => good }, 1.day.ago)
    expect(notice.call["refused_ubuntu_26_04_lts"]).to start_with("The full Debian import on #{upload} refused 1 record naming Ubuntu:26.04:LTS (")
  end

  # Review of #423: the count is the last full import's *of the ecosystem*, and each notice names only its own records.
  it "keeps an ecosystem's refused count until a full import of that ecosystem, and names each ecosystem's own records", withdrawal_guard: { share: 1.0, min_records: 0 } do
    stub_const("Advisories::TarXzReader::UBUNTU_OSV", Advisories::TarXzReader::UBUNTU_OSV.with(record_bytes: 16.kilobytes))
    pro = ubuntu_fixture("USN-9386-1").merge("details" => "p" * 20_000) # only Ubuntu:Pro:26.04:LTS, and oversized here
    import_ubuntu(fixtures("USN-8477-1", "UBUNTU-CVE-2015-7837").merge("osv/x/USN-9386-1.json" => pro))
    expect(Advisories::Freshness.refused_counts).to eq("ubuntu" => { "Ubuntu:26.04:LTS" => 1, "Ubuntu:Pro:26.04:LTS" => 1 })
    get "/data-sources"
    expect(page.at_css("#refused_ubuntu_26_04_lts").text).to include("(UBUNTU-CVE-2015-7837)")
    expect(page.at_css("#refused_ubuntu_pro_26_04_lts").text).to include("(USN-9386-1)")
    expect(page.at_css("#refused_ubuntu_pro_26_04_lts").text).not_to include("UBUNTU-CVE-2015-7837")

    first = AdvisoryImport.order(:id).last.tap { |import| import.update_columns(finished_at: 1.day.ago) }

    # A full import with no Pro record at all leaves Pro's count, and the notice is still the earlier one's (review of
    # #495); one with Pro's data clears it.
    import_ubuntu(fixtures("USN-8477-1", "UBUNTU-CVE-2016-9843"))
    expect(Advisories::Freshness.refused_counts).to eq("ubuntu" => { "Ubuntu:Pro:26.04:LTS" => 1 })
    get "/data-sources"
    expect(page.at_css("#refused_ubuntu_pro_26_04_lts").text)
      .to include("The full Ubuntu import on #{first.finished_at.utc.strftime('%Y-%m-%d %H:%M UTC')} refused 1 record naming Ubuntu:Pro:26.04:LTS (USN-9386-1)")
    empty = Advisories::Import.new(origin: "feed", source: "s", full: true, feed: "ubuntu").call(Advisories::Feeds.reader(Advisories::Feeds.for("ubuntu"), tar_xz_file))
    expect(empty.import.ecosystems).to eq([])
    expect(Advisories::Freshness.refused_counts).to eq("ubuntu" => { "Ubuntu:Pro:26.04:LTS" => 1 })
    # A "not modified" refresh is no import of anything.
    AdvisoryImport.create!(origin: "feed", feed: "ubuntu", source: "s", full: true, state: "succeeded", ecosystems: %w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS],
                           counts: { "not_modified" => true }, started_at: Time.current, finished_at: Time.current)
    expect(Advisories::Freshness.refused_counts).to eq("ubuntu" => { "Ubuntu:Pro:26.04:LTS" => 1 })
    import_ubuntu(fixtures("USN-8477-1", "USN-9386-1"))
    expect(Advisories::Freshness.refused_counts).to eq({})
  end

  # Review of #423: a failed refresh is reported under its own feed's data only.
  it "says how many refreshes of each feed failed, under that feed's stale data only" do
    debian_failed = ->(at) { AdvisoryImport.create!(origin: "feed", feed: "debian", source: "s", full: true, state: "failed", reason: "HTTP 503", started_at: at, finished_at: at) }
    AdvisoryImport.create!(origin: "feed", feed: "debian", source: "s", full: true, state: "succeeded", ecosystems: [ "Debian:13" ], started_at: 3.days.ago, finished_at: 3.days.ago)
    2.times { |i| debian_failed.(i.hours.ago) }
    get "/data-sources"
    rows = page.css("#advisory_freshness p").map { |p| p.text.squish }
    expect(rows.find { |row| row.start_with?("Debian 13") }).to include("The last 2 refreshes failed")
    expect(rows.find { |row| row.start_with?("Ubuntu 26.04 LTS") }).not_to include("failed")
    AdvisoryImport.create!(origin: "feed", feed: "ubuntu", source: "s", full: true, state: "failed", reason: "HTTP 503", started_at: Time.current, finished_at: Time.current)
    get "/data-sources"
    rows = page.css("#advisory_freshness p").map { |p| p.text.squish }
    expect(rows.find { |row| row.start_with?("Ubuntu 26.04 LTS") }).to include("The last refresh failed")
    expect(rows.find { |row| row.start_with?("Debian 13") }).to include("The last 2 refreshes failed")
  end

  it "warns when the Ubuntu advisory and triage files are more than 24 hours apart, and says nothing while either is unknown" do
    import_ubuntu(fixtures("USN-8477-1"), last_modified: "Tue, 08 Dec 2026 06:58:36 GMT")
    get "/data-sources"
    expect(page.at_css("#ubuntu_files_apart")).to be_nil # no Ubuntu triage imported (UB-TRIAGE-SOURCE)
    triage = ->(last_modified) { TriageImport.create!(tracker: "ubuntu", origin: "feed", source: "s", state: "succeeded", last_modified:, started_at: Time.current, finished_at: Time.current) }
    triage.("Mon, 07 Dec 2026 23:12:00 GMT")
    get "/data-sources"
    expect(page.at_css("#ubuntu_files_apart")).to be_nil # 8 hours
    triage.("Mon, 07 Dec 2026 00:12:00 GMT")
    get "/data-sources"
    expect(page.at_css("#ubuntu_files_apart").text.squish).to include("Ubuntu's advisory and triage files are 31 hours apart.",
                                                                       "The advisory file is dated 2026-12-08 06:58 UTC and the triage file 2026-12-07 00:12 UTC.")
    triage.("not a date")
    expect(AdvisoryDataSources.new.ubuntu_files_apart).to be_nil
  end

  it "refuses a tar.xz upload with a pointer to the offline import" do
    path = tar_xz_file(tar_member("a.json", "{}"))
    post "/data-sources/upload", params: { advisory_file: Rack::Test::UploadedFile.new(path.to_s, "application/x-xz") }
    expect(response).to have_http_status(:unprocessable_content)
    expect(page.at_css("#advisory_file_error").text).to eq("A tar.xz archive, such as Canonical's osv-all.tar.xz, is imported on the server: " \
                                                           "bin/rails advisories:import FEED=ubuntu FILE=osv-all.tar.xz, or through the scheduled Ubuntu feed.")
    expect(page.at_css("#advisory_file_hint").text.squish).to include("for Debian 13 (trixie) or Ubuntu 26.04 LTS (resolute). A file with records for both is refused; split it.")
    expect(AdvisoryImport.count).to eq(0)
  end

  it "names the feed in the audit log's words" do
    import_ubuntu(fixtures("USN-8477-1"))
    import_advisories(osv_record(id: "DSA-1-1"), origin: "feed")
    Audit.record(actor: Audit::SYSTEM, action: Audit::Actions::ADVISORY_IMPORTED, changes: { "source" => "old.zip" }) # before the feeds
    get "/audit"
    expect(page.css("table tbody td").map { |td| td.text.squish }).to include("Ubuntu advisory data imported", "Debian advisory data imported", "Advisories imported")
  end
end
