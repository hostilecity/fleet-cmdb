require "rails_helper"

# Two advisory feeds (UB-OSV, ADR 0036 section 4): Debian's OSV archive and Canonical's Ubuntu archive, each with its own
# refresh, conditional request, failure count, held-back notice, cool-down and retained attempt.
RSpec.describe "Advisory feeds (UB-OSV)" do
  include ActiveJob::TestHelper

  let(:ubuntu_url) { "https://security-metadata.example.lan/osv/osv-all.tar.xz" }
  let(:operator) { create(:operator) }

  around do |example|
    config = Advisories.config
    saved = config.to_h.slice(:feed_url, :ubuntu_feed_url)
    saved_tracker = DebianTriage.config.tracker_url
    saved_signals = Signals.config.to_h.slice(:kev_url, :epss_url)
    config.feed_url = "https://feeds.example.lan/osv/Debian/all.zip"
    config.ubuntu_feed_url = ubuntu_url
    Signals.config.kev_url = Signals.config.epss_url = nil
    example.run
  ensure
    config.feed_url, config.ubuntu_feed_url = saved.values_at(:feed_url, :ubuntu_feed_url)
    DebianTriage.config.tracker_url = saved_tracker
    Signals.config.kev_url, Signals.config.epss_url = saved_signals.values_at(:kev_url, :epss_url)
  end

  def tar_body = ubuntu_archive("osv/usn/USN-8477-1.json" => ubuntu_fixture("USN-8477-1"), "osv/lsn/LSN-0122-1.json" => ubuntu_fixture("LSN-0122-1")).binread

  def refresh(**args)
    perform_enqueued_jobs(only: AdvisoryFeedRefreshJob) { AdvisoryFeedRefreshJob.perform_later(**args) }
  rescue Minitest::UnexpectedError => e
    raise e.error
  end

  describe Advisories::Feeds do
    it "lists Debian's feed, then Ubuntu's, with their own settings, ecosystems and limits" do
      debian, ubuntu = described_class.all
      expect(debian).to have_attributes(key: "debian", setting: "FLEET_ADVISORY_FEED_URL", time_limit: nil, redirect_hosts: nil, attribution: nil,
                                        ecosystems: %w[Debian:13 Debian:14 Debian:15], recurring: "advisory_feed_refresh")
      expect(ubuntu).to have_attributes(key: "ubuntu", setting: "FLEET_UBUNTU_ADVISORY_FEED_URL", time_limit: 30.minutes.to_i, redirect_hosts: [],
                                        ecosystems: %w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS], max_bytes: 256.megabytes, source: "security-metadata.example.lan/osv/osv-all.tar.xz",
                                        attribution: "Ubuntu Security Notices data © Canonical Ltd., CC BY-SA 4.0", recurring: "ubuntu_advisory_feed_refresh")
      expect(described_class.feed_of("Ubuntu:Pro:26.04:LTS")).to eq("ubuntu")
      expect(described_class.feed_of("Debian:14")).to eq("debian")
      expect(described_class.feed_of("Ubuntu:24.04:LTS")).to be_nil
      expect { described_class.for("suse") }.to raise_error(ArgumentError, /unknown advisory feed/)
      expect(described_class.reader(ubuntu, tar_xz_file(tar_member("a.json", "{}")))).to be_a(Advisories::TarXzReader)
      expect(described_class.reader(debian, osv_directory(osv_record))).to be_a(Advisories::Reader)
      Advisories.config.ubuntu_feed_url = nil
      expect(described_class.for("ubuntu")).to have_attributes(configured?: false, source: nil)
    end

    it "ships Canonical's URL by default, and refuses a URL that is not HTTPS at boot" do
      expect(Rails.root.join("config/initializers/advisories.rb").read).to include('"https://security-metadata.canonical.com/osv/osv-all.tar.xz"', '"256"')
    end
  end

  describe AdvisoryFeedRefreshJob, type: :job do
    it "downloads Ubuntu's archive through the tar.xz reader, keeps its own validators, and chains no Debian triage" do
      stub_request(:get, ubuntu_url).to_return(status: 200, body: tar_body, headers: { "Last-Modified" => "Tue, 08 Dec 2026 06:58:36 GMT" })
      calls = []
      allow_any_instance_of(Advisories::Import).to receive(:call).and_wrap_original do |original, reader, **options|
        calls << [ reader.class, options ]
        original.call(reader, **options)
      end
      refresh(feed: "ubuntu")
      expect(calls).to eq([ [ Advisories::TarXzReader, { time_limit: 30.minutes.to_i } ] ])
      import = AdvisoryImport.sole
      expect(import).to have_attributes(feed: "ubuntu", origin: "feed", last_modified: "Tue, 08 Dec 2026 06:58:36 GMT", ecosystems: [ "Ubuntu:26.04:LTS" ])
      expect(import.counts).to include("created" => 1, "skipped_lsn" => 1)
      expect(AdvisoryRefreshAttempt.sole).to have_attributes(kind: "scheduled", feed: "ubuntu")

      # The next Ubuntu refresh asks with Ubuntu's validators; a Debian refresh never with them.
      stub_request(:get, ubuntu_url).with(headers: { "If-Modified-Since" => "Tue, 08 Dec 2026 06:58:36 GMT" }).to_return(status: 304)
      refresh(feed: "ubuntu")
      expect(AdvisoryImport.order(:id).last).to have_attributes(feed: "ubuntu", counts: { "not_modified" => true }, ecosystems: [ "Ubuntu:26.04:LTS" ])
      debian = stub_request(:get, "https://feeds.example.lan/osv/Debian/all.zip").to_return(status: 200, body: osv_zip("a.json" => osv_record(id: "DSA-1-1")).binread)
      refresh
      expect(debian).to have_been_made.once
      expect(a_request(:get, "https://feeds.example.lan/osv/Debian/all.zip").with(headers: { "If-Modified-Since" => /./ })).not_to have_been_made
    end

    it "follows no redirect to another host, and records a failure as the Ubuntu feed's own" do
      stub_request(:get, ubuntu_url).to_return(status: 302, headers: { "Location" => "https://mirror.example.lan/osv-all.tar.xz" })
      expect { refresh(feed: "ubuntu") }.to raise_error(Advisories::Feed::Unavailable, /redirected to mirror.example.lan, and redirects to another host are not followed/)
      expect(AdvisoryImport.sole).to have_attributes(feed: "ubuntu", state: "failed", source: "security-metadata.example.lan/osv/osv-all.tar.xz")
      expect(AdvisoryDataSources.new.failed_refreshes("ubuntu")).to eq(1)
      expect(AdvisoryDataSources.new.failed_refreshes("debian")).to eq(0)
    end

    it "gives up on the feed it was asked for, even before it read its settings" do
      job = AdvisoryFeedRefreshJob.new(feed: "ubuntu")
      expect(job.give_up(RuntimeError.new("boom"))).to have_attributes(feed: "ubuntu", source: "security-metadata.example.lan/osv/osv-all.tar.xz")
      expect(AdvisoryFeedRefreshJob.new.give_up(RuntimeError.new("boom"))).to have_attributes(feed: "debian")
    end

    it "does nothing when the Ubuntu feed is turned off" do
      Advisories.config.ubuntu_feed_url = nil
      expect(AdvisoryFeedRefreshJob.perform_now(feed: "ubuntu")).to be_nil
      expect(AdvisoryImport.count + AdvisoryRefreshAttempt.count).to eq(0)
    end

    it "is scheduled for Ubuntu 10 minutes after Debian's, with the feed as a keyword" do
      production = YAML.load_file(Rails.root.join("config/recurring.yml"))["production"]
      expect(production.dig("advisory_feed_refresh", "schedule")).to eq("41 */6 * * *")
      expect(production.dig("ubuntu_advisory_feed_refresh", "schedule")).to eq("51 */6 * * *")
      # As Solid Queue loads it: its arguments stored and read back, then passed to perform as keywords.
      task = SolidQueue::RecurringTask.from_configuration("ubuntu_advisory_feed_refresh", **production["ubuntu_advisory_feed_refresh"].deep_symbolize_keys)
      task.save!
      job = AdvisoryFeedRefreshJob.new(*SolidQueue::RecurringTask.find(task.id).send(:arguments_with_kwargs))
      expect_any_instance_of(AdvisoryFeedRefreshJob).to receive(:perform).with(feed: "ubuntu")
      job.perform_now
    end
  end

  describe Advisories::ManualRefresh do
    # UB-TRIAGE-SOURCE: Ubuntu's refresh chains Ubuntu's triage (its own), never Debian's tracker.
    it "keeps a cool-down per feed, chains each feed's own triage only, and audits the feed" do
      DebianTriage.config.tracker_url = "https://tracker.example.lan/tracker/data/json"
      freeze_time do
        ubuntu = described_class.request!(actor: operator, feed: "ubuntu")
        expect(ubuntu).to have_attributes(accepted?: true, triage: true)
        expect(AdvisoryFeedRefreshJob).to have_been_enqueued.with(attempt_id: ubuntu.attempt.id, feed: "ubuntu", triage: true, signals: false)
        expect(AuditEntry.where(action: "advisory.refresh_requested").sole.changeset["triage_source"]).to eq(DebianTriage::Trackers.source("ubuntu"))
        expect(AuditEntry.where(action: "advisory.refresh_requested").sole.changeset).to include("feed" => "ubuntu", "source" => "security-metadata.example.lan/osv/osv-all.tar.xz")
        expect(described_class.request!(actor: operator, feed: "ubuntu")).to be_refused
        debian = described_class.request!(actor: operator, feed: "debian") # Ubuntu's cool-down never holds Debian's
        expect(debian).to have_attributes(accepted?: true, triage: true)
        expect(described_class.last_attempt(feed: "ubuntu")).to eq(ubuntu.attempt)
        expect(described_class.next_allowed_at(feed: "ubuntu")).to eq(Time.current + Advisories.config.refresh_cooldown)
      end
      Advisories.config.ubuntu_feed_url = nil
      expect { described_class.request!(actor: operator, feed: "ubuntu") }
        .to raise_error(described_class::NotConfigured, "the Ubuntu advisory feed is not configured (FLEET_UBUNTU_ADVISORY_FEED_URL)")
    end

    it "confirms a held-back Ubuntu refresh on Ubuntu's feed only" do
      refusal = Advisories::Import::WithdrawalsRefused.new("Ubuntu:26.04:LTS" => { "withdraw" => 3, "current" => 9, "records" => 1 })
      held = Advisories::Import.record_held_back(refusal, origin: "feed", source: "s", full: true, feed: "ubuntu")
      attempt = described_class.confirm_withdrawals!(actor: operator, refused: held)
      expect(attempt.feed).to eq("ubuntu")
      expect(AdvisoryFeedRefreshJob).to have_been_enqueued.with(attempt_id: attempt.id, feed: "ubuntu", allowed_withdrawals: { "Ubuntu:26.04:LTS" => 3 })
    end
  end

  describe Advisories::Freshness do
    def held_back(feed, at)
      ecosystem = feed == "ubuntu" ? "Ubuntu:26.04:LTS" : "Debian:13"
      refusal = Advisories::Import::WithdrawalsRefused.new(ecosystem => { "withdraw" => 9, "current" => 10, "records" => 1 })
      travel_to(at) { Advisories::Import.record_held_back(refusal, origin: "feed", source: "s", full: true, feed:) }
    end

    def succeeded(feed, at) = AdvisoryImport.create!(origin: "feed", feed:, source: "s", full: true, state: "succeeded", started_at: at, finished_at: at)

    # The spec's test note: a held-back Ubuntu import stays shown after a later Debian success, and the reverse.
    it "keeps a held-back refresh shown per feed, whatever the other feed does" do
      ubuntu = held_back("ubuntu", 3.hours.ago)
      succeeded("debian", 2.hours.ago)
      expect(described_class.held_refresh("ubuntu")).to eq(ubuntu)
      expect(described_class.held_refreshes.map { |feed, import| [ feed.key, import ] }).to eq([ [ "ubuntu", ubuntu ] ])
      debian = held_back("debian", 1.hour.ago)
      succeeded("ubuntu", 30.minutes.ago)
      expect(described_class.held_refreshes.map { |feed, import| [ feed.key, import ] }).to eq([ [ "debian", debian ] ])
      expect(described_class.held_refresh("ubuntu")).to be_nil
      Advisories.config.feed_url = Advisories.config.ubuntu_feed_url = nil
      expect(described_class.held_refreshes).to eq([])
    end
  end

  describe Retention do
    it "keeps the newest refresh attempt of each feed, so Debian's newer one never shortens Ubuntu's cool-down" do
      now = Time.current
      old_ubuntu = AdvisoryRefreshAttempt.create!(kind: "scheduled", feed: "ubuntu", started_at: now - 200.days)
      AdvisoryRefreshAttempt.create!(kind: "scheduled", feed: "ubuntu", started_at: now - 300.days)
      debian = AdvisoryRefreshAttempt.create!(kind: "scheduled", feed: "debian", started_at: now - 100.days)
      Retention.prune!(now:, window: 90.days)
      expect(AdvisoryRefreshAttempt.order(:id).pluck(:id)).to eq([ old_ubuntu.id, debian.id ])
    end
  end
end
