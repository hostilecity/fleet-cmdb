require "rails_helper"

# The scheduled feed in words on the Advisory data sources page (P2-D06, data-sources.html).
RSpec.describe DataSourcesHelper, type: :helper do
  let(:feed) do
    AdvisoryDataSources::FeedInfo.new(info: Advisories::Feeds.for("debian"), source: "feeds.example.lan/osv/Debian/all.zip", schedule: 6.hours.to_i, attempts: 5,
                                      max_age: 48.hours, token: false, refresh_at: nil, last_attempt: nil, last_full: nil, failed: 0)
  end

  it "says how often the feed is refreshed and how many attempts each refresh gets" do
    expect(helper.feed_schedule_text(feed)).to eq("Every 6 hours, up to 5 attempts with backoff")
  end

  it "says when this environment does not schedule the refresh" do
    expect(helper.feed_schedule_text(feed.with(schedule: nil))).to eq("Not scheduled in this environment; run bin/rails advisories:refresh")
  end

  it "words an upload's re-match, every package included (review of #423)" do
    # Third review of #423: the ecosystem every package of which changed is named, the others' packages counted.
    expect(helper.import_matching_text("packages" => 0, "hosts" => 3, "all" => [ "Ubuntu:26.04:LTS" ]))
      .to eq("Findings are matched again for every package of Ubuntu 26.04 LTS (resolute), on the 3 hosts in the fleet reading them when the import finished.")
    expect(helper.import_matching_text("packages" => 1, "hosts" => 1, "all" => %w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS]))
      .to eq("Findings are matched again for every package of Ubuntu 26.04 LTS (resolute) and Ubuntu Pro (ESM) fixes for Ubuntu 26.04 LTS, " \
             "and for the 1 changed package of the other releases, on the 1 host in the fleet reading them when the import finished.")
    expect(helper.import_matching_text("packages" => 0, "hosts" => 0)).to eq("No package's advisories changed.")
    expect(helper.import_matching_text("packages" => 2, "hosts" => 1)).to eq("Findings are matched again for the 2 changed packages, installed on 1 host in the fleet when the import finished.")
  end

  # Third review of #423: an import past Advisories::Import::Changed::LIMIT says so, feed refreshes as well as uploads.
  it "says which ecosystems' packages were all treated as changed, in the last full import and the import's line" do
    import = AdvisoryImport.new(state: "succeeded", origin: "feed", feed: "ubuntu", full: true, finished_at: Time.utc(2026, 12, 8, 9, 12),
                                counts: { "records" => 3, "created" => 3, "all_changed" => [ "Ubuntu:26.04:LTS" ] })
    words = "all packages of Ubuntu 26.04 LTS (resolute) treated as changed (more than 10,000 changed names exceeded the limit)"
    expect(helper.import_all_changed_text(import)).to eq(words)
    expect(helper.feed_last_full_text(import)).to end_with("; 0 oversized; #{words}")
    expect(helper.import_summary(import)).to eq("3 records read: 3 new, 0 changed, 0 withdrawn; #{words}")
    import.counts = import.counts.merge("malformed" => 1)
    allow(helper).to receive(:advisory_import_path).and_return("/imports/1")
    expect(helper.import_summary(import)).to end_with("malformed and skipped</a>; #{words}")
    expect(helper.import_all_changed_text(AdvisoryImport.new(counts: {}))).to be_nil
    expect(helper.feed_last_full_text(AdvisoryImport.new(finished_at: Time.current, counts: {}))).not_to include("treated as changed")
  end
end
