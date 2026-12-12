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
    expect(helper.import_matching_text("packages" => "all", "hosts" => 3)).to eq("Findings are matched again for every package of the ecosystems it changed most, on 3 hosts in the fleet.")
    expect(helper.import_matching_text("packages" => 0, "hosts" => 0)).to eq("No package's advisories changed.")
    expect(helper.import_matching_text("packages" => 2, "hosts" => 1)).to eq("Findings are matched again for the 2 changed packages, installed on 1 host in the fleet when the import finished.")
  end
end
