require "rails_helper"

# The scheduled refresh of Ubuntu's triage (UB-TRIAGE-SOURCE, UB-S13; ADR 0036 section 4). All outbound HTTP is stubbed.
# It is DebianTriageRefreshJob's per tracker: conditional, retried, failures recorded; no redirect to another host.
RSpec.describe UbuntuTriageRefreshJob, type: :job do
  include ActiveJob::TestHelper

  let(:url) { "https://security-metadata.example.lan/vex/vex-all.tar.xz" }
  let(:archive) { vex_archive(vex_fixture_entries).binread }

  before do
    debian_host(os: { "id" => "ubuntu", "version_id" => "26.04" }, packages: nil)
    clear_enqueued_jobs
  end

  around do |example|
    saved = UbuntuTriage.config.url
    UbuntuTriage.config.url = url
    example.run
  ensure
    UbuntuTriage.config.url = saved
  end

  def refresh(**)
    perform_enqueued_jobs { described_class.perform_later(**) }
    TriageImport.where(tracker: "ubuntu").order(:id).last
  rescue Minitest::UnexpectedError => e
    raise e.error
  end

  def stub_archive(**response)
    stub_request(:get, url).to_return({ status: 200, body: archive, headers: { "ETag" => '"v1"', "Last-Modified" => "Tue, 08 Dec 2026 06:58:36 GMT" } }.merge(response))
  end

  it "downloads the archive as xz, stores its pockets, and asks conditionally the next time" do
    stub_archive
    import = refresh
    expect(a_request(:get, url).with(headers: { "Accept" => "application/x-xz, application/octet-stream" })).to have_been_made.once
    expect(import).to have_attributes(origin: "feed", source: "security-metadata.example.lan/vex/vex-all.tar.xz", state: "succeeded", etag: '"v1"',
                                      releases: %w[esm-apps/resolute esm-infra/resolute resolute])
    expect(TriageEntry.where(tracker: "ubuntu").count).to eq(81)
    travel 7.hours do
      stub_request(:get, url).with(headers: { "If-None-Match" => '"v1"' }).to_return(status: 304)
      expect(refresh).to have_attributes(state: "succeeded", counts: { "not_modified" => true }, releases: %w[esm-apps/resolute esm-infra/resolute resolute])
      expect(DebianTriage::Freshness.statuses.find { |s| s.tracker == "ubuntu" }.stale).to be(false)
    end
    expect(TriageImport.where(tracker: "debian")).to be_empty # Debian's tracker is not refreshed by it
  end

  it "follows no redirect to another host, and records the failure after its retries" do
    stub_request(:get, url).to_return(status: 302, headers: { "Location" => "https://mirror.example.lan/vex-all.tar.xz" })
    import = begin
      refresh
    rescue Advisories::Feed::Unavailable
      TriageImport.where(tracker: "ubuntu").sole
    end
    expect(a_request(:get, "https://mirror.example.lan/vex-all.tar.xz")).not_to have_been_made
    expect(import).to have_attributes(state: "failed", origin: "feed")
    expect(import.reason).to include("mirror.example.lan")
    expect(TriageEntry.where(tracker: "ubuntu")).to be_empty
  end

  it "does nothing when turned off, and imports nothing with no active Ubuntu host" do
    UbuntuTriage.config.url = nil
    expect(described_class.new.perform).to be_nil
    UbuntuTriage.config.url = url
    Host.active.find_each { |host| host.retire!(actor: Audit::SYSTEM) }
    expect(described_class.new.perform).to have_attributes(state: "succeeded", reason: UbuntuTriage::Import::NO_HOSTS)
    expect(a_request(:get, url)).not_to have_been_made
  end
end
