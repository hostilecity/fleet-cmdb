require "rails_helper"

# How old each release's Debian triage is (P2-S16): its own last success, apart from OSV's.
RSpec.describe DebianTriage::Freshness do
  def curl(n, releases: %w[trixie bookworm])
    tracker_document("curl" => (1..n).to_h { |i| [ "CVE-2026-#{10_000 + i}", releases.index_with { tracker_release } ] })
  end

  def debian = described_class.statuses.select { |s| s.tracker == "debian" }

  it "is never refreshed, then fresh per release stored, then stale past FLEET_ADVISORY_MAX_AGE_HOURS" do
    expect(described_class.statuses.map { |s| [ s.tracker, s.release, s.never?, s.stale ] })
      .to eq(%w[bookworm forky sid trixie].map { |r| [ "debian", r, true, true ] } + [ [ "ubuntu", "resolute", true, true ] ])
    import_triage(curl(10))
    expect(debian.map(&:stale)).to all(be(false))
    # A Debian import never freshens Ubuntu's triage (UB-TRACKERS, honesty rule 8).
    expect(described_class.statuses.last).to have_attributes(tracker: "ubuntu", release: "resolute", updated_at: nil, stale: true)
    expect(Advisories::Freshness.statuses.first).to be_never # OSV's freshness is its own
    travel 49.hours do
      expect(described_class.statuses.map(&:stale)).to all(be(true))
    end
  end

  it "does not refresh a release a held-back import kept back, and names that import until one succeeds" do
    import_triage(curl(10))
    travel 1.hour do
      held = import_triage(curl(10, releases: %w[bookworm]))
      expect(held.state).to eq("held_back")
      statuses = debian.index_by(&:release)
      expect(statuses["bookworm"].updated_at).to be > statuses["trixie"].updated_at
      expect(described_class.held_import).to eq(held)
    end
    travel 2.hours do
      import_triage(curl(10))
      expect(described_class.held_import).to be_nil
    end
  end

  it "names a held-back import when none has succeeded" do
    TriageImport.create!(tracker: "debian", origin: "feed", source: "x/json", state: "held_back", started_at: Time.current, finished_at: Time.current)
    expect(described_class.held_import).to be_present
  end

  # UB-TRACKERS: each tracker's releases go by its own imports, and a profile reads its own tracker's release, mapped
  # through the fleet profile table, never by splitting its key (review of #420).
  it "keeps each tracker's freshness apart, and gives each profile its own tracker's status" do
    at = 1.hour.ago
    TriageImport.create!(tracker: "ubuntu", origin: "file", source: "vex", state: "succeeded", releases: %w[resolute esm-apps/resolute esm-infra/resolute], started_at: at, finished_at: at)
    statuses = described_class.statuses
    expect(statuses.find { |s| s.tracker == "ubuntu" }).to have_attributes(release: "resolute", stale: false)
    expect(statuses.select { |s| s.tracker == "debian" }.map(&:stale)).to all(be(true)) # a Ubuntu import says nothing about Debian
    expect(described_class.for_profile(statuses, "Ubuntu:26.04:LTS")).to have_attributes(tracker: "ubuntu", release: "resolute", stale: false)
    expect(described_class.for_profile(statuses, "Ubuntu:26.04:LTS+pro")).to have_attributes(tracker: "ubuntu", release: "resolute", stale: false)
    expect(described_class.for_profile(statuses, "Debian:13")).to have_attributes(tracker: "debian", release: "trixie", stale: true)
    expect(described_class.for_profile([], "Debian:13")).to have_attributes(tracker: "debian", release: "trixie", updated_at: nil, stale: true)
    expect(described_class.for_profile(statuses, nil)).to be_nil
    expect(described_class.for_profile(statuses, "Debian:12")).to be_nil
    expect(described_class.held_import("ubuntu")).to be_nil
    TriageImport.create!(tracker: "debian", origin: "feed", source: "x/json", state: "held_back", started_at: at, finished_at: at)
    expect(described_class.held_import("ubuntu")).to be_nil # another tracker's held import is not Ubuntu's
    expect(described_class.held_import).to be_present
  end

  # UB-TRIAGE-SOURCE: a Ubuntu release is as fresh as the least fresh of its pockets, so a pocket held back or dropped makes
  # it stale rather than letting the others hide it. Debian's releases are their own single pocket, as before.
  it "takes a Ubuntu release's freshness from the least fresh of its pockets" do
    recent = 1.hour.ago
    old = 3.days.ago
    TriageImport.create!(tracker: "ubuntu", origin: "file", source: "vex", state: "succeeded", releases: %w[resolute esm-infra/resolute], started_at: recent, finished_at: recent)
    ubuntu = -> { described_class.statuses.find { |s| s.tracker == "ubuntu" } }
    expect(ubuntu.call).to have_attributes(updated_at: nil, stale: true) # esm-apps/resolute never stored
    TriageImport.create!(tracker: "ubuntu", origin: "file", source: "vex", state: "held_back", releases: %w[esm-apps/resolute], started_at: old, finished_at: old)
    expect(ubuntu.call.updated_at).to be_within(1.second).of(old)
    expect(ubuntu.call.stale).to be(true)
    TriageImport.create!(tracker: "ubuntu", origin: "file", source: "vex", state: "succeeded", releases: UbuntuTriage.pockets("resolute"), started_at: recent, finished_at: recent)
    expect(ubuntu.call).to have_attributes(stale: false)
    expect(described_class.pockets("debian", "trixie")).to eq(%w[trixie])
    expect(described_class.pockets("ubuntu", "resolute")).to eq(%w[resolute esm-infra/resolute esm-apps/resolute])
  end
end
