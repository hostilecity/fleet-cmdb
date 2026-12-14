module DebianTriage
  # What the pages call each distribution's triage source, and whether this server has one (UB-TRACKERS, ADR 0036 honesty
  # rules 3 and 8, DEC-22). Every reader of a host's triage freshness and words names the host's own tracker, found from
  # its profile (Releases.for_profile) or its os (Releases.tracker_release), never Debian's for every host.
  #
  # A tracker this server has no source for (none since UB-TRIAGE-SOURCE built Ubuntu's importer; SOURCED) is "not
  # available": its hosts are triaged from the advisory data alone, and their tier says "not checked against" it. A
  # tracker's words are fixed text, never data.
  module Trackers
    # data: the Risk page's "By distribution" table names the data with it (UB-DASH, approved mockup ubuntu/risk.html).
    # rules: the triage rules that read the tracker (ADR 0036 section 5's table; a one-item array is quoted), for the
    # "not available" legend.
    WORDS = {
      "debian" => {
        name: "Debian", source: "the Debian Security Tracker", table: "the Debian Security Tracker's release table", heading: "Debian Security Tracker", setting: "FLEET_DEBIAN_TRACKER_URL",
        qualifier: "Debian's tracker", data: "Debian's tracker", rules: [ "F2, I3, I4, I5, N3, N4, L2, L3" ], who: "the Debian security team's own note", from: "the Debian Security Tracker", anchor: "tracker"
      }.freeze,
      "ubuntu" => {
        name: "Ubuntu", source: "Ubuntu's triage", table: "the release table of Ubuntu's triage", heading: "Ubuntu Security (VEX)", setting: "FLEET_UBUNTU_TRIAGE_URL",
        qualifier: "Ubuntu's triage", data: "Ubuntu's VEX data", rules: [ "F2, I3, I4, N3 for ", [ "ignored" ], ", L4" ], who: "Ubuntu Security's own status", from: "Canonical's VEX data", anchor: "ubuntu_triage",
        # The approved words for a stale Ubuntu tier (UB-MOCKUP's words table, owner 2026-12-08); Debian's keep their date.
        stale: "Ubuntu's triage data is out of date"
      }.freeze
    }.freeze

    # The trackers this server imports: Debian's tracker (DebianTriage::Import) and, since UB-TRIAGE-SOURCE, Ubuntu's VEX
    # data (UbuntuTriage::Import).
    SOURCED = %w[debian ubuntu].freeze

    module_function

    def words(tracker) = WORDS.fetch(tracker.to_s) { WORDS.fetch(DebianTriage::TRACKER) }

    # "Debian", "Ubuntu". Not "name", which would hide Module#name (stub_const calls it).
    def label(tracker) = words(tracker)[:name]

    # Whether this server has a source for the tracker: an importer, and a setting that can turn it off.
    def sourced?(tracker) = SOURCED.include?(tracker.to_s)

    # The configured source URL, or nil (turned off, or no source on this server).
    def url(tracker)
      case tracker.to_s
      when DebianTriage::TRACKER then DebianTriage.config.tracker_url
      when UbuntuTriage::TRACKER then UbuntuTriage.config.url
      end
    end

    # The configured source's host and path (never a query string), or nil when turned off.
    def source(tracker)
      return nil unless url(tracker)

      tracker.to_s == UbuntuTriage::TRACKER ? UbuntuTriage.feed.source : DebianTriage.feed.source
    end

    # The tracker an os belongs to when the release table has no row for it: its os id when that names a tracker
    # ("ubuntu" for an Ubuntu 24.04 host), else Debian's, as before trackers were per distribution.
    def for_os_id(id) = Releases::TRACKERS.include?(id.to_s.downcase) ? id.to_s.downcase : DebianTriage::TRACKER

    # Refuses words that do not cover exactly the trackers the release table may name (config/initializers/debian_triage.rb).
    def check!(words: WORDS, trackers: Releases::TRACKERS)
      raise ArgumentError, "DebianTriage::Trackers::WORDS must name exactly #{trackers.join(', ')}" unless words.keys.sort == trackers.sort
      raise ArgumentError, "DebianTriage::Trackers::SOURCED names an unknown tracker" unless (SOURCED - trackers).empty?

      true
    end
  end
end
