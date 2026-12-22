# The Debian Security Tracker's triage beside each finding (P2-S16, ADR 0022). Environment files may set any of
# these first; tests do. Staleness uses FLEET_ADVISORY_MAX_AGE_HOURS and the truncation guard
# FLEET_ADVISORY_WITHDRAW_SHARE, as for OSV (config/initializers/advisories.rb).
Rails.application.configure do
  triage = config.x.debian_triage

  # The one JSON document the scheduled refresh downloads. HTTPS only. Set it empty to turn the refresh off (a
  # server without internet access imports the file with bin/rails advisories:triage_import instead).
  triage.tracker_url = ENV.fetch("FLEET_DEBIAN_TRACKER_URL", "https://security-tracker.debian.org/tracker/data/json").presence unless triage.key?(:tracker_url)

  # The largest document downloaded or imported, in MB. Measured on 2026-11-07 at 84.2 MiB (server/README.md).
  triage.max_download_bytes ||= begin
    value = ENV["FLEET_DEBIAN_TRACKER_MAX_DOWNLOAD_MB"].presence || "512"
    megabytes = Integer(value, 10, exception: false)
    raise "FLEET_DEBIAN_TRACKER_MAX_DOWNLOAD_MB must be a whole number of megabytes, at least 1 (got #{value.inspect})" unless megabytes&.positive?

    megabytes.megabytes
  end

  # The release table (config/triage_releases.yml), keyed by tracker (DEC-36): { "debian" => { ["debian", "13"] => "trixie",
  # ["debian", nil] => "sid" }, "ubuntu" => { ["ubuntu", "26.04"] => "resolute" } }. Checked here, so a mistake stops the
  # server from starting rather than importing nothing. releases is Debian's tracker's table, which Debian's import and
  # every reader of Debian's triage use (DebianTriage::Releases).
  config.after_initialize do
    triage.trackers ||= DebianTriage::Releases.load(Rails.root.join("config/triage_releases.yml"))
    triage.releases ||= triage.trackers.fetch(DebianTriage::TRACKER)
    # Each tracker the file may name has its words (UB-TRACKERS), so no page falls back to another tracker's.
    DebianTriage::Trackers.check!
  end

  config.after_initialize do
    url = Rails.configuration.x.debian_triage.tracker_url
    raise "FLEET_DEBIAN_TRACKER_URL must be an https:// URL" if url && !URI.parse(url).is_a?(URI::HTTPS)
  rescue URI::InvalidURIError
    raise "FLEET_DEBIAN_TRACKER_URL must be an https:// URL"
  end
end
