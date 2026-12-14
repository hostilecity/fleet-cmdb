# Ubuntu's triage beside each Ubuntu finding (UB-TRIAGE-SOURCE #385, ADR 0036 section 4). Environment files may set any of
# these first; tests do. Staleness uses FLEET_ADVISORY_MAX_AGE_HOURS and the truncation guard FLEET_ADVISORY_WITHDRAW_SHARE,
# as for Debian's tracker (config/initializers/debian_triage.rb).
Rails.application.configure do
  triage = config.x.ubuntu_triage

  # Canonical's VEX archive (owner decisions 4 and 8: fetched directly, from the publisher of the Ubuntu OSV feed). HTTPS
  # only, no redirect to another host. It ships set, as the Ubuntu OSV feed does: until the egress allowlist allows
  # security-metadata.canonical.com the refresh fails visibly (failed jobs, Data sources), never silently. Empty turns
  # the refresh off (bin/rails advisories:triage_import TRACKER=ubuntu FILE=... still imports a file).
  triage.url = ENV.fetch("FLEET_UBUNTU_TRIAGE_URL", "https://security-metadata.canonical.com/vex/vex-all.tar.xz").presence unless triage.key?(:url)

  # The largest archive downloaded or imported, in MB, also the tar.xz reader's compressed cap: 81.8 MiB on 2026-12-08
  # (UB-SPIKE).
  triage.max_download_bytes ||= begin
    value = ENV["FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB"].presence || "256"
    megabytes = Integer(value, 10, exception: false)
    raise "FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB must be a whole number of megabytes, at least 1 (got #{value.inspect})" unless megabytes&.positive?

    megabytes.megabytes
  end

  config.after_initialize do
    url = Rails.configuration.x.ubuntu_triage.url
    raise "FLEET_UBUNTU_TRIAGE_URL must be an https:// URL" if url && !URI.parse(url).is_a?(URI::HTTPS)
  rescue URI::InvalidURIError
    raise "FLEET_UBUNTU_TRIAGE_URL must be an https:// URL"
  end
end
