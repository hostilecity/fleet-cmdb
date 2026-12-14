# Ubuntu's own triage beside each Ubuntu finding (UB-TRIAGE-SOURCE #385, ADR 0036 sections 4 and 5, DEC-22): Canonical's
# VEX archive, imported as the second tracker beside Debian's (DebianTriage), in ADR 0022's role. It annotates findings
# and never changes their state, severity or counts.
#
# - UbuntuTriage::Document reduces one OpenVEX document to (pocket, source package, CVE) rows, from its statements'
#   arch=source purls (UB-SPIKE).
# - UbuntuTriage::Reader yields the archive's vex/cve/ documents through UB-OSV's bounded tar.xz reader, with limits of
#   its own (VEX_LIMITS).
# - UbuntuTriage::Import stores the rows of the pockets of the releases active hosts report, each pocket replaced in one
#   transaction, behind the truncation guard, and audits the import.
# - UbuntuTriage::Pockets says which pockets a profile reads, and which row decides when two do (ADR 0036 section 5).
# - UbuntuTriageRefreshJob downloads the archive on a schedule, and after the Ubuntu feed's "Refresh now".
#
# Freshness, the release table and the per-tracker words stay in DebianTriage (Freshness, Releases, Trackers), which
# already read every tracker's rows by name (UB-TRACKERS).
module UbuntuTriage
  TRACKER = "ubuntu".freeze

  # The pockets a release's rows come in (the purl's distro qualifier): the release itself, and Ubuntu Pro's ESM pockets
  # (Ecosystems::POCKETS), "esm-infra/resolute" and "esm-apps/resolute". A pocket of any other name ("fips/resolute") is
  # read by no profile, so it is counted, never stored.
  def self.pockets(release) = [ release, *Ecosystems::POCKETS.map { |pocket| "#{pocket}/#{release}" } ]

  # The release a pocket belongs to: "resolute" for "esm-apps/resolute".
  def self.release_of(pocket) = pocket.to_s.split("/").last

  # The ESM service a pocket is ("esm-apps"), or nil for the release's own: a fix there needs Ubuntu Pro. Derived from the
  # pocket, never from VEX's notes (UB-SPIKE: no vex/cve/ statement carries the Pro note).
  def self.pro_pocket(pocket)
    service, release = pocket.to_s.split("/", 2)
    service if release && Ecosystems::POCKETS.include?(service)
  end

  # Caps of the VEX archive (UB-SPIKE, 2026-12-08, about 3x headroom): 81.8 MiB compressed, 31.0 GiB decompressed, 87,702
  # entries, the largest 16.6 MiB; the value cap and the 30-minute limit are UB-OSV's.
  VEX_LIMITS = Advisories::TarXzReader::Limits.new(record_bytes: 64.megabytes, entries: 300_000, total_bytes: 96.gigabytes, values: 1_000_000)
  # The read's limit, in wall-clock seconds (a CLOCK_MONOTONIC deadline; the xz child gets as many CPU seconds), kept at 30
  # minutes (owner, on the review of #460). The real archive read in 422 s on an idle 2-CPU VM, about 4x headroom on
  # wall time; Data sources warns once a read takes more than half of it (counts "read_seconds"). The store step has its
  # own limit (Import::STORE_SECONDS).
  TIME_LIMIT = 30.minutes.to_i
  # Canonical's attribution, shared with the Ubuntu OSV feed (UB-SPIKE, CC BY-SA 4.0).
  ATTRIBUTION = Advisories::Feeds::UBUNTU_ATTRIBUTION

  module_function

  def config = Rails.configuration.x.ubuntu_triage

  # Ubuntu's page for a CVE (UB-S14): built only from a validated CVE id.
  def cve_url_for(cve_id) = (cve_id.to_s.match?(AdvisoryCves::PATTERN) ? "https://ubuntu.com/security/#{cve_id}" : nil)

  # The archive's documents, through UB-OSV's bounded tar.xz reader with the VEX caps and the download limit as its
  # compressed cap. No ecosystem names are searched in a refused entry: one is counted as malformed.
  def reader(path, name: nil)
    Advisories::TarXzReader.new(path, name:, max_archive_bytes: config.max_download_bytes, limits: VEX_LIMITS, ecosystems: [])
  end

  # No redirect to another host is followed (ADR 0036 decision 8): the egress allowlist names security-metadata.canonical.com.
  def feed
    Advisories::Feed.new(url: config.url, token: nil, max_bytes: config.max_download_bytes, label: "Ubuntu triage (VEX) feed",
                         accept: "application/x-xz, application/octet-stream", suffix: ".tar.xz", redirect_hosts: [], redirect_setting: nil)
  end
end
