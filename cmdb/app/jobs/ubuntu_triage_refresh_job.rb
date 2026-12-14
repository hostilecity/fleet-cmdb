# Refreshes Ubuntu's triage (UB-TRIAGE-SOURCE #385, UB-S13; ADR 0036 section 4) from FLEET_UBUNTU_TRIAGE_URL, on the
# schedule in config/recurring.yml (every 6 hours, 15 minutes after the Ubuntu advisory refresh), after the Ubuntu feed's
# "Refresh now" (Advisories::ManualRefresh), or from bin/rails advisories:triage_refresh TRACKER=ubuntu. Does nothing when
# no URL is configured.
#
# Everything is DebianTriageRefreshJob's, per tracker: the conditional request on the validators of the latest clean feed
# import of the same pockets, "not modified" recorded as a refresh, retries with backoff, the failure recorded and audited
# after the last attempt, and a held-back import ending normally. What differs: the archive comes through
# UbuntuTriage.feed (no redirect to another host, at most FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB) and is read by the bounded
# tar.xz reader with the VEX caps and a 30-minute limit, into UbuntuTriage::Import.
class UbuntuTriageRefreshJob < DebianTriageRefreshJob
  private

  def tracker = UbuntuTriage::TRACKER
  def feed = UbuntuTriage.feed
  def importer = UbuntuTriage::Import
  def releases_in_use = DebianTriage::Releases.in_use(UbuntuTriage::TRACKER)
  def source_name = "Ubuntu triage (VEX)"
  def setting = "FLEET_UBUNTU_TRIAGE_URL"
  def reader(path) = UbuntuTriage.reader(path, name: File.basename(@source))

  # A clean import stores every pocket of the releases hosts report.
  def kept_releases = releases_in_use.flat_map { |release| UbuntuTriage.pockets(release) }.sort
end
