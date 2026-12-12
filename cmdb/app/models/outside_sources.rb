# The outside sources of public security information the server is configured to download, in one list (UB-NEUTRAL,
# UB-S34: the privacy page names them from here). A source whose URL setting is empty is turned off and not listed.
# A distribution's feed or triage source is added here with its setting (UB-OSV, UB-TRIAGE-SOURCE).
module OutsideSources
  # [what the privacy page calls it, the setting that turns it on] in the order the page names them.
  SECURITY_INFORMATION = [
    [ "OSV", -> { Rails.configuration.x.advisories.feed_url } ],
    [ "the Debian Security Tracker", -> { Rails.configuration.x.debian_triage.tracker_url } ],
    [ "CISA's Known Exploited Vulnerabilities catalog", -> { Rails.configuration.x.signals.kev_url } ],
    [ "FIRST's EPSS scores", -> { Rails.configuration.x.signals.epss_url } ]
  ].freeze

  module_function

  # The names of the sources turned on, in order.
  def security_information = SECURITY_INFORMATION.filter_map { |name, url| name if url.call.present? }
end
