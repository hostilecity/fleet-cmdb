# The outside sources of public security information the server is configured to download, in one list (UB-NEUTRAL,
# UB-S34: the privacy page names them from here). A source whose URL setting is empty is turned off and not listed.
# A distribution's feed or triage source is added here with its setting (UB-OSV, UB-TRIAGE-SOURCE).
#
# Where the data's publisher does not serve the download itself, the page names who is contacted and, after it, whose
# data it is (review of #432): by default KEV comes from CISA's mirror on GitHub and EPSS from Empirical Security, not
# from CISA or FIRST. A host this list does not know is named as it is configured.
module OutsideSources
  # [what the privacy page calls it, the setting that turns it on, whether the page names the host it downloads from]
  # in the order the page names them.
  SECURITY_INFORMATION = [
    [ "OSV", -> { Rails.configuration.x.advisories.feed_url }, false ],
    [ "the Debian Security Tracker", -> { Rails.configuration.x.debian_triage.tracker_url }, false ],
    [ "CISA's Known Exploited Vulnerabilities catalog", -> { Rails.configuration.x.signals.kev_url }, true ],
    [ "FIRST's EPSS scores", -> { Rails.configuration.x.signals.epss_url }, true ]
  ].freeze

  # Who a download host is, in words, for the hosts the defaults and CISA's own feed use.
  HOSTS = { "raw.githubusercontent.com" => "GitHub", "epss.empiricalsecurity.com" => "Empirical Security", "www.cisa.gov" => "CISA" }.freeze

  module_function

  # The sources turned on, in order: "OSV", or "GitHub for CISA's Known Exploited Vulnerabilities catalog".
  def security_information
    SECURITY_INFORMATION.filter_map do |name, url, by_host|
      configured = url.call
      next if configured.blank?

      by_host ? "#{host_name(configured)} for #{name}" : name
    end
  end

  def host_name(url)
    host = URI.parse(url).host.to_s.downcase
    HOSTS.fetch(host, host)
  end
end
