# The outside sources of public security information the server is configured to download, in one list (UB-NEUTRAL,
# UB-S34: the privacy page names them from here). A source whose URL setting is empty is turned off and not listed.
# A distribution's feed or triage source is added here with its setting (UB-OSV, UB-TRIAGE-SOURCE).
#
# Where the data's publisher does not serve the download itself, the page names who is contacted and, after it, whose
# data it is (review of #432): by default KEV comes from CISA's mirror on GitHub and EPSS from Empirical Security, not
# from CISA or FIRST. A host this list does not know is named as it is configured. Canonical's feed keeps UB-OSV's
# words, with the host it is downloaded from after them ("Canonical's Ubuntu security data at
# security-metadata.canonical.com").
module OutsideSources
  # Whether errors are reported to Sentry (ADR 0035): the condition config/initializers/sentry.rb sets it up on. The privacy
  # page names it then (#433).
  def self.error_reports? = ENV["SENTRY_DSN"].present?

  # [what the privacy page calls it, the setting that turns it on, how it names the host it downloads from: not at all
  # (nil), "<who> for <name>" (:for), or "<name> at <host>" (:at)] in the order the page names them.
  SECURITY_INFORMATION = [
    [ "OSV", -> { Rails.configuration.x.advisories.feed_url }, nil ],
    [ "the Debian Security Tracker", -> { Rails.configuration.x.debian_triage.tracker_url }, nil ],
    [ "Canonical's Ubuntu security data", -> { Rails.configuration.x.advisories.ubuntu_feed_url }, :at ],
    [ "CISA's Known Exploited Vulnerabilities catalog", -> { Rails.configuration.x.signals.kev_url }, :for ],
    [ "FIRST's EPSS scores", -> { Rails.configuration.x.signals.epss_url }, :for ]
  ].freeze

  # Who a download host is, in words, for the hosts the defaults and CISA's own feed use.
  HOSTS = { "raw.githubusercontent.com" => "GitHub", "epss.empiricalsecurity.com" => "Empirical Security", "www.cisa.gov" => "CISA" }.freeze

  module_function

  # The sources turned on, in order: "OSV", or "GitHub for CISA's Known Exploited Vulnerabilities catalog".
  def security_information
    SECURITY_INFORMATION.filter_map do |name, url, style|
      configured = url.call
      next if configured.blank?

      case style
      when :for then "#{HOSTS.fetch(host(configured)) { host(configured) }} for #{name}"
      when :at then "#{name} at #{host(configured)}"
      else name
      end
    end
  end

  def host(url) = URI.parse(url).host.to_s.downcase
end
