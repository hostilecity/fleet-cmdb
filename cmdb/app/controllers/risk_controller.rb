# The fleet Risk page (VT-RISK-PAGE #263, VT-D07, FR-2.6; approved mockup risk-overview.html, epic decision 20): read-only,
# from the summaries, the daily totals, the quick wins, and the decisions (FleetRisk), in a fixed number of statements
# whatever the fleet size, on a caught-up replica when one is configured (#198, #237). Live, as the fleet pages.
class RiskController < ApplicationController
  reads_from_replica only: %i[show decisions]

  def show
    @advisory_freshness = Advisories::Freshness.statuses
    @signal_statuses = Signals::Freshness.statuses
    # Every tracker release's status (one query), and the fleet's profiles' own (UB-TRACKERS: Ubuntu's for Ubuntu
    # profiles; never imported when the statuses have none for it), for the freshness line and the tier qualifiers.
    @tracker_statuses = DebianTriage::Freshness.statuses
    # [[profile, its tracker's status]], for the tier qualifiers, which name the profile's distribution (UB-DASH).
    @tracker_profiles = @advisory_freshness.filter_map { |status| (tracker = DebianTriage::Freshness.for_profile(@tracker_statuses, status.ecosystem)) && [ status.ecosystem, tracker ] }
                                           .uniq { |_, tracker| tracker }
    @trackers = @tracker_profiles.map(&:last)
    @badges = Setting.vulnerability_badges
    @package_interval = ReportSchedule.intervals.fetch("packages")
    @risk = FleetRisk.new(badges: @badges, stale_ecosystems: stale_ecosystems)
  end

  # Every decision due on the active hosts (#329, owner decision 2026-12-03), linked from the panel's "Show all N": by
  # kind, in keyset pages (FleetDecisionsDue), in a fixed number of statements a page whatever the fleet size.
  def decisions
    @advisory_freshness = Advisories::Freshness.statuses
    @signal_statuses = Signals::Freshness.statuses
    @due = FleetDecisionsDue.new(params.permit(:kind, :after, :before))
  end

  private

  # The profiles whose advisory data is stale or not listed (Advisories::Freshness.stale_for?, by the profile's verdicts
  # ecosystem, so a +pro key is withheld with Ubuntu:26.04:LTS), or whose own tracker's data is stale, never imported or
  # not available (UB-TRACKERS: a stale Debian tracker never withholds a Ubuntu host, and the reverse): a run or badge
  # on their hosts is withheld (VT-M5 rule 2; VulnerabilityExposure.withheld).
  def stale_ecosystems
    Ecosystems::PROFILES.keys.select do |profile|
      Advisories::Freshness.stale_for?(@advisory_freshness, profile) || DebianTriage::Freshness.for_profile(@tracker_statuses, profile)&.stale
    end
  end
end
