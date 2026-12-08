# The fleet Risk page (VT-RISK-PAGE #263, VT-D07, FR-2.6; approved mockup risk-overview.html, epic decision 20): read-only,
# from the summaries, the daily totals, the quick wins, and the decisions (FleetRisk), in a fixed number of statements
# whatever the fleet size, on a caught-up replica when one is configured (#198, #237). Live, as the fleet pages.
class RiskController < ApplicationController
  reads_from_replica only: %i[show decisions]

  def show
    @advisory_freshness = Advisories::Freshness.statuses
    @signal_statuses = Signals::Freshness.statuses
    trackers = DebianTriage::Freshness.statuses.index_by(&:release)
    # The fleet's releases with Debian tracker data, and each one's status (never imported when the table has none).
    @trackers = @advisory_freshness.filter_map { |status| DebianTriage::Releases.for_ecosystem(status.ecosystem) }.uniq.map do |release|
      trackers.fetch(release) { DebianTriage::Freshness::Status.new(release:, updated_at: nil, stale: true) }
    end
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
  # ecosystem, so a +pro key is withheld with Ubuntu:26.04:LTS), or whose release's tracker data is stale or never
  # imported: a run or badge on their hosts is withheld (VT-M5 rule 2; VulnerabilityExposure.withheld).
  def stale_ecosystems
    stale_trackers = @trackers.select(&:stale).map(&:release)
    Ecosystems::PROFILES.keys.select do |profile|
      Advisories::Freshness.stale_for?(@advisory_freshness, profile) || DebianTriage::Releases.for_ecosystem(profile).in?(stale_trackers)
    end
  end
end
