require "fugit" # Solid Queue's own parser for config/recurring.yml schedules

# What the Advisory data sources page shows of the Debian Security Tracker (P2-D08, ADR 0022; approved mockups
# data-sources.html#tracker, data-sources-stale.html, data-sources-held.html, owner decisions T2, T4, T8 on #134):
# the releases the fleet's active hosts use, with their freshness, entry counts, and host counts; the source as
# configured (host and path only); the newest held-back import while it is the latest; and the recent imports.
# Every count is aggregated in the database. It has no upload and no button of its own: the advisory feed's
# "Refresh now" refreshes it right after OSV (Advisories::ManualRefresh).
#
# One panel per tracker (UB-TRACKERS, UB-S41; approved mockups ubuntu/data-sources.html and data-sources-states.html):
# Debian's as before, always; another tracker's once an active host uses one of its releases or it has stored data
# (shown?), so a Debian-only server's page is as before, in the same statements (the panels share the freshness and
# the active hosts' counts). A tracker this server has no source for (Ubuntu's until
# UB-TRIAGE-SOURCE) is drawn as "not available".
class TriageDataSources
  RECENT_IMPORTS = 10
  SCHEDULE_KEY = "debian_triage_refresh".freeze

  # status: DebianTriage::Freshness::Status. name: "Debian 13". ecosystem: the OSV ecosystem of the same release,
  # or nil. held: the latest held-back import kept this release's previous data.
  Release = Data.define(:status, :name, :ecosystem, :hosts, :entries, :open, :no_dsa, :postponed, :ignored, :held) do
    def release = status.release
  end

  # The panels Data sources draws, Debian's first. Every tracker's freshness and the active hosts per os are read once
  # (two queries) and shared by the panels.
  def self.panels(now: Time.current)
    statuses = DebianTriage::Freshness.statuses(now:)
    os_counts = active_os_counts
    DebianTriage::Releases::TRACKERS.map { |tracker| new(now:, tracker:, statuses:, os_counts:) }.select(&:shown?)
  end

  # Active hosts (the set Compliance lists) per [os id, version_id], counted in the database.
  def self.active_os_counts
    os_id = Arel.sql("lower(host_inventories.stable -> 'os' ->> 'id')")
    version = Arel.sql("host_inventories.stable -> 'os' ->> 'version_id'")
    HostInventory.joins(:host).merge(Host.active).group(os_id, version).count
  end

  attr_reader :tracker

  def initialize(now: Time.current, tracker: DebianTriage::TRACKER, statuses: nil, os_counts: nil)
    @now = now
    @tracker = tracker
    @statuses = statuses&.select { |status| status.tracker == tracker }
    @os_counts = os_counts
  end

  def words = DebianTriage::Trackers.words(tracker)

  def debian? = tracker == DebianTriage::TRACKER

  # Whether this server has a source for the tracker (DebianTriage::Trackers.sourced?).
  def available? = DebianTriage::Trackers.sourced?(tracker)

  # Debian's panel always; another's once an active host uses one of its releases or one of its releases has stored data.
  def shown? = debian? || host_counts.values.any?(&:positive?) || statuses.any? { |status| !status.never? }

  def configured? = !DebianTriage::Trackers.url(tracker).nil?

  # The tracker's host and path, never a query string; nil when the refresh is off.
  def source = configured? ? DebianTriage.feed.source : nil

  def statuses = @statuses ||= DebianTriage::Freshness.statuses(now: @now).select { |status| status.tracker == tracker }

  # The newest held-back import when no import has fully succeeded since (T4), or nil.
  def held_import = defined?(@held_import) ? @held_import : (@held_import = DebianTriage::Freshness.held_import(tracker))

  # The releases in the release table that active hosts use, by name.
  def releases
    @releases ||= begin
      hosts = host_counts
      used = statuses.select { |status| hosts[status.release].to_i.positive? }
      counts = entry_counts(used.map(&:release))
      held = held_import&.counts&.fetch("releases", {}) || {}
      used.map do |status|
        id, version_id = release_os(status.release)
        entries, open, no_dsa, postponed, ignored = counts.fetch(status.release, [ 0, 0, 0, 0, 0 ])
        Release.new(status:, name: [ id.to_s.capitalize, version_id ].compact.join(" "), ecosystem: Ecosystems::TABLE[[ id.to_s, version_id.to_s ]],
                    hosts: hosts[status.release], entries:, open:, no_dsa:, postponed:, ignored:,
                    held: held.dig(status.release, "outcome") == "held_back")
      end
    end
  end

  # The statuses of the releases active hosts use, for the page's freshness line. A tracker with no source reads none of
  # its entries or imports for it (review of #428): its statuses and the shared host counts are already read.
  def freshness_statuses = available? ? releases.map(&:status) : statuses.select { |status| host_counts[status.release].positive? }

  # Active hosts (the set Compliance lists) per release of this tracker in the release table, counted in the database.
  def host_counts
    @host_counts ||= (@os_counts || self.class.active_os_counts).each_with_object(Hash.new(0)) do |((id, version_id), count), hosts|
      own, release = DebianTriage::Releases.tracker_release("id" => id, "version_id" => version_id)
      hosts[release] += count if own == tracker
    end
  end

  # Imports in the order they finished, newest first.
  def imports = TriageImport.where(tracker:).includes(:operator).order(finished_at: :desc, id: :desc).limit(RECENT_IMPORTS).to_a

  # How many scheduled refreshes in a row have failed since the last import that stored data, for the stale notice.
  def failed_refreshes
    last = TriageImport.where(tracker:).stored.maximum(:finished_at)
    scope = TriageImport.where(tracker:, origin: "feed", state: "failed")
    (last ? scope.where(TriageImport.arel_table[:finished_at].gt(last)) : scope).count
  end

  # [seconds between two scheduled runs, seconds after the advisory feed's run], or nil when this environment does
  # not schedule it.
  def self.schedule
    triage, osv = crons
    return nil unless triage

    first = triage.next_time(Time.utc(2026, 1, 1))
    interval = (triage.next_time(first).to_t - first.to_t).round
    after = osv && ((first.to_t - osv.next_time(Time.utc(2026, 1, 1)).to_t).round % interval)
    [ interval, after ]
  end

  # When the scheduled refresh runs next, for "Next refresh in about 4 hours" (#148), or nil when this environment
  # does not schedule it.
  def self.next_refresh(now = Time.current) = crons.first&.next_time(now)&.to_t

  # This environment's recurring jobs, from config/recurring.yml.
  def self.recurring_jobs = YAML.safe_load_file(Rails.root.join("config/recurring.yml")).fetch(Rails.env, nil) || {}

  # [the tracker refresh's schedule, the advisory feed's], each nil when this environment does not schedule it.
  def self.crons
    jobs = recurring_jobs
    [ SCHEDULE_KEY, "advisory_feed_refresh" ].map { |key| (cron = jobs.dig(key, "schedule")) && (Fugit.parse_cron(cron) || Fugit.parse_nat(cron)) }
  end
  private_class_method :crons

  private

  # release => [entries, open, open with a plain no-DSA note, postponed, ignored], in one query.
  def entry_counts(releases)
    return {} if releases.empty?

    open = "status = 'open'"
    TriageEntry.where(tracker:, release: releases).group(:release)
               .pluck(:release, Arel.sql("count(*)"), Arel.sql("count(*) FILTER (WHERE #{open})"),
                      Arel.sql("count(*) FILTER (WHERE #{open} AND no_dsa AND coalesce(no_dsa_reason, '') NOT IN ('postponed', 'ignored'))"),
                      Arel.sql("count(*) FILTER (WHERE #{open} AND no_dsa_reason = 'postponed')"), Arel.sql("count(*) FILTER (WHERE #{open} AND no_dsa_reason = 'ignored')"))
               .to_h { |release, *counts| [ release, counts ] }
  end

  # The [os id, version_id] a release is mapped from (the first row of the release table that names it).
  def release_os(release) = DebianTriage::Releases.trackers.fetch(tracker).key(release) || [ nil, nil ]
end
