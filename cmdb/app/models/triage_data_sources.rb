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
# the active hosts' counts). A tracker this server has no source for is drawn as "not available" (none since
# UB-TRIAGE-SOURCE). Ubuntu's panel (UB-TRIAGE-SOURCE; approved mockups ubuntu/data-sources.html and
# data-sources-states.html) counts each release's rows over its pockets, by Ubuntu's status, with those in ESM pockets.
class TriageDataSources
  RECENT_IMPORTS = 10
  SCHEDULE_KEY = "debian_triage_refresh".freeze

  # status: DebianTriage::Freshness::Status. name: "Debian 13". ecosystem: the OSV ecosystem of the same release,
  # or nil. held: the latest held-back import kept this release's previous data. unsynced: the active hosts whose
  # summary the backfill after #392's upgrade has not copied yet, which may use this release (review of #437).
  Release = Data.define(:status, :name, :ecosystem, :hosts, :entries, :open, :no_dsa, :postponed, :ignored, :held, :unsynced) do
    def release = status.release
  end

  # The panels Data sources draws, Debian's first. Every tracker's freshness and the active hosts per os are read once
  # (two queries) and shared by the panels.
  def self.panels(now: Time.current)
    statuses = DebianTriage::Freshness.statuses(now:)
    os_counts = active_os_counts
    DebianTriage::Releases::TRACKERS.map { |tracker| new(now:, tracker:, statuses:, os_counts:) }.select(&:shown?)
  end

  # Active hosts (the set Compliance lists) per [os id, version_id], counted in the database from the summaries' copies
  # (UB-DASH #392), never the inventories. The rows the backfill after #392's upgrade has not copied yet are counted in
  # the same statement, under UNSYNCED_KEY (their os copy is NULL), so the page says how many are not counted yet rather
  # than show a smaller count as known (review of #437).
  UNSYNCED_KEY = [ nil, nil ].freeze

  def self.active_os_counts
    HostComplianceSummary.where(enrollment_state: "active").where("os_id IS NOT NULL OR distribution = ?", SummaryDistributionBackfill::UNSYNCED)
                         .group(:os_id, :os_version_id).count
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
  def shown? = debian? || host_counts.values.any?(&:positive?) || unsynced.positive? || statuses.any? { |status| !status.never? }

  def configured? = !DebianTriage::Trackers.url(tracker).nil?

  # The tracker's host and path, never a query string; nil when the refresh is off.
  def source = DebianTriage::Trackers.source(tracker)

  # Ubuntu's rows of the releases active hosts use, over their pockets, from the counts the last import that stored data
  # recorded (counts "stored_statuses", review of #460), so the panel reads no rows: { release => { "entries" =>,
  # "statuses" => { status => n } (most first), "pro" => { "esm-apps" => n } } }.
  def ubuntu_counts
    @ubuntu_counts ||= begin
      stored = last_stored&.counts&.fetch("stored_statuses", nil)
      stored = {} unless stored.is_a?(Hash)
      releases.map(&:release).to_h do |release|
        mine = stored.select { |pocket, by| UbuntuTriage.release_of(pocket) == release && by.is_a?(Hash) }
        statuses = mine.values.each_with_object(Hash.new(0)) { |by, all| by.each { |status, n| all[status] += n.to_i } }.sort_by { |status, n| [ -n, status ] }.to_h
        pro = mine.each_with_object({}) { |(pocket, by), all| (service = UbuntuTriage.pro_pocket(pocket)) && all[service] = by.values.sum(&:to_i) }
        [ release, { "entries" => statuses.values.sum, "statuses" => statuses, "pro" => pro.select { |_, n| n.positive? }.sort.to_h } ]
      end
    end
  end

  # The last import's read time, in seconds, when it took more than half the read's limit (UbuntuTriage::TIME_LIMIT),
  # so the archive's growth shows before imports fail (review of #460); else nil.
  def slow_read
    seconds = last_stored&.counts&.fetch("read_seconds", nil)
    seconds if seconds.is_a?(Integer) && seconds > UbuntuTriage::TIME_LIMIT / 2
  end

  # The newest import that stored data, for its counts and its file's date (Ubuntu's panel).
  def last_stored = defined?(@last_stored) ? @last_stored : (@last_stored = TriageImport.where(tracker:).stored.where.not("counts ? 'not_modified'").order(finished_at: :desc, id: :desc).first)

  def statuses = @statuses ||= DebianTriage::Freshness.statuses(now: @now).select { |status| status.tracker == tracker }

  # The newest held-back import when no import has fully succeeded since (T4), or nil.
  def held_import = defined?(@held_import) ? @held_import : (@held_import = DebianTriage::Freshness.held_import(tracker))

  # The releases in the release table that active hosts use, by name.
  def releases
    @releases ||= begin
      hosts = host_counts
      used = statuses.select { |status| used?(status.release) }
      counts = debian? ? entry_counts(used.map(&:release)) : {}
      held = held_import&.counts&.fetch("releases", {}) || {}
      used.map do |status|
        id, version_id = release_os(status.release)
        entries, open, no_dsa, postponed, ignored = counts.fetch(status.release, [ 0, 0, 0, 0, 0 ])
        Release.new(status:, name: [ id.to_s.capitalize, version_id ].compact.join(" "), ecosystem: Ecosystems::TABLE[[ id.to_s, version_id.to_s ]],
                    hosts: hosts[status.release], entries:, open:, no_dsa:, postponed:, ignored:,
                    held: DebianTriage::Freshness.pockets(tracker, status.release).any? { |pocket| held.dig(pocket, "outcome") == "held_back" }, unsynced:)
      end
    end
  end

  # The statuses of the releases active hosts use, for the page's freshness line. A tracker with no source reads none of
  # its entries or imports for it (review of #428): its statuses and the shared host counts are already read.
  def freshness_statuses = available? ? releases.map(&:status) : statuses.select { |status| used?(status.release) }

  # Active hosts (the set Compliance lists) per release of this tracker in the release table, counted in the database.
  def host_counts
    @host_counts ||= os_counts.each_with_object(Hash.new(0)) do |((id, version_id), count), hosts|
      next if [ id, version_id ] == UNSYNCED_KEY

      own, release = DebianTriage::Releases.tracker_release("id" => id, "version_id" => version_id)
      hosts[release] += count if own == tracker
    end
  end

  # { [os id, version_id] => active hosts }, shared by the panels (one statement), with UNSYNCED_KEY.
  def os_counts = @os_counts ||= self.class.active_os_counts

  # Active hosts whose summary is not copied yet: each could use one of this tracker's releases (review of #437).
  def unsynced = os_counts.fetch(UNSYNCED_KEY, 0)

  # Whether an active host may use the release: one is counted, or some are not counted yet.
  def used?(release) = host_counts[release].positive? || unsynced.positive?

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
