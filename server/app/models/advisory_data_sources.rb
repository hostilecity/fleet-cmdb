require "fugit" # Solid Queue's own parser for config/recurring.yml schedules

# What the Advisory data sources page shows (P2-D06, FR-2.4; approved mockups data-sources.html and
# data-sources-stale.html): freshness and advisory counts per ecosystem, the scheduled feed as the server is
# configured (its host and path only: never the token, never a query string, which could carry a key), whether
# "Refresh now" can be used, and the recent imports. Every count is aggregated in the database.
class AdvisoryDataSources
  RECENT_IMPORTS = 10

  Ecosystem = Data.define(:status, :name, :current, :withdrawn, :hosts, :unsynced)
  # A release kept only to match a fleet ecosystem's backports (#274, #304): into, the fleet's ecosystem; status, its
  # Backports::Status (freshness, completeness, and whether full imports arrive without it).
  Backports = Data.define(:into, :status, :name, :current, :withdrawn)
  # An ecosystem read beside a profile's verdicts (the Ubuntu Pro fixes, ADR 0036 Amendment 1): its rows share the
  # profile's import and freshness. into: the profile's verdicts ecosystem.
  Companion = Data.define(:ecosystem, :into, :status, :name, :current, :withdrawn)
  # One panel per advisory feed (UB-OSV). info: Advisories::Feeds::Info. source: host and path, or nil when the feed is
  # turned off. schedule: the refresh interval in seconds, or nil when this environment does not schedule it. offset:
  # minutes after the hour its schedule runs. refresh_at: when its "Refresh now" can next be used (nil: now).
  # last_full: its last successful full import, not a "not modified" one. failed: refreshes failed since its last success.
  FeedInfo = Data.define(:info, :source, :schedule, :attempts, :max_age, :token, :refresh_at, :last_attempt, :last_full, :failed) do
    def key = info.key
  end

  def initialize(now: Time.current)
    @now = now
  end

  def statuses = @statuses ||= Advisories::Freshness.statuses(now: @now)

  # The ecosystems read beside a profile's verdicts in the pro_fix role (Ubuntu:Pro:26.04:LTS), once each.
  def companions
    statuses.flat_map do |status|
      Ecosystems.reads(status.ecosystem).filter_map do |e, role|
        Companion.new(ecosystem: e, into: status.ecosystem, status:, name: Ecosystems.display_name(e), current: counts.fetch([ e, true ], 0),
                      withdrawn: counts.fetch([ e, false ], 0)) if role == "pro_fix"
      end
    end
  end

  def ecosystems
    hosts = Ecosystems.host_counts
    statuses.map do |status|
      e = status.ecosystem
      Ecosystem.new(status:, name: Ecosystems.display_name(e), current: counts.fetch([ e, true ], 0), withdrawn: counts.fetch([ e, false ], 0), hosts: hosts.fetch(e, 0),
                    unsynced: hosts.fetch(SummaryDistributionBackfill::UNSYNCED))
    end
  end

  # The releases the fleet's backports can be built from (Debian:14, and Debian:15 for trixie-backports-sloppy), as
  # rows of the same freshness table (#304).
  def backports
    Ecosystems.supported.flat_map do |into|
      ::Backports.statuses(into, now: @now).map do |status|
        e = status.from
        Backports.new(into:, status:, name: Ecosystems.display_name(e), current: counts.fetch([ e, true ], 0), withdrawn: counts.fetch([ e, false ], 0))
      end
    end
  end

  # { feed => { ecosystem => [records refused, the import that refused them] } } (Advisories::Freshness.refused_imports):
  # mostly the feed's last full import, already read; one query more when a later one had no records for an ecosystem.
  def refused
    @refused ||= begin
      counts = Advisories::Freshness.refused_imports
      imports = feeds.filter_map(&:last_full).index_by(&:id)
      earlier = counts.values.flat_map { |by| by.values.map(&:last) }.uniq - imports.keys
      imports.merge!(AdvisoryImport.where(id: earlier).index_by(&:id)) if earlier.any?
      counts.transform_values { |by| by.transform_values { |refused, id| [ refused, imports.fetch(id) ] } }
    end
  end

  # { [ecosystem, current?] => advisories }, one query for every ecosystem.
  def counts = @counts ||= AdvisoryPackage.joins(:advisory).group(:ecosystem, Arel.sql("advisories.withdrawn_at IS NULL")).distinct.count(:advisory_id)

  # One publisher, two files (UB-OSV, ADR 0036 section 4): I3 and I4 compare Canonical's OSV and VEX files, so Data
  # sources warns when the last Ubuntu advisory import's file and the last Ubuntu triage import's file are more than
  # FILES_APART apart, by their Last-Modified. Nil when either date is unknown (no Ubuntu triage is imported before
  # UB-TRIAGE-SOURCE) or they are close; else [advisory file time, triage file time].
  FILES_APART = 24.hours

  def ubuntu_files_apart
    osv = http_time(feeds.find { |feed| feed.key == "ubuntu" }&.last_full&.last_modified)
    vex = http_time(TriageImport.stored.where(tracker: "ubuntu").where.not(last_modified: nil).order(finished_at: :desc, id: :desc).pick(:last_modified))
    [ osv, vex ] if osv && vex && (osv - vex).abs > FILES_APART
  end

  # Every feed's panel, Debian's first.
  def feeds = @feeds ||= Advisories::Feeds::KEYS.map { |key| feed(key) }

  def feed(key = "debian")
    info = Advisories::Feeds.for(key)
    FeedInfo.new(info:, source: info.source, schedule: self.class.schedule_interval(info.recurring), attempts: ApplicationJob::ATTEMPTS,
                 max_age: Advisories.config.max_age, token: info.token.present?,
                 refresh_at: info.configured? ? Advisories::ManualRefresh.next_allowed_at(feed: key, now: @now) : nil,
                 last_attempt: Advisories::ManualRefresh.last_attempt(feed: key),
                 last_full: AdvisoryImport.succeeded.of_feed(key).where(full: true).where.not("counts ? 'not_modified'").order(finished_at: :desc, id: :desc).first,
                 failed: failed_refreshes(key))
  end

  def feed_configured?(key = "debian") = Advisories::Feeds.for(key).configured?

  # When a feed's "Refresh now" can next be used, or nil when it can now.
  def refresh_allowed_at(key = "debian") = feed_configured?(key) ? Advisories::ManualRefresh.next_allowed_at(feed: key, now: @now) : nil

  # Imports in progress first (no finished_at yet), then the newest.
  def imports = AdvisoryImport.includes(:operator).order(Arel.sql("finished_at DESC NULLS FIRST"), id: :desc).limit(RECENT_IMPORTS).to_a

  # How many refreshes of a feed in a row have failed since its last one that succeeded, for the stale notice.
  def failed_refreshes(key = "debian")
    last_success = AdvisoryImport.succeeded.where(origin: "feed", feed: key).maximum(:finished_at)
    scope = AdvisoryImport.where(origin: "feed", feed: key, state: "failed")
    (last_success ? scope.where(AdvisoryImport.arel_table[:finished_at].gt(last_success)) : scope).count
  end

  # { feed => failed refreshes }, for the freshness notice.
  def failed_by_feed = feeds.to_h { |feed| [ feed.key, feed.failed ] }

  def http_time(value)
    value && Time.httpdate(value)
  rescue ArgumentError
    nil
  end

  # Seconds between two runs of a scheduled refresh in config/recurring.yml for this environment, or nil.
  def self.schedule_interval(entry = "advisory_feed_refresh")
    schedule = YAML.safe_load_file(Rails.root.join("config/recurring.yml")).dig(Rails.env, entry, "schedule")
    cron = schedule && (Fugit.parse_cron(schedule) || Fugit.parse_nat(schedule))
    return nil unless cron

    first = cron.next_time(Time.utc(2026, 1, 1))
    (cron.next_time(first).to_t - first.to_t).round
  end
end
