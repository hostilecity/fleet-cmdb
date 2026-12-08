module Advisories
  # How old each ecosystem's advisory data is (P2-S13). Stale data fails silently, reporting no findings while
  # advisories are weeks old, so the dashboard warns when it is older than Advisories.config.max_age.
  #
  # Data is as fresh as the last successful full import with records for the ecosystem: the scheduled refresh,
  # including one the feed answered "not modified", or a complete archive imported by hand with FULL=1. A
  # partial import (one advisory file) adds data but does not make the rest current, so it does not count.
  module Freshness
    # refused: how many records naming the ecosystem its feed's last successful full import refused (malformed or
    # oversized; ADR 0036 honesty rule 9): Data sources shows them as an error, and the host tier says "not fully checked".
    Status = Data.define(:ecosystem, :updated_at, :stale, :refused) do
      def initialize(ecosystem:, updated_at:, stale:, refused: 0) = super

      def never? = updated_at.nil?
    end

    # The advisory feeds this server has a refresh for: a constant, not configuration (Ecosystems::FEEDS lists every feed a
    # profile may name). A feed whose URL is empty (refresh turned off) stays listed, as Debian's does, so its profile is
    # still flagged when its data goes stale. UB-OSV added "ubuntu" here, unconditionally (review of #420): an empty
    # FLEET_UBUNTU_ADVISORY_FEED_URL keeps Ubuntu:26.04:LTS listed, flagged as never refreshed or stale.
    FEEDS = %w[debian ubuntu].freeze

    module_function

    # One Status per profile a host's os maps to (Ecosystems.supported, ADR 0036 section 3), for its verdicts ecosystem,
    # in two queries. A profile is listed when its feed is one this server has a refresh for (FEEDS, a constant), or once
    # any import has had data for it.
    def statuses(now: Time.current, max_age: Advisories.config.max_age)
      updated = AdvisoryImport.succeeded
                              .from("advisory_imports, unnest(advisory_imports.ecosystems) AS ecosystem")
                              .group("ecosystem").pluck(Arel.sql("ecosystem"), Arel.sql("MAX(finished_at) FILTER (WHERE advisory_imports.full)")).to_h
      refused = refused_counts
      Ecosystems.supported.filter_map do |profile|
        ecosystem = Ecosystems.primary(profile)
        next unless FEEDS.include?(Ecosystems.feed(profile)) || updated.key?(ecosystem)

        at = updated[ecosystem]
        Status.new(ecosystem: profile, updated_at: at, stale: at.nil? || at < now - max_age,
                   refused: refused.dig(Ecosystems.feed(profile), ecosystem).to_i)
      end
    end

    # { feed => { ecosystem => refused records } } from each feed's last successful full import, in one query. Read from
    # the feed's import, not from the ecosystems an import stored, so an ecosystem every record of which was refused still
    # counts. A "not modified" refresh never follows one that refused records (the refresh then downloads in full).
    def refused_counts
      AdvisoryImport.succeeded.where(full: true).where.not(feed: nil).where.not("counts ? 'not_modified'")
                    .select("DISTINCT ON (feed) feed, counts").order(:feed, finished_at: :desc, id: :desc)
                    .to_h { |import| [ import.feed, import.counts["malformed_by_ecosystem"].to_h ] }
    end

    # The status that holds for a profile (its verdicts ecosystem's: "Ubuntu:26.04:LTS+pro" reads Ubuntu:26.04:LTS's), or
    # nil when none is listed.
    def for_profile(statuses, profile)
      ecosystem = Ecosystems.primary(profile)
      statuses.find { |status| status.ecosystem == ecosystem }
    end

    # Whether a profile's advisory data is stale, for every per-host read (the fleet list, the Risk page, the host tab,
    # HostComplianceRead): its verdicts ecosystem's status, and stale when none is listed (no profile, or no data and no
    # refresh), so a profile key is never read literally and a missing status never passes for fresh.
    def stale_for?(statuses, profile) = for_profile(statuses, profile)&.stale != false

    # { profile => stale } for a page's rows, with stale_for? as the answer for any key: { "Ubuntu:26.04:LTS+pro" => ... }.
    def stale_by_profile(statuses) = Hash.new { |all, profile| all[profile] = stale_for?(statuses, profile) }

    def stale?(**) = statuses(**).any?(&:stale)

    # The newest refresh of a feed the withdrawal guard refused, when no refresh of that feed has succeeded since and no
    # operator has confirmed it, or nil (review of #129). The data stays as it was, so it may be going stale:
    # the freshness notice says so on every page that shows it. Per feed (UB-OSV): a Debian success never hides a
    # refused, possibly truncated, Ubuntu archive, nor the reverse.
    def held_refresh(feed) = held(feed.to_s).first

    # [[Feeds::Info, held import]] for every configured feed with a refresh held back, in one query.
    def held_refreshes
      feeds = Feeds.all.select(&:configured?)
      return [] if feeds.empty?

      by_feed = held(*feeds.map(&:key)).index_by(&:feed)
      feeds.filter_map { |feed| (import = by_feed[feed.key]) && [ feed, import ] }
    end

    # Each feed's newest unconfirmed held-back refresh with no successful refresh of that feed after it.
    def held(*feeds)
      AdvisoryImport.where(origin: "feed", feed: feeds, state: "held_back").where.not("counts ? 'confirmed_at'")
                    .where("advisory_imports.finished_at > COALESCE((SELECT MAX(s.finished_at) FROM advisory_imports s " \
                           "WHERE s.origin = 'feed' AND s.state = 'succeeded' AND s.feed = advisory_imports.feed), '-infinity')")
                    .select("DISTINCT ON (advisory_imports.feed) advisory_imports.*")
                    .order(:feed, finished_at: :desc, id: :desc).to_a
    end
  end
end
