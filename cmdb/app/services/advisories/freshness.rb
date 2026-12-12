module Advisories
  # How old each ecosystem's advisory data is (P2-S13). Stale data fails silently, reporting no findings while
  # advisories are weeks old, so the dashboard warns when it is older than Advisories.config.max_age.
  #
  # Data is as fresh as the last successful full import with records for the ecosystem: the scheduled refresh,
  # including one the feed answered "not modified", or a complete archive imported by hand with FULL=1. A
  # partial import (one advisory file) adds data but does not make the rest current, so it does not count.
  module Freshness
    Status = Data.define(:ecosystem, :updated_at, :stale) do
      def never? = updated_at.nil?
    end

    # The advisory feeds this server has a refresh for: a constant, not configuration (Ecosystems::FEEDS lists every feed a
    # profile may name). A feed whose URL is empty (refresh turned off) stays listed, as Debian's does, so its profile is
    # still flagged when its data goes stale. UB-OSV adds "ubuntu" here, unconditionally.
    FEEDS = %w[debian].freeze

    module_function

    # One Status per profile a host's os maps to (Ecosystems.supported, ADR 0036 section 3), for its verdicts ecosystem,
    # in one query. A profile is listed when its feed is one this server has a refresh for (FEEDS, a constant), or once
    # any import has had data for it: so
    # until UB-OSV adds Ubuntu's feed, a Debian-only server's notices are as before, and a Ubuntu host is "not
    # evaluated" for having no advisory data (HostContext) rather than covered by this notice. Data uploaded for Ubuntu
    # by hand is listed, and goes stale like any.
    def statuses(now: Time.current, max_age: Advisories.config.max_age)
      updated = AdvisoryImport.succeeded
                              .from("advisory_imports, unnest(advisory_imports.ecosystems) AS ecosystem")
                              .group("ecosystem").pluck(Arel.sql("ecosystem"), Arel.sql("MAX(finished_at) FILTER (WHERE advisory_imports.full)")).to_h
      Ecosystems.supported.filter_map do |profile|
        ecosystem = Ecosystems.primary(profile)
        next unless FEEDS.include?(Ecosystems.feed(profile)) || updated.key?(ecosystem)

        at = updated[ecosystem]
        Status.new(ecosystem: profile, updated_at: at, stale: at.nil? || at < now - max_age)
      end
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

    # The newest feed refresh the withdrawal guard refused, when no feed refresh has succeeded since and no
    # operator has confirmed it, or nil (review of #129). The data stays as it was, so it may be going stale:
    # the freshness notice says so on every page that shows it.
    def held_refresh
      last_success = AdvisoryImport.succeeded.where(origin: "feed").maximum(:finished_at)
      refused = AdvisoryImport.where(origin: "feed", state: "held_back").where.not("counts ? 'confirmed_at'")
      refused = refused.where(AdvisoryImport.arel_table[:finished_at].gt(last_success)) if last_success
      refused.order(finished_at: :desc, id: :desc).first
    end
  end
end
