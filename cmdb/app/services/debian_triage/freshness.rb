module DebianTriage
  # How old each tracker's triage of each release is (P2-S16; per tracker since UB-TRACKERS, ADR 0036 honesty rule 8),
  # apart from OSV's freshness: its own last success, stale past FLEET_ADVISORY_MAX_AGE_HOURS
  # (Advisories.config.max_age), as OSV data is. Every reader takes the status of the host's own tracker
  # (for_profile), so a stale Debian tracker never marks a Ubuntu host, and the reverse.
  #
  # A release is as fresh as the last import of its tracker that stored its data: a successful one, a held-back one for
  # the releases it did store, or a refresh the tracker answered "not modified". A release a held-back import kept
  # back is not refreshed by it, so it goes stale if that continues. A release an import later dropped (no active
  # host reported it; removed_releases) is never imported again until an import stores it, so a host that starts
  # reporting it reads "not imported yet", not a stale or an empty result. A tracker with no import is never imported, so stale.
  module Freshness
    Status = Data.define(:tracker, :release, :updated_at, :stale) do
      def never? = updated_at.nil?
    end

    module_function

    # One Status per tracker and release in the release table (Debian's first, in the file's order), in one query.
    def statuses(now: Time.current, max_age: Advisories.config.max_age)
      latest = TriageImport.stored
                           .from("triage_imports CROSS JOIN LATERAL (SELECT unnest(triage_imports.releases) AS release, 'stored' AS kind " \
                                 "UNION ALL SELECT unnest(triage_imports.removed_releases), 'removed') AS r")
                           .group("triage_imports.tracker", "r.release", "r.kind").maximum(:finished_at)
      updated = latest.filter_map { |(tracker, release, kind), at| [ [ tracker, release ], at ] if kind == "stored" }.to_h
      removed = latest.filter_map { |(tracker, release, kind), at| [ [ tracker, release ], at ] if kind == "removed" }.to_h
      Releases.trackers.flat_map do |tracker, table|
        table.values.uniq.sort.map do |release|
          # A Ubuntu release is as fresh as the least fresh of its pockets (UB-TRIAGE-SOURCE): one held back keeps old rows.
          times = pockets(tracker, release).map do |pocket|
            at = updated[[ tracker, pocket ]]
            gone = removed[[ tracker, pocket ]]
            at unless at && gone && gone >= at
          end
          at = times.all? ? times.min : nil
          Status.new(tracker:, release:, updated_at: at, stale: at.nil? || at < now - max_age)
        end
      end
    end

    # The release names an import of the tracker stores a release's rows under: Debian's release itself; Ubuntu's pockets
    # (UbuntuTriage.pockets: "resolute", "esm-infra/resolute", "esm-apps/resolute").
    def pockets(tracker, release) = tracker == UbuntuTriage::TRACKER ? UbuntuTriage.pockets(release) : [ release ]

    # A release with no import: stale.
    def never(tracker, release) = Status.new(tracker:, release:, updated_at: nil, stale: true)

    # The status of a profile's own tracker release (Releases.for_profile; never imported when statuses has none for it),
    # or nil when the profile has no tracker release to read. statuses: a list of Status, as statuses returns.
    def for_profile(statuses, profile)
      tracker, release = Releases.for_profile(profile)
      return nil unless release

      statuses.find { |status| status.tracker == tracker && status.release == release } || never(tracker, release)
    end

    # The newest held-back import of a tracker when no import of it has fully succeeded since, or nil: some release is
    # keeping its previous data, for the data sources page (P2-D08).
    def held_import(tracker = TRACKER)
      imports = TriageImport.where(tracker:)
      last_success = imports.where(state: "succeeded").maximum(:finished_at)
      held = imports.where(state: "held_back")
      held = held.where(TriageImport.arel_table[:finished_at].gt(last_success)) if last_success
      held.order(finished_at: :desc, id: :desc).first
    end
  end
end
