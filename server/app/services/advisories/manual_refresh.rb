module Advisories
  # The cool-down on an operator's "Refresh now" for an advisory feed (P2-S15, FR-2.4): a manual refresh is
  # refused while the last refresh attempt of that feed of any kind, manual, scheduled, or the rake task, started less
  # than Advisories.config.refresh_cooldown ago (FLEET_ADVISORY_REFRESH_COOLDOWN, 300 seconds by default). Per feed
  # (UB-OSV): Debian's and Ubuntu's each have their own button, cool-down and audit entry. Each chains its own
  # distribution's triage (owner decision T2 on #134; UB-TRIAGE-SOURCE for Ubuntu's): Debian's the Debian Security Tracker,
  # Ubuntu's Ubuntu's VEX data, never the other's.
  #
  # - request! is the action behind the dashboard button (P2-D06). Accepted, it records a manual attempt,
  #   audits advisory.refresh_requested with the operator as actor, and enqueues AdvisoryFeedRefreshJob, the
  #   job the schedule runs, once the transaction commits. Refused, it audits advisory.refresh_refused with the
  #   time a refresh is next allowed, and writes nothing else. Unless the Debian Security Tracker is turned off
  #   (FLEET_DEBIAN_TRACKER_URL empty), the same refresh then refreshes Debian's triage (P2-D08, owner decision T2
  #   on #134): the job runs DebianTriageRefreshJob once the OSV refresh is done, whatever its outcome, under this
  #   one cool-down and this one audit entry (which names both sources). A tracker failure never changes the OSV
  #   import's outcome: it is the tracker job's own failure. The exploitation signals (VT-D03, #257) follow in the same
  #   way: unless both FLEET_KEV_URL and FLEET_EPSS_URL are empty, the job then runs KevRefreshJob and EpssRefreshJob
  #   for the sources that are on, under this cool-down and audit entry, and their failures are their own.
  # - next_allowed_at is when request! would next accept, or nil when it would now; the dashboard reads it to
  #   disable the button with the time left. last_attempt is the newest attempt, for "last refresh at".
  # - record_start! is called by AdvisoryFeedRefreshJob when a scheduled run or the rake task starts. Neither
  #   is ever refused, but each counts as the last attempt, so the next manual refresh waits for the cool-down.
  #
  # Concurrency: every read-then-write runs under one transaction-scoped advisory lock (LOCK_KEY). Two operators
  # clicking together are serialised: the second request reads the first one's attempt, committed, and is
  # refused, so exactly one job starts. An advisory lock rather than a row lock, because there may be no row to
  # lock yet (the first refresh ever) and a singleton row would need seeding; rather than a unique constraint,
  # because "younger than the cool-down" is a time window, not a value an index can make unique. Under READ
  # COMMITTED each statement sees what was committed before it began, and the lock is taken by a statement of
  # its own before the read, so the read always sees the attempt of whoever held the lock before.
  module ManualRefresh
    LOCK_KEY = "advisories.refresh_attempt".freeze

    # The feed is not configured (its URL setting is empty), so there is nothing to refresh. Nothing is
    # recorded or audited: the dashboard does not offer the button then.
    class NotConfigured < StandardError; end

    # accepted: whether a refresh was started. attempt: the manual attempt recorded (nil when refused).
    # next_allowed_at: when a manual refresh is next allowed (after this one, when accepted). triage: whether Debian's
    # triage is refreshed right after the advisory data; signals: whether KEV or EPSS is (#257).
    Result = Data.define(:accepted, :attempt, :next_allowed_at, :triage, :signals) do
      def accepted? = accepted
      def refused? = !accepted
    end

    module_function

    def cooldown = Advisories.config.refresh_cooldown

    # actor: the Operator who clicked. feed: "debian" or "ubuntu". Raises NotConfigured when that feed is not configured.
    def request!(actor:, feed: "debian", now: Time.current)
      info = configured!(feed)

      AdvisoryRefreshAttempt.transaction do
        lock!
        if (next_at = next_allowed_at(feed: info.key, now:))
          Audit.record(actor:, action: Audit::Actions::ADVISORY_REFRESH_REFUSED, changes: { "feed" => info.key, "next_allowed_at" => next_at.utc.iso8601 })
          next Result.new(accepted: false, attempt: nil, next_allowed_at: next_at, triage: false, signals: false)
        end

        attempt = AdvisoryRefreshAttempt.create!(kind: "manual", operator: actor, started_at: now, feed: info.key)
        next_at = now + cooldown
        triage = chains_triage?(info.key)
        signal_sources = [ Signals::KEV, Signals::EPSS ].filter_map { |signal| Signals.feed_for(signal).source if Signals.url_for(signal) }
        signals = signal_sources.any?
        Audit.record(actor:, action: Audit::Actions::ADVISORY_REFRESH_REQUESTED,
                     changes: { "feed" => info.key, "source" => info.source, "triage_source" => (DebianTriage::Trackers.source(info.key) if triage),
                                "signal_sources" => (signal_sources.join(", ") if signals), "next_allowed_at" => next_at.utc.iso8601 })
        ActiveRecord.after_all_transactions_commit { AdvisoryFeedRefreshJob.perform_later(attempt_id: attempt.id, feed: info.key, triage:, signals:) }
        Result.new(accepted: true, attempt:, next_allowed_at: next_at, triage:, signals:)
      end
    end

    # Whether a feed's manual refresh refreshes its own distribution's triage right after it, unless that is turned off:
    # Debian's chains Debian's tracker (FLEET_DEBIAN_TRACKER_URL), Ubuntu's Ubuntu's VEX data (FLEET_UBUNTU_TRIAGE_URL;
    # UB-TRIAGE-SOURCE). The feed keys and the tracker names are the same words.
    def chains_triage?(feed) = DebianTriage::Trackers.sourced?(feed) && !DebianTriage::Trackers.url(feed).nil?

    # The job that refreshes a feed's own distribution's triage.
    def triage_job(feed) = feed.to_s == UbuntuTriage::TRACKER ? UbuntuTriageRefreshJob : DebianTriageRefreshJob

    def configured!(feed)
      info = Feeds.for(feed)
      raise NotConfigured, "the #{info.name} advisory feed is not configured (#{info.setting})" unless info.configured?

      info
    end

    # An operator's confirmation of a feed refresh the withdrawal guard refused (review of #129): downloads the
    # feed again, as the same job, allowed to withdraw at most the refused counts per ecosystem. Not limited by
    # the cool-down, since it answers one refusal and can be used once: the refusal is marked confirmed under the
    # lock. Records a manual attempt (so the next "Refresh now" waits for the cool-down), audits
    # advisory.withdrawals_confirmed with the counts, and returns the attempt; nil when it was confirmed already.
    # The archive is downloaded again rather than kept (a full archive is larger than the upload store holds); the
    # new download is held to the confirmed counts, so an archive that would withdraw more is refused again.
    def confirm_withdrawals!(actor:, refused:, now: Time.current)
      feed = configured!(refused.feed || "debian").key

      AdvisoryRefreshAttempt.transaction do
        lock!
        refused.lock!
        withdrawals = refused.counts["would_withdraw"]
        next nil unless refused.origin == "feed" && refused.state == "held_back" && withdrawals.is_a?(Hash) && withdrawals.any? && !refused.counts["confirmed_at"]

        allowed = withdrawals.transform_values { |w| w["withdraw"].to_i }
        refused.update!(counts: refused.counts.merge("confirmed_at" => now.utc.iso8601, "confirmed_by" => actor.id))
        attempt = AdvisoryRefreshAttempt.create!(kind: "manual", operator: actor, started_at: now, feed:)
        Audit.record(actor:, action: Audit::Actions::ADVISORY_WITHDRAWALS_CONFIRMED, target: refused,
                     changes: { "feed" => feed, "source" => refused.source, "refused_import_id" => refused.id, "withdrawals" => allowed })
        ActiveRecord.after_all_transactions_commit { AdvisoryFeedRefreshJob.perform_later(attempt_id: attempt.id, feed:, allowed_withdrawals: allowed) }
        attempt
      end
    end

    # When a manual refresh of the feed is next allowed, or nil when it is allowed now. Reads only.
    def next_allowed_at(feed: "debian", now: Time.current)
      last = AdvisoryRefreshAttempt.where(feed: feed.to_s).maximum(:started_at)
      at = last && last + cooldown
      at if at && at > now
    end

    def last_attempt(feed: "debian") = AdvisoryRefreshAttempt.includes(:operator).where(feed: feed.to_s).order(started_at: :desc, id: :desc).first

    # Records that a scheduled run or the rake task started (kind "scheduled" or "task"). Never refused; taken
    # under the same lock so a manual request at the same moment sees it.
    def record_start!(kind:, feed: "debian", now: Time.current)
      raise ArgumentError, "use request! for a manual refresh" if kind == "manual"

      AdvisoryRefreshAttempt.transaction do
        lock!
        AdvisoryRefreshAttempt.create!(kind:, started_at: now, feed: feed.to_s)
      end
    end

    def lock!
      connection = AdvisoryRefreshAttempt.connection
      connection.execute("SELECT pg_advisory_xact_lock(hashtext(#{connection.quote(LOCK_KEY)}))")
    end
    private_class_method :lock!
  end
end
