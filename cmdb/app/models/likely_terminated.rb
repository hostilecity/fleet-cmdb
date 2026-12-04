# The "Likely terminated" flag and its bulk retire (#343, owner decision 2026-12-04). A safety net: op-works retiring
# the VMs it deletes, through the operator API (#279, ADR 0033), is the main fix.
#
# An active host that is offline and whose last heartbeat is older than the setting liveness.likely_terminated_days
# (7 by default; 0 turns the flag off) is flagged. It is a guess from silence: a VM that is powered off, paused, or cut
# off from the server looks the same. It is not an enrollment state or a liveness status: the host stays offline, and
# its next heartbeat makes it online, which clears the flag at once.
#
# The fleet list's filter and count read each summary's offline_last_seen_at (the last heartbeat of an offline host,
# copied when its status changes; host_compliance_summaries_sync v03) through the partial index
# host_compliance_summaries_likely_terminated, so they read only the offline hosts, never host_liveness for the whole
# fleet (ADR 0026, ADR 0029). The host page reads the host's own host_liveness row.
#
# Nothing is ever retired automatically. retire! retires hosts an operator chose and confirmed, each through
# Host#retire!, as the single Retire does: the same transition, credential revocation, task cancellation, and one audit
# entry per host.
module LikelyTerminated
  # Hosts a bulk retire may name at once: one page of the fleet list.
  MAX_PER_REQUEST = FleetList::PER_PAGE

  # Review of #345, S2 (owner decision 2026-12-04: warn only, no extra gate). When at least this share of the active
  # hosts is flagged at once, the fleet list, its filter, and the bulk retire's confirmation page say plainly that so many
  # silent hosts usually means the server or its network could not be reached (an outage longer than the setting, or a
  # fleet-wide partition), not that the VMs were deleted. Half: a conservative mark, which a clean-up of a few deleted
  # VMs rarely reaches and an outage longer than the setting reaches at once. Nothing else changes: the bulk retire
  # stays as it is.
  WIDESPREAD_SHARE = Rational(1, 2)
  # The fleet counts' keys (FleetList.counts) that are active hosts.
  ACTIVE_STATUSES = %w[online stale offline awaiting].freeze

  # The count's condition, over the summaries: active hosts last seen before :cutoff while offline.
  SQL = "summaries.enrollment_state = 'active' AND summaries.offline_last_seen_at < :cutoff".freeze
  # The fleet list's filter: the flagged host ids read first from the partial index (an InitPlan, run once), then their
  # rows by primary key, sorted. Written inline, the planner walked the page's sort index and dropped the hosts that did
  # not match: 50,000 rows read for a page at 100,000 hosts, growing with the fleet. This reads only the flagged hosts on
  # every sort (measured in #343).
  FILTER_SQL = "summaries.host_id = ANY (ARRAY(SELECT flagged.host_id FROM host_compliance_summaries flagged " \
               "WHERE flagged.enrollment_state = 'active' AND flagged.offline_last_seen_at < :cutoff))".freeze

  # retired: the hosts retired, in id order; skipped: those named but no longer flagged (back online, already retired,
  # or never flagged), left as they were.
  Result = Data.define(:retired, :skipped)

  class TooMany < StandardError; end

  module_function

  # The setting as a duration, or nil when the flag is off.
  def after = Setting.likely_terminated_after

  # The last heartbeat before which an offline host is flagged, or nil when the flag is off.
  def cutoff(now: Time.current, after: self.after) = after && (now - after)

  # Whether this host is flagged now. Reads its host_liveness row (preloaded on the fleet list).
  def host?(host, cutoff: self.cutoff)
    return false unless cutoff && host.enrollment_state == "active" && host.liveness_status == "offline"

    host.last_seen_at < cutoff
  end

  # How many hosts are flagged (one range read of the partial index), or nil when the flag is off.
  def count(cutoff: self.cutoff)
    return unless cutoff

    HostComplianceSummary.from("host_compliance_summaries summaries").where(SQL, cutoff:).count
  end

  # The active hosts in FleetList.counts, which the fleet list has read already.
  def active_in(counts) = counts.values_at(*ACTIVE_STATUSES).sum

  # Whether flagged (count, nil while the flag is off) is at least WIDESPREAD_SHARE of active (active_in).
  def widespread?(flagged, active) = flagged.to_i.positive? && flagged >= active * WIDESPREAD_SHARE

  # Retires the hosts in host_ids that are still flagged, each in its own transaction, under its row lock: a heartbeat
  # holds that lock while it records itself (AgentHostLock), so a host that came back between the confirmation page and
  # this call is seen as online and left alone. Each goes through Host#retire!, exactly as the single Retire. Raises
  # TooMany beyond MAX_PER_REQUEST, before anything changes. Returns a Result.
  def retire!(host_ids:, actor:, now: Time.current)
    ids = Array(host_ids).map(&:to_i).select(&:positive?).uniq.sort
    raise TooMany, "at most #{MAX_PER_REQUEST} hosts at once" if ids.size > MAX_PER_REQUEST

    limit = cutoff(now:)
    retired = []
    skipped = []
    Host.where(id: ids).order(:id).each do |host|
      Host.transaction do
        host.lock! # reloads the row and drops the cached liveness, which is then read under the lock
        if host?(host, cutoff: limit)
          host.retire!(actor:)
          retired << host
        else
          skipped << host
        end
      end
    end
    Result.new(retired:, skipped:)
  end
end
