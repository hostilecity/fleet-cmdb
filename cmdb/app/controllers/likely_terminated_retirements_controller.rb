# Retiring likely terminated hosts in bulk (#343, owner decision 2026-12-04), from the fleet list's "Likely terminated"
# filter. The operator ticks hosts there; new is the confirmation page (a GET that changes nothing), which names every
# host and their count, and asks for the count to be typed, as the single Retire asks for the hostname (FR-S.4, P1-D06).
# create is its CSRF-protected POST, with the same authorization as the single Retire (a signed-in operator). Each host
# is retired through Host#retire! (LikelyTerminated.retire!), so the audit entries, the credential revocation, and the
# task cancellation are the single Retire's. At most LikelyTerminated::MAX_PER_REQUEST hosts a request; a host that is
# no longer flagged when the POST arrives (it sent a heartbeat meanwhile) is left as it was and named.
class LikelyTerminatedRetirementsController < ApplicationController
  # Names in a flash message, which lives in the session cookie; the audit log has all of them.
  NAMED_IN_FLASH = 5

  before_action :require_flag
  before_action :load_ids

  def new
    hosts = Host.in_fleet.where(id: @ids).includes(:liveness).order(:name, :id).to_a
    cutoff = LikelyTerminated.cutoff
    @hosts, @not_flagged = hosts.partition { |host| LikelyTerminated.host?(host, cutoff:) }
    return redirect_to back_path, alert: "None of the selected hosts is likely terminated now. Nothing was retired." if @hosts.empty?

    # Review of #345, S2 (owner decision 2026-12-04: warn only): the same warning as the fleet list's, from the same two
    # counts (the partial index's range count and the fleet counts). It holds nothing back.
    @flagged = LikelyTerminated.count(cutoff:)
    @active = LikelyTerminated.active_in(FleetList.counts)
  end

  def create
    unless params[:confirm_count].to_s.strip == @ids.size.to_s
      new # the page again, for the hosts still flagged now
      return if performed?

      @confirm_error = "Type #{@hosts.size} to retire #{@hosts.size == 1 ? 'this host' : "these #{@hosts.size} hosts"}."
      return render :new, status: :unprocessable_content
    end

    result = LikelyTerminated.retire!(host_ids: @ids, actor: current_operator)
    redirect_to back_path, **result_flash(result)
  end

  private

  def require_flag
    return if LikelyTerminated.after

    redirect_to root_path, alert: "The Likely terminated flag is off. Turn it on in Settings to use it."
  end

  def load_ids
    @ids = Array(params[:host_ids]).map(&:to_s).grep(/\A[1-9]\d{0,18}\z/).map(&:to_i).uniq
    return redirect_to(back_path, alert: "Select at least one host to retire.") if @ids.empty?
    return if @ids.size <= LikelyTerminated::MAX_PER_REQUEST

    redirect_to back_path, alert: "Select at most #{LikelyTerminated::MAX_PER_REQUEST} hosts at a time. Nothing was retired."
  end

  def back_path = root_path(terminated: "likely")

  def result_flash(result)
    parts = []
    if result.retired.any?
      parts << "#{helpers.pluralize(result.retired.size, 'host')} retired: #{named(result.retired)}. Their credentials are revoked; their history and audit entries are kept."
    end
    if result.skipped.any?
      parts << "#{helpers.pluralize(result.skipped.size, 'host was', plural: 'hosts were')} left as #{result.skipped.size == 1 ? 'it was' : 'they were'}, " \
               "no longer likely terminated (back online, or already retired): #{named(result.skipped)}."
    end
    # Review of #345, N1: ids that match no host in the fleet are neither retired nor skipped.
    parts << "None of the selected hosts was retired." if parts.empty?
    { (result.retired.any? ? :notice : :alert) => parts.join(" ") }
  end

  def named(hosts)
    names = hosts.map(&:name)
    shown = names.first(NAMED_IN_FLASH)
    shown << "#{names.size - NAMED_IN_FLASH} more" if names.size > NAMED_IN_FLASH
    shown.to_sentence
  end
end
