# Onboarding approval (P1-D07, DEC-17, FR-S.1). An installer prints /onboard/<user code>; an operator signs
# in, checks the code against the terminal and what the VM reported, and approves it as a new host or as the
# re-enrollment of a host they choose, or rejects it. Built on Onboarding::Approve and ::Reject (P1-S14).
#
# Re-enrolling a host that has enrolled before hands its identity to the VM that collects, and the request's hostname,
# which it is matched on, comes from that VM. So that choice needs the TOTP step-up, as a new one-time token does
# (DEC-06; owner, 2026-12-04, #344). A new host, or a pre-registered host that never enrolled, needs none; for the
# latter Onboarding::Approve checks again under the host row lock that it still has not enrolled.
class ApprovalsController < ApplicationController
  CODE_LOOKUPS_PER_MINUTE = 20

  # Resolving codes is limited per operator, so neither the code box nor /onboard/<code> is an oracle for
  # guessing codes. Both spend one budget: every code typed in the box, and every direct URL whose code finds
  # nothing (review of #63). A code that resolves costs nothing, so an open review page's live refreshes never
  # use it up; once it is spent, direct URLs stop resolving too, so a hit cannot be told from a miss.
  before_action :spend_code_lookup, only: :lookup
  before_action :load_request, only: %i[show approve reject]

  def index
    @awaiting = OnboardingRequest.awaiting.order(created_at: :desc, id: :desc).to_a
    @matches = OnboardingRequest.matching_hosts_for(@awaiting) # batched: a fixed number of queries per render
  end

  # The code box only finds requests that are waiting; expired, decided, and unknown codes all get the same
  # answer, so it reveals nothing (approved mockups, P1-D06).
  def lookup
    @code = params[:code].to_s.strip.first(20)
    request = OnboardingRequest.find_awaiting_by_user_code(@code)
    return redirect_to onboard_request_path(request.user_code) if request

    @code_error = "No waiting VM has this code. Check the terminal; codes expire after #{OnboardingRequest.config.ttl.in_minutes.to_i} minutes."
    index
    render :index, status: :unprocessable_content
  end

  def show
    prepare_review if @request.awaiting?
  end

  def approve
    return redirect_to onboard_request_path(@request.user_code) unless @request.awaiting?

    target = @target = chosen_target
    if target&.enrolled_before?
      return unless require_second_factor!(purpose: "reenroll_host").passed?

      Onboarding::Approve.call(request: @request, operator: current_operator, attributes: host_params.to_h, target_host: target)
    else
      Onboarding::Approve.call(request: @request, operator: current_operator, attributes: host_params.to_h, target_host: target,
                               require: (:pending_never_enrolled if target))
    end
    redirect_to onboard_request_path(@request.user_code) # the page shows the outcome and updates live
  rescue Onboarding::Approve::TargetEnrolled
    # The target enrolled between this request's check and the row lock: nothing was done.
    enrolled_meanwhile(target)
    render_review(:conflict)
  rescue ActiveRecord::RecordInvalid => e
    prepare_review(host: e.record)
    render :show, status: :unprocessable_content
  rescue Onboarding::Approve::TargetRetired, ActiveRecord::RecordNotFound
    redirect_to onboard_request_path(@request.user_code), alert: "That host can no longer be re-enrolled. Choose again."
  rescue Onboarding::NotDecidable
    redirect_to onboard_request_path(@request.user_code)
  end

  def reject
    Onboarding::Reject.call(request: @request, operator: current_operator) if @request.awaiting?
    redirect_to onboard_request_path(@request.user_code)
  rescue Onboarding::NotDecidable
    redirect_to onboard_request_path(@request.user_code)
  end

  private

  # A refused code when re-enrolling an enrolled host: nothing was done, and the review is drawn again with why (the
  # code box says it), keeping the operator's choice.
  #
  # If the page was drawn without the box for this host (step_up_host_ids, from the form) and no code was typed, the
  # host enrolled after the page was drawn: that gets the same message and 409 as the race after the lock (re-check of
  # #350). A POST without the field did not come from the page and gets 403. The field only chooses the message; the step-up
  # was refused either way.
  def second_factor_refused(result)
    unseen = params[SecondFactorRequired::PARAM].blank? && params.key?(:step_up_host_ids) && !params[:step_up_host_ids].to_s.split(",").include?(@target.id.to_s)
    enrolled_meanwhile(@target) if unseen
    render_review(if result.status == :locked then :too_many_requests elsif unseen then :conflict else :forbidden end)
  end

  def enrolled_meanwhile(host)
    flash.now[:alert] = "Nothing was done: #{host.name} enrolled a moment ago and does not need this VM. Re-enroll it only if that was not your VM."
  end

  def render_review(status)
    response.headers["Cache-Control"] = "no-store"
    prepare_review
    render :show, status:
  end

  def load_request
    return too_many_code_lookups if code_lookups(spend: 0) >= CODE_LOOKUPS_PER_MINUTE

    @request = OnboardingRequest.latest_by_user_code(params[:code])
    return if @request

    code_lookups(spend: 1)
    render :unknown, status: :not_found
  end

  def spend_code_lookup
    too_many_code_lookups if code_lookups(spend: 1) > CODE_LOOKUPS_PER_MINUTE
  end

  # Adds spend to this operator's count for the current minute and returns the new count.
  def code_lookups(spend:)
    AgentApi.rate_limit_store.increment("rate-limit:onboard_lookup:#{current_operator.id}", spend, expires_in: 1.minute).to_i
  end

  def too_many_code_lookups
    redirect_to onboard_path, alert: "Too many codes tried. Wait a minute and try again."
  end

  # "new" or "reenroll-<host id>"; a re-enrollment target must be one of the hosts this request matched.
  def chosen_target
    choice = params[:choice].to_s
    return nil if choice == "new" || choice.blank?

    id = choice.delete_prefix("reenroll-")
    host = @request.matching_hosts.map(&:first).find { |h| h.id.to_s == id }
    host or raise ActiveRecord::RecordNotFound
  end

  def host_params = params.fetch(:host, {}).permit(:name, :hostname, :tags, :description, :notes)

  # Re-enrollment is the default only for a host with the same machine ID and the same hostname: the VM that was
  # rebuilt or lost its credential. A machine-ID match under another hostname is most likely a VM cloned from the same
  # template, so "A new host" is the default there, and re-enrolling, which takes that host over, must be chosen.
  def prepare_review(host: nil)
    @matches = @request.matching_hosts
    @step_up_hosts = @matches.map(&:first).select(&:enrolled_before?)
    default_target = @matches.find { |match, why| why == :machine_id && same_hostname?(match) }&.first
    @choice = params[:choice].presence || (default_target ? "reenroll-#{default_target.id}" : "new")
    @host = host || Host.new(name: @request.hostname&.split(".")&.first, hostname: @request.hostname)
  end

  # A VM that could not read its hostname gives no reason to doubt a machine-ID match. Compared as Host stores it:
  # lowercase, without a trailing dot.
  def same_hostname?(host) = @request.hostname.nil? || host.hostname.to_s.casecmp?(@request.hostname.strip.delete_suffix("."))
  helper_method :same_hostname?
end
