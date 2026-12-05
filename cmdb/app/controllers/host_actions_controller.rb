# Revoke, retire, and re-enroll (P1-D04, FR-1.1, FR-S.4). Each has a confirmation page (GET) and a
# CSRF-protected POST, so no destructive action is reachable by a simple link. Every action is audited by
# the Host transition methods, with the signed-in operator as actor.
#
# Requesting fresh reports (P2-S03, the host page button of P2-D02) changes nothing on the VM but what the agent
# reports next, so it is a CSRF-protected POST with no confirmation page. ReportRequests audits and rate limits it.
#
# A new one-time token for a host that has enrolled before (active, revoked, or pending after a re-enrollment) hands
# its identity to whoever redeems it, so it needs the TOTP step-up (DEC-06; owner, 2026-12-04, #344), as the operator
# API's hosts:reenroll needs a credential made behind it. A pre-registered host that never enrolled needs none, as
# pre-registering needs none.
class HostActionsController < ApplicationController
  include ShowsEnrollmentToken

  before_action :load_host

  def confirm_revoke; end

  def revoke
    @host.revoke!(actor: current_operator)
    redirect_to host_path(@host), notice: "Credential revoked. The agent is refused from its next request."
  rescue Host::InvalidTransition
    redirect_to host_path(@host), alert: "Only an active host's credential can be revoked."
  end

  def confirm_retire; end

  # Retiring cannot be undone, so the operator types the hostname to confirm (approved mockups, P1-D06).
  def retire
    unless params[:confirm_hostname].to_s.strip.downcase == @host.hostname
      @confirm_error = "Type #{@host.hostname} exactly to retire this host."
      return render :confirm_retire, status: :unprocessable_content
    end

    @host.retire!(actor: current_operator)
    redirect_to root_path, notice: "#{@host.name} retired. Its history and audit entries are kept."
  end

  def confirm_reenroll; end

  # The unattended way to re-enroll: a new one-time token. The interactive way needs nothing here: the
  # operator runs the installer with --reenroll and approves the request (P1-D07).
  def reenroll
    if @host.enrolled_before?
      return unless require_second_factor!(purpose: "reenroll_host").passed?

      token = Enrollment::IssueToken.call(host: @host, actor: current_operator)
    else
      token = Enrollment::IssueToken.call(host: @host, actor: current_operator, require: :pending_never_enrolled)
    end
    show_token(token, created: false)
  rescue Enrollment::IssueToken::HostEnrolled
    # The host enrolled between this request's check and the row lock: nothing was done. The confirmation is drawn
    # again (now with the code box), but the VM most likely needs no token any more.
    enrolled_meanwhile
    render_confirm_reenroll(:conflict)
  rescue Enrollment::IssueToken::HostRetired
    # Retired between load_host and the row lock (review of #350): nothing was done; a retired host keeps its page.
    redirect_to host_path(@host), alert: "Nothing was done: #{@host.name} was retired a moment ago."
  end

  def request_reports
    types = params.permit(report_types: []).fetch(:report_types, [])
    result = ReportRequests.request!(host: @host, types:, actor: current_operator)
    redirect_to report_requests_return_path, **report_request_flash(result)
  rescue ReportRequests::NoTypes
    redirect_to report_requests_return_path, alert: "Choose at least one report to request."
  rescue ReportRequests::NotActive
    redirect_to host_path(@host), alert: "Only an active host's agent can be asked for a report."
  end

  private

  # Back to the tab whose button was pressed (owner decision Q6), or to the Overview's form. Only known tabs.
  def report_requests_return_path
    case params[:return_to]
    when "config" then config_host_path(@host, anchor: "request")
    when "packages" then packages_host_path(@host, anchor: "request")
    else host_path(@host, anchor: "report_requests")
    end
  end

  # A notice for what was requested; an alert when everything asked for was rate limited.
  def report_request_flash(result)
    names = ->(types) { helpers.report_names(types).upcase_first }
    parts = []
    parts << "#{names.(result.requested)} requested. The agent is asked on its next heartbeat." if result.requested.any?
    parts << "#{names.(result.outstanding)} already requested, waiting for the agent." if result.outstanding.any?
    if result.rate_limited.any?
      parts << "#{names.(result.rate_limited)} requested less than #{ReportRequests::COOLDOWN.in_minutes.to_i} minutes ago. " \
               "Try again after #{result.retry_at.utc.strftime('%H:%M:%S')} UTC."
    end
    { (result.requested.empty? && result.rate_limited.any? ? :alert : :notice) => parts.join(" ") }
  end

  # A refused code on the re-enroll POST (the only action here that asks for one): nothing was done, and the
  # confirmation is drawn again with why (the code box says it). If the page was drawn without the box (step_up_shown,
  # from the form) and no code was typed, the host enrolled after it was drawn: the same message and 409 as the race
  # after the lock (re-check of #350). A POST without the field did not come from the page and gets 403. The field only
  # chooses the message; the step-up was refused either way.
  def second_factor_refused(result)
    unseen = params[SecondFactorRequired::PARAM].blank? && params[:step_up_shown] == "0"
    enrolled_meanwhile if unseen
    render_confirm_reenroll(if result.status == :locked then :too_many_requests elsif unseen then :conflict else :forbidden end)
  end

  def enrolled_meanwhile
    flash.now[:alert] = "Nothing was done: #{@host.name} enrolled a moment ago and does not need a token. Re-enroll it only if that was not your VM."
  end

  def render_confirm_reenroll(status)
    response.headers["Cache-Control"] = "no-store"
    render :confirm_reenroll, status:
  end

  def load_host
    @host = Host.in_fleet.find(params[:id]) # a retired host has nothing left to act on
  end
end
