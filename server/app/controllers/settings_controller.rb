# Liveness thresholds (P1-D02, moved from P1-S09), and the "Likely terminated" flag's days (#343). Validated and audited
# by Setting, saved together or not at all; errors are shown in place (FR-S.4).
class SettingsController < ApplicationController
  # The server certificate's section (ADR 0024), also when an invalid update renders the page again (review of #145).
  before_action { @server_tls = Rails.configuration.x.server_tls }

  def edit
    thresholds = Setting.liveness_thresholds
    @online = thresholds[:online].in_minutes.to_i
    @stale = thresholds[:stale].in_minutes.to_i
    @likely_terminated = Setting.get("liveness.likely_terminated_days")
  end

  def update
    @online = params[:online_minutes].to_s
    @stale = params[:stale_minutes].to_s
    # #343: left as it is when the form does not send it.
    @likely_terminated = params.fetch(:likely_terminated_days) { Setting.get("liveness.likely_terminated_days") }.to_s
    Setting.transaction do
      Setting.update_liveness_thresholds!(online_minutes: @online, stale_minutes: @stale, actor: current_operator)
      Setting.update_likely_terminated_days!(@likely_terminated, actor: current_operator) if params.key?(:likely_terminated_days)
    end
    # Review of #345, N2: the thresholds move hosts at the next liveness check; the days are read by each page.
    redirect_to settings_path, notice: "Settings saved. The liveness thresholds apply from the next liveness check, and the Likely terminated days on the next page shown."
  rescue Setting::Invalid => e
    @error = e
    render :edit, status: :unprocessable_content
  end
end
