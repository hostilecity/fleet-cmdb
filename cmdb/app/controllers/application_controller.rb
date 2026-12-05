# Base for every dashboard controller. Sign-in is required by default (FR-S.4, P1-S01): a controller that
# must be public opts out with allow_unauthenticated_access. The allowlist is re-checked on every request,
# and sessions end after an idle timeout and an absolute timeout.
class ApplicationController < ActionController::Base
  # require_second_factor, for the actions that need a recent second factor (P3-S09).
  include SecondFactorRequired
  # reads_from_replica, for read-only pages that may read a caught-up replica (#198).
  include ReplicaReads::Controller

  # Only allow modern browsers supporting webp images, web push, badges, import maps, CSS nesting, and CSS :has.
  allow_browser versions: :modern

  # Changes to the importmap will invalidate the etag for HTML responses
  stale_when_importmap_changes

  # Current.request_id, which audit entries record (FR-S.3), is set for every request by RequestContext.
  before_action :require_operator!

  helper_method :current_operator, :failed_job_count, :maintenance_attention, :expiring_service_credentials, :expiring_service_credentials_count

  def self.allow_unauthenticated_access(**options)
    skip_before_action :require_operator!, **options
  end

  private

  # Jobs that failed all their retries in the last day, for the banner on every page (P1-O02). A queue database
  # that cannot be read must not take the page down, so it shows no banner (/health reports it).
  def failed_job_count
    return @failed_job_count if defined?(@failed_job_count)

    @failed_job_count = JobHealth.failing_count
  rescue ActiveRecord::ActiveRecordError => e
    logger.error("[jobs] failed-job count unavailable: #{e.class}")
    @failed_job_count = nil
  end

  # What the history partitions' maintenance needs an operator to look at, for the banner on every page (#195, ADR
  # 0027): what the hourly and nightly jobs last found (Partitions.attention). It must not take the page down either.
  def maintenance_attention
    return @maintenance_attention if defined?(@maintenance_attention)

    @maintenance_attention = Partitions.attention
  rescue ActiveRecord::ActiveRecordError => e
    logger.error("[partitions] maintenance status unavailable: #{e.class}")
    @maintenance_attention = []
  end

  # Pages that show the service credential expiry notice (OP-CREDS #346): the fleet list, the dashboard's home, and every
  # Settings page. Not every page, so other pages' fixed query budgets keep their statement count.
  # The notice names this many, then says how many more (review of #349).
  EXPIRING_NAMED = 5
  SERVICE_CREDENTIAL_NOTICE_PAGES = %w[hosts#index settings#edit task_settings#show second_factors#show service_credentials#index].freeze

  # Unrevoked service credentials that expire within 14 days or have expired, for that notice: the tool using one stops
  # working at expiry, and an expired one keeps its hosts out of the API's reach until it is replaced. A tiny table; it
  # must not take the page down either.
  def expiring_service_credentials
    return @expiring_service_credentials if defined?(@expiring_service_credentials)
    return @expiring_service_credentials = [] unless SERVICE_CREDENTIAL_NOTICE_PAGES.include?("#{controller_name}##{action_name}")

    @expiring_service_credentials = ServiceCredential.expiring_soon.order(:expires_at, :id).limit(EXPIRING_NAMED + 1).to_a
  rescue ActiveRecord::ActiveRecordError => e
    logger.error("[service_credentials] expiry notice unavailable: #{e.class}")
    @expiring_service_credentials = []
  end

  # How many expire within 14 days: counted only when there are more than the notice names.
  def expiring_service_credentials_count
    named = expiring_service_credentials
    named.size > EXPIRING_NAMED ? ServiceCredential.expiring_soon.count : named.size
  end

  def current_operator = Current.operator

  def require_operator!
    Current.operator = operator_from_session
    return if Current.operator

    # A page asked for while signed out (an approval link from the installer, P1-D07) is shown after sign-in.
    session[:return_to] = request.fullpath if request.get? && safe_return_path?(request.fullpath)
    redirect_to sign_in_path
  end

  # Only a path on this site: no scheme, no host, no protocol-relative "//", and not too long.
  def safe_return_path?(path)
    path.is_a?(String) && path.length <= 512 && path.match?(%r{\A/(?![/\\])}) && !path.start_with?("/sign_in", "/auth/")
  end

  # The operator for this request's session token, or nil. Sessions live server-side (OperatorSession), so
  # signing out revokes them even if a copy of the cookie is replayed.
  def operator_from_session
    token = session[:operator_session_token] or return nil

    operator_session = OperatorSession.authenticate(token)
    unless operator_session
      reset_session
      flash[:alert] = "Your session has ended. Sign in again."
      return nil
    end

    operator_session.record_activity! if records_activity?
    Current.operator_session = operator_session
    operator_session.operator
  end

  # Whether this request counts as the operator's activity for the idle timeout. A page refreshing itself does not
  # (EvaluationRunsController#progress), so an open tab cannot keep a session alive.
  def records_activity? = true

  def start_session(operator)
    reset_session # a new cookie on sign-in, so a planted session cannot be reused
    _record, token = OperatorSession.start!(operator)
    session[:operator_session_token] = token
  end

  def end_session
    token = session[:operator_session_token]
    if token.present? && (operator_session = OperatorSession.find_by(token_digest: AgentApi.digest(token)))
      operator_session.revoke!
      # Close this session's live-update connections now rather than at their next check (P1-D05).
      ActionCable.server.remote_connections.where(operator_session:).disconnect(reconnect: false)
    end
    reset_session
  end
end
