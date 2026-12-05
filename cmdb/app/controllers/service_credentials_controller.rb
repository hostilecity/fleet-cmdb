# Settings: Service credentials (OP-CREDS #346, OP-S01, mockup docs/mockups/operator-api/service-credentials.html): the
# credentials provisioning tools use for the operator API. Create, revoke, and replace each need the TOTP step-up
# (DEC-06; revoke too, owner 2026-12-04), checked on the server for every request, and each is audited. Creating and
# replacing ask for a new code every time, since each mints a secret.
#
# The secret is rendered once, in the response to the POST that made it, as ShowsEnrollmentToken renders a token:
# Cache-Control: no-store, out of Turbo's cache, never in the flash (the cookie session) or a redirect. Both forms post
# with Turbo off (data-turbo=false), as every other show-once form does: Turbo refuses a form response that is not a
# redirect (replace answers 200), and would render nothing after the change had committed (review of #349).
class ServiceCredentialsController < ApplicationController
  # The credential first, so a refused code can show its page again.
  before_action :load_credential, only: %i[confirm_revoke revoke confirm_replace replace]
  before_action :require_replaceable, only: %i[confirm_replace replace]
  require_second_factor "create_service_credential", fresh: true, only: :create
  require_second_factor "revoke_service_credential", only: :revoke
  require_second_factor "replace_service_credential", fresh: true, only: :replace

  def index
    @credentials = ServiceCredential.includes(:created_by_operator, :replaced_by).order(created_at: :desc, id: :desc).to_a
  end

  def new
    @form = { "expiry" => ServiceCredential::DEFAULT_EXPIRY, "scopes" => [] }
  end

  def create
    @form = form_params
    issued = ServiceCredentials.create!(name: @form["name"], scopes: @form["scopes"], expiry: @form["expiry"], actor: current_operator)
    show_secret(issued, created: true)
  rescue ServiceCredentials::Invalid => e
    @errors = e.errors
    render :new, status: :unprocessable_content
  end

  def confirm_revoke; end

  def revoke
    revoked = ServiceCredentials.revoke!(@credential, actor: current_operator)
    notice = if revoked then "Revoked #{@credential.name} (#{@credential.key_id}). It stopped working at once. Recorded in the audit log."
    else "#{@credential.name} was already revoked."
    end
    redirect_to service_credentials_path, notice:
  end

  def confirm_replace
    @expiry = ServiceCredential::DEFAULT_EXPIRY
    @hosts = @credential.managed_hosts.count
  end

  def replace
    @expiry = params[:expiry].to_s
    unless ServiceCredential::EXPIRIES.key?(@expiry)
      @expiry_error = "Choose 90 days, 1 year, or never."
      @hosts = @credential.managed_hosts.count
      return render :confirm_replace, status: :unprocessable_content
    end
    issued = ServiceCredentials::Replace.call(@credential, expiry: @expiry, actor: current_operator)
    @replaced = @credential
    show_secret(issued, created: false)
  rescue ServiceCredentials::ReplaceRefused
    redirect_to service_credentials_path, alert: "#{@credential.name} was revoked meanwhile, so it cannot be replaced. Nothing was changed."
  end

  private

  def load_credential
    @credential = ServiceCredential.includes(:created_by_operator).find_by(id: params[:id])
    redirect_to service_credentials_path, alert: "That service credential does not exist." unless @credential
  end

  # Any credential not revoked, an expired one included (owner, 2026-12-05).
  def require_replaceable
    return if @credential.replaceable?

    redirect_to service_credentials_path, alert: "#{@credential.name} is revoked, so it cannot be replaced. Create a new credential instead."
  end

  # Only the known fields, bounded; the service checks the scopes and expiry against the fixed lists.
  def form_params
    scopes = params[:scopes]
    { "name" => params[:name].to_s.first(ServiceCredential::NAME_MAX * 2),
      "scopes" => scopes.is_a?(Array) ? scopes.grep(String).first(ServiceCredential::SCOPES.size + 1).uniq : [],
      "expiry" => params[:expiry].to_s.first(16) }
  end

  def show_secret(issued, created:)
    response.headers["Cache-Control"] = "no-store"
    @issued = issued
    @created = created
    render :secret, status: (created ? :created : :ok)
  end

  # A refused code: the same page again, with what was typed and the code box saying why. Nothing was changed.
  def second_factor_refused(result)
    response.headers["Cache-Control"] = "no-store"
    status = result.status == :locked ? :too_many_requests : :forbidden
    case action_name
    when "create"
      @form = form_params
      render :new, status:
    when "revoke" then render :confirm_revoke, status:
    else
      @expiry = ServiceCredential::EXPIRIES.key?(params[:expiry].to_s) ? params[:expiry].to_s : ServiceCredential::DEFAULT_EXPIRY
      @hosts = @credential.managed_hosts.count
      render :confirm_replace, status:
    end
  end
end
