require "rails_helper"

# Settings: Service credentials (OP-CREDS #346, OP-S01, mockup docs/mockups/operator-api/service-credentials.html).
RSpec.describe "Settings: Service credentials", type: :request do
  include_context "signed in operator"

  let(:secret) { @secret }

  before { @secret = enrol_second_factor(operator).first }

  def code(offset: 0) = { second_factor_code: totp_code(secret, offset:) }

  def make(name = "VM console", scopes: %w[hosts:read], expiry: "90d", actor: Audit::SYSTEM, **)
    ServiceCredentials.create!(name:, scopes:, expiry:, actor:, **)
  end

  def row(credential) = page.at_css("##{ActionView::RecordIdentifier.dom_id(credential)}")

  def cells(credential) = row(credential).css("td").to_h { |td| [ td["data-label"], td.xpath(".//text()").map(&:text).join(" ").squish ] }

  describe "the list" do
    it "says when there are none, and how to make the first one" do
      get "/settings/service-credentials"
      expect(response).to have_http_status(:ok)
      expect(page.at_css("nav.tabs a[aria-current=page]").text).to eq("Service credentials")
      expect(page.at_css(".bar nav a[aria-current=page]").text).to eq("Settings")
      expect(page.text).to include("No service credentials yet.", "bin/rails service_credentials:create")
    end

    it "shows each credential's scopes, creator, expiry, last use, and state, with Never expires as a label" do
      now = Time.current
      never = make("Lab tool", scopes: %w[hosts:read hosts:reenroll], expiry: "never", actor: operator).record
      soon = travel_to(now - 80.days) { make("Old console").record }
      later = make("Reader", expiry: "1y").record
      later.record_use!("192.0.2.44", now - 1.hour)
      expired = travel_to(now - 91.days) { make("Expired").record }
      revoked = make("Leaked").record
      ServiceCredentials.revoke!(revoked, actor: operator)
      get "/settings/service-credentials"
      expect(cells(never)).to include("Scopes" => "hosts:read hosts:reenroll High risk", "Created by" => a_string_starting_with("operator@example.com "),
                                      "Expires" => "Never expires", "Last used" => "Never used", "State" => "Active")
      expect(row(never).at_css("td[data-label=Expires] .cred-tag.never").text).to eq("Never expires")
      expect(cells(soon)["Expires"]).to start_with("expires in 10 days")
      expect(cells(soon)["Expires"]).to include("The tool using it stops working then.")
      expect(row(soon)["class"]).to eq("expiring")
      expect(cells(later)).to include("Created by" => a_string_starting_with("command line"), "Last used" => a_string_ending_with("from 192.0.2.44"))
      expect(cells(later)["Expires"]).to start_with("expires in 365 days").or start_with("expires in 366 days")
      expect(row(later)["class"]).to be_nil
      expect(cells(expired)).to include("State" => "Expired", "Expires" => a_string_starting_with("Expired "))
      expect(row(expired).css("a").map(&:text)).to eq(%w[Replace Revoke]) # an expired one can be replaced (owner, 2026-12-05)
      expect(cells(expired)["Expires"]).to include("The tool has stopped working. Replace it to give the tool its hosts back")
      expect(row(expired)["class"]).to eq("expiring")
      expect(cells(revoked)["State"]).to start_with("Revoked on ")
      expect(row(revoked).css("a")).to be_empty
      expect(row(never).css("a").map(&:text)).to eq(%w[Replace Revoke])
    end

    it "warns on every page when a credential expires within 14 days" do
      soon = travel_to(80.days.ago) { make("Old console").record }
      get "/"
      banner = page.at_css("#service_credentials_banner")
      expect(banner.text).to include("A service credential expires within 14 days or has expired: Old console (#{soon.expires_at.utc.strftime('%Y-%m-%d')}).")
      expect(banner.at_css("a")["href"]).to eq("/settings/service-credentials")
      ServiceCredentials.revoke!(soon, actor: operator)
      get "/"
      expect(page.at_css("#service_credentials_banner")).to be_nil
    end

    it "keeps naming an expired credential that is not revoked, until it is replaced or revoked" do
      expired = travel_to(100.days.ago) { make("Old console").record }
      get "/"
      expect(page.at_css("#service_credentials_banner strong").text).to eq("A service credential expires within 14 days or has expired: Old console (expired #{expired.expires_at.utc.strftime('%Y-%m-%d')}).")
      ServiceCredentials::Replace.call(expired, expiry: "90d", actor: operator)
      get "/"
      expect(page.at_css("#service_credentials_banner")).to be_nil
    end

    it "names five and says how many more" do
      7.times { |i| travel_to(80.days.ago + i.hours) { make("Tool #{i}").record } }
      get "/settings/service-credentials"
      text = page.at_css("#service_credentials_banner strong").text
      expect(text).to start_with("Service credentials expire within 14 days or have expired: Tool 0 (")
      expect(text).to include("Tool 4 (").and end_with(", and 2 more.")
      expect(text).not_to include("Tool 5")
    end

    it "shows no notice rather than failing the page when it cannot read the credentials" do
      allow(ServiceCredential).to receive(:expiring_soon).and_raise(ActiveRecord::ConnectionNotEstablished)
      get "/settings/service-credentials"
      expect(response).to have_http_status(:ok)
      expect(page.at_css("#service_credentials_banner")).to be_nil
    end
  end

  describe "creating" do
    it "draws the form with every scope unticked, the high-risk one set apart, 90 days chosen, and a warning for Never" do
      get "/settings/service-credentials/new"
      expect(page.css("input[name='scopes[]']").map { |box| [ box["value"], box["checked"] ] }).to eq(ServiceCredential::SCOPES.map { |scope| [ scope, nil ] })
      risk = page.at_css(".scope-choice.risk")
      expect(risk.text).to include("hosts:reenroll", "High risk", "take over the identity of the active hosts it created")
      expect(page.css("input[name=expiry]").map { |radio| [ radio["value"], radio["checked"] ] }).to eq([ %w[90d checked], [ "1y", nil ], [ "never", nil ] ])
      expect(page.at_css("#expiry_never_warning").text).to include("stays valid until it is revoked")
      expect(page.at_css("input[name=second_factor_code]")).to be_present
    end

    it "needs a code: refused without one, nothing is made, and what was typed is kept" do
      post "/settings/service-credentials", params: { name: "VM console", scopes: %w[hosts:read], expiry: "1y" }
      expect(response).to have_http_status(:forbidden)
      expect(ServiceCredential.count).to eq(0)
      expect(page.at_css("#name")["value"]).to eq("VM console")
      expect(page.at_css("#scope_hosts_read")["checked"]).to eq("checked")
      expect(page.at_css("#expiry_1y")["checked"]).to eq("checked")
      expect(response.headers["Cache-Control"]).to eq("no-store")
    end

    it "shows the secret once in the POST response, no-store and out of Turbo's cache, never in the flash, and audits it" do
      post "/settings/service-credentials", params: { name: "VM console", scopes: %w[hosts:preregister hosts:read], expiry: "never", **code }
      expect(response).to have_http_status(:created)
      expect(response.headers["Cache-Control"]).to eq("no-store")
      expect(page.at_css("meta[name='turbo-cache-control']")["content"]).to eq("no-cache")
      credential = ServiceCredential.sole
      plaintext = page.at_css("#service_credential_secret").text
      expect(ServiceCredential.authenticate("Bearer #{plaintext}")).to eq(credential)
      expect(page.text).to include("Copy this secret now. It is shown only once.", "Never expires")
      expect(flash.to_h.values.join).not_to include(plaintext)
      expect(response.headers["Set-Cookie"].to_s).not_to include(plaintext.split(".").last)
      entry = AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_CREATED).sole
      expect([ entry.actor_type, entry.actor_id ]).to eq([ "operator", operator.id ])
      get "/settings/service-credentials"
      expect(response.body).not_to include(plaintext.split(".").last) # never shown again
    end

    it "asks for a new code every time, even inside the step-up window" do
      post "/settings/service-credentials", params: { name: "One", scopes: %w[hosts:read], expiry: "90d", **code }
      expect(response).to have_http_status(:created)
      post "/settings/service-credentials", params: { name: "Two", scopes: %w[hosts:read], expiry: "90d" }
      expect(response).to have_http_status(:forbidden)
      expect(ServiceCredential.count).to eq(1)
    end

    it "shows problems in place and saves nothing" do
      post "/settings/service-credentials", params: { name: " ", scopes: { "a" => "b" }, expiry: "30d", **code }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css(".notice.error").text).to include("Not created:")
      expect(page.at_css("#name_error").text).to eq("Name can't be blank.")
      expect(page.at_css("#scopes_error").text).to include("at least one scope")
      expect(page.at_css("#expiry_error").text).to eq("Choose 90 days, 1 year, or never.")
      expect(ServiceCredential.count).to eq(0)
    end
  end

  describe "the show-once forms" do
    it "post with Turbo off, so the page that shows the secret never depends on Turbo accepting a non-redirect answer" do
      credential = make.record
      get "/settings/service-credentials/new"
      expect(page.at_css("form#new_service_credential")["data-turbo"]).to eq("false")
      get "/settings/service-credentials/#{credential.id}/replace"
      expect(page.at_css("form[action='/settings/service-credentials/#{credential.id}/replace']")["data-turbo"]).to eq("false")
    end
  end

  describe "CSRF" do
    after { ActionController::Base.allow_forgery_protection = false }

    it "refuses a forged create, revoke, or replace without the token, even inside the step-up window, and changes nothing" do
      credential = make.record
      SecondFactors.step_up(operator_session: OperatorSession.order(:id).last, code: totp_code(secret), purpose: "revoke_service_credential")
      ActionController::Base.allow_forgery_protection = true
      post "/settings/service-credentials", params: { name: "Forged", scopes: %w[hosts:read], expiry: "90d", **code(offset: 1) }
      expect(response).to have_http_status(:unprocessable_content)
      post "/settings/service-credentials/#{credential.id}/revoke"
      expect(response).to have_http_status(:unprocessable_content)
      post "/settings/service-credentials/#{credential.id}/replace", params: { expiry: "90d", **code(offset: -1) }
      expect(response).to have_http_status(:unprocessable_content)
      expect(ServiceCredential.count).to eq(1)
      expect(credential.reload.usable?).to be(true)
    end
  end

  describe "revoking" do
    it "confirms, needs a code, revokes at once, and audits it" do
      issued = make("Lab tool", expiry: "never")
      credential = issued.record
      get "/settings/service-credentials/#{credential.id}/revoke"
      expect(page.at_css("h2").text).to eq("Revoke Lab tool (#{credential.key_id})?")
      expect(page.text).to include("although it never expires")
      post "/settings/service-credentials/#{credential.id}/revoke"
      expect(response).to have_http_status(:forbidden)
      expect(page.at_css("h2").text).to start_with("Revoke Lab tool")
      expect(credential.reload.revoked?).to be(false)
      post "/settings/service-credentials/#{credential.id}/revoke", params: code
      expect(response).to redirect_to("/settings/service-credentials")
      expect(flash[:notice]).to eq("Revoked Lab tool (#{credential.key_id}). It stopped working at once. Recorded in the audit log.")
      expect(ServiceCredential.authenticate("Bearer #{issued.plaintext}")).to be_nil
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REVOKED).sole.actor_id).to eq(operator.id)
      post "/settings/service-credentials/#{credential.id}/revoke"
      expect(flash[:notice]).to eq("Lab tool was already revoked.")
      get "/settings/service-credentials/#{credential.id}/revoke"
      expect(page.text).to include("Lab tool is already revoked.")
    end

    it "revokes an expired credential too, and says so for one that does not exist" do
      expired = travel_to(91.days.ago) { make("Old").record }
      get "/settings/service-credentials/#{expired.id}/revoke"
      expect(page.text).to include("whatever its expiry", "replace it")
      post "/settings/service-credentials/#{expired.id}/revoke", params: code
      expect(expired.reload.revoked?).to be(true)
      get "/settings/service-credentials/999999/revoke"
      expect(response).to redirect_to("/settings/service-credentials")
      expect(flash[:alert]).to eq("That service credential does not exist.")
    end
  end

  describe "replacing" do
    let!(:issued) { make("VM console", scopes: %w[hosts:preregister hosts:retire]) }
    let(:credential) { issued.record }

    it "shows the name and scopes read-only, the hosts that move, and that the old secret stops at once" do
      create_list(:host, 2, created_by_service_credential: credential)
      get "/settings/service-credentials/#{credential.id}/replace"
      expect(page.at_css("h2").text).to eq("Replace VM console (#{credential.key_id})")
      expect(page.at_css("#hosts_taken_over").text).to eq("2 hosts")
      expect(page.text).to include("The old secret stops working at once.", "Cannot change here")
      expect(page.css("input[name=expiry]").map { |radio| [ radio["value"], radio["checked"] ] }).to eq([ %w[90d checked], [ "1y", nil ], [ "never", nil ] ])
      expect(page.css("input[name='scopes[]'], input[name=name]")).to be_empty
    end

    it "needs a code, then makes the successor, which manages the hosts, shows the new secret once, and the old one stops" do
      hosts = create_list(:host, 2, created_by_service_credential: credential)
      post "/settings/service-credentials/#{credential.id}/replace", params: { expiry: "1y" }
      expect(response).to have_http_status(:forbidden)
      expect(page.at_css("#expiry_1y")["checked"]).to eq("checked")
      expect(credential.reload.usable?).to be(true)
      post "/settings/service-credentials/#{credential.id}/replace", params: { expiry: "1y", **code }
      expect(response).to have_http_status(:ok)
      expect(response.headers["Cache-Control"]).to eq("no-store")
      expect(page.at_css("meta[name='turbo-cache-control']")["content"]).to eq("no-cache")
      plaintext = page.at_css("#service_credential_secret").text
      successor = ServiceCredential.authenticate("Bearer #{plaintext}")
      expect([ successor.name, successor.scopes, successor.replaced_from ]).to eq([ "VM console", %w[hosts:preregister hosts:retire], credential ])
      expect(page.text).to include("The old secret (#{credential.key_id}) stopped working at once.")
      expect(page.at_css("#hosts_taken_over").text).to start_with("The new credential manages every host the old one did")
      expect(ServiceCredential.authenticate("Bearer #{issued.plaintext}")).to be_nil
      expect(successor.managed_hosts).to match_array(hosts)
      entry = AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED).sole
      expect(entry.changeset["id"]).to eq([ credential.id, successor.id ])
      get "/settings/service-credentials"
      expect(cells(credential)["State"]).to include("replaced by #{successor.key_id}")
    end

    it "replaces an expired credential, after a code, and the new secret manages its hosts" do
      hosts = create_list(:host, 2, created_by_service_credential: credential)
      credential.update_column(:expires_at, 1.day.ago)
      get "/settings/service-credentials/#{credential.id}/replace"
      expect(page.at_css(".notice[role=note] strong").text).to start_with("This credential expired")
      expect(page.text).to include("The old secret stopped working when it expired.")
      expect(page.text).not_to include("until then its requests get 401")
      post "/settings/service-credentials/#{credential.id}/replace", params: { expiry: "90d", **code }
      expect(response).to have_http_status(:ok)
      successor = ServiceCredential.authenticate("Bearer #{page.at_css('#service_credential_secret').text}")
      expect(successor.managed_hosts).to match_array(hosts)
      expect(page.text).to include("had already stopped working when it expired")
    end

    it "refuses another expiry in place, and an inactive credential with nothing changed" do
      post "/settings/service-credentials/#{credential.id}/replace", params: { expiry: "30d", **code }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css("#expiry_error").text).to eq("Choose 90 days, 1 year, or never.")
      post "/settings/service-credentials/#{credential.id}/replace", params: { expiry: "bogus" }
      expect(response).to have_http_status(:forbidden)
      expect(page.at_css("#expiry_90d")["checked"]).to eq("checked")
      ServiceCredentials.revoke!(credential, actor: operator)
      get "/settings/service-credentials/#{credential.id}/replace"
      expect(flash[:alert]).to eq("VM console is revoked, so it cannot be replaced. Create a new credential instead.")
      post "/settings/service-credentials/#{credential.id}/replace", params: { expiry: "90d", **code(offset: 1) }
      expect(response).to redirect_to("/settings/service-credentials")
      expect(ServiceCredential.count).to eq(1)
    end

    it "says nothing changed when the credential stops being active between the page and the replace" do
      allow(ServiceCredentials::Replace).to receive(:new).and_wrap_original do |original, *args, **options|
        ServiceCredential.where(id: credential.id).update_all(revoked_at: Time.current)
        original.call(*args, **options)
      end
      post "/settings/service-credentials/#{credential.id}/replace", params: { expiry: "90d", **code }
      expect(flash[:alert]).to eq("VM console was revoked meanwhile, so it cannot be replaced. Nothing was changed.")
      expect(ServiceCredential.count).to eq(1)
    end
  end

  describe "in the audit log and on the host page" do
    it "shows the credential as actor with the operator who made it, or the command line, and filters by it" do
      mine = make("VM console", actor: operator).record
      cli = make("First tool").record
      host = create(:host)
      Host.transaction do
        Audit.record(actor: mine, action: Audit::Actions::HOST_RETIRED, target: host)
        Audit.record(actor: cli, action: Audit::Actions::HOST_EDITED, target: host)
      end
      get "/audit", params: { actor_type: "service_credential" }
      rows = page.css("table.audit tbody tr").map { |tr| tr.text.squish }
      expect(rows.size).to eq(2)
      expect(rows.join(" ")).to include("VM console #{mine.key_id} Service credential, created by operator@example.com",
                                        "First tool #{cli.key_id} Service credential, created by command line")
      get "/audit", params: { actor_type: "service_credential", actor: "first" }
      expect(page.css("table.audit tbody tr").size).to eq(1)
      get "/audit", params: { actor: mine.key_id }
      expect(page.css("table.audit tbody tr").map { |tr| tr.text.squish }.join).to include("Retired")
      get "/audit", params: { action: Audit::Actions::SERVICE_CREDENTIAL_CREATED }
      expect(page.text).to include("Service credential created", "Service credential VM console (#{mine.key_id})", "Expiry chosen")
      get "/hosts/#{host.id}"
      expect(page.text).to include("By service credential VM console", "By service credential First tool")
    end

    it "names a credential the page cannot find by its id" do
      host = create(:host)
      credential = make.record
      Host.transaction { Audit.record(actor: credential, action: Audit::Actions::HOST_EDITED, target: host) }
      allow(ServiceCredential).to receive(:includes).and_return(ServiceCredential.none)
      allow(ServiceCredential).to receive(:where).and_return(ServiceCredential.none)
      get "/audit"
      expect(page.text).to include("Service credential #{credential.id}")
      get "/hosts/#{host.id}"
      expect(page.text).to include("By a service credential")
    end
  end
end
