require "rails_helper"

# Pre-register, edit, revoke, re-enroll, and retire (P1-D04, FR-1.1, FR-1.5, FR-S.1, FR-S.3, FR-S.4, AC-1.5).
RSpec.describe "Host actions", :signed_in, type: :request do
  describe "pre-registering a host" do
    it "creates a pending host and shows its one-time token and install commands once" do
      get "/hosts/new"
      expect(page.at_css("form[data-turbo='false']")).to be_present # the token is in the POST response itself

      expect { post "/hosts", params: { host: { name: "Lab sandbox", hostname: "VM-06.example.lan.", tags: "Lab, ci", description: "Scratch" } } }
        .to change(Host, :count).by(1)
      expect(response).to have_http_status(:created)
      expect(response.headers["Cache-Control"]).to include("no-store")
      expect(page.at_css("head meta[name='turbo-cache-control']")["content"]).to eq("no-cache") # no Turbo snapshot for Back (review of #63)
      host = Host.last
      expect(host).to have_attributes(name: "Lab sandbox", hostname: "vm-06.example.lan", tags: %w[lab ci], enrollment_state: "pending")
      token = page.at_css("#enrollment_token").text
      expect(EnrollmentToken.where(token_digest: AgentApi.digest(token), host:)).to exist
      expect(page.css(".token").map(&:text)).to include("chmod +x fleet-agent && ./fleet-agent install --server https://agent.fleet.example.lan --token-stdin")
      expect(page.at_css(".terminal").text).to include("FLEET_ENROLLMENT_TOKEN='#{token}'")
      expect(AuditEntry.for_target(host).order(:id).pluck(:action, :actor_type)).to eq([ [ Audit::Actions::HOST_CREATED, "operator" ], [ Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED, "operator" ] ])

      get "/hosts/#{host.id}"
      expect(response.body).not_to include(token) # never shown again
    end

    it "shows errors in place and keeps the input" do
      expect { post "/hosts", params: { host: { name: "Lab", hostname: "vm 06", tags: "lab, <b>" } } }.not_to change(Host, :count)
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css(".notice.error strong").text).to eq("The host was not pre-registered.")
      expect(page.css(".field.invalid input").map { |i| i["name"] }).to contain_exactly("host[hostname]", "host[tags]")
      expect(page.at_css("#host_hostname")["aria-describedby"]).to include("host_hostname_error")
      expect(page.at_css("#host_tags")["value"]).to eq("lab, <b>")
      expect(page.at_css("#host_name")["value"]).to eq("Lab")
    end
  end

  describe "editing" do
    let(:host) { create(:host, name: "Media server", tags: %w[media]) }

    it "saves changes and audits before and after values" do
      patch "/hosts/#{host.id}", params: { host: { name: "Media", hostname: host.hostname, tags: "media, lab", description: "Jellyfin", notes: "Line one" } }
      expect(response).to redirect_to("/hosts/#{host.id}")
      expect(host.reload).to have_attributes(name: "Media", tags: %w[media lab], notes: "Line one")
      entry = AuditEntry.for_target(host).where(action: Audit::Actions::HOST_EDITED).sole
      expect([ entry.actor_type, entry.actor_id ]).to eq([ "operator", operator.id ])
      expect(entry.changeset).to include("name" => [ "Media server", "Media" ], "tags" => [ %w[media], %w[media lab] ])
    end

    it "shows errors in place without saving" do
      patch "/hosts/#{host.id}", params: { host: { name: "", hostname: host.hostname, notes: "x" * 10_001 } }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.css(".field.invalid textarea, .field.invalid input").map { |i| i["name"] }).to contain_exactly("host[name]", "host[notes]")
      expect(host.reload.name).to eq("Media server")
    end

    it "does not edit a retired host" do
      host.retire!(actor: Audit::SYSTEM)
      get "/hosts/#{host.id}/edit"
      expect(response).to have_http_status(:not_found)
    end
  end

  describe "revoking" do
    let!(:enrolled) { enrolled_host(name: "Media server") }
    let(:host) { enrolled.first }

    it "asks first, then revokes so the agent's next request is refused (AC-1.5)" do
      get "/hosts/#{host.id}/revoke"
      expect(response).to have_http_status(:ok)
      expect(page.at_css(".dialog h2").text).to eq("Revoke the credential for Media server?")
      expect(host.reload.enrollment_state).to eq("active") # the GET changed nothing

      post "/hosts/#{host.id}/revoke"
      expect(response).to redirect_to("/hosts/#{host.id}")
      expect(host.reload.enrollment_state).to eq("revoked")
      expect(AgentCredential.authenticate("Bearer #{enrolled.last}")).to be_nil
      expect(AuditEntry.for_target(host).where(action: Audit::Actions::HOST_CREDENTIAL_REVOKED).pluck(:actor_type)).to eq([ "operator" ])
    end

    it "explains when there is no active credential to revoke" do
      host.revoke!(actor: Audit::SYSTEM)
      post "/hosts/#{host.id}/revoke"
      follow_redirect!
      expect(page.at_css(".flash").text.squish).to eq("Only an active host's credential can be revoked.")
    end
  end

  describe "retiring" do
    let(:host) { enrolled_host(name: "Media server", hostname: "vm-01.example.lan").first }

    it "requires the hostname typed exactly, then retires and leaves the fleet" do
      post "/hosts/#{host.id}/retire", params: { confirm_hostname: "vm-01" }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css("#confirm_hostname_error").text).to eq("Type vm-01.example.lan exactly to retire this host.")
      expect(host.reload.enrollment_state).to eq("active")

      post "/hosts/#{host.id}/retire", params: { confirm_hostname: " VM-01.example.lan " }
      expect(response).to redirect_to("/")
      expect(host.reload.enrollment_state).to eq("retired")
      expect(host.agent_credentials.active).to be_empty
      get "/hosts/#{host.id}"
      expect(page.css(".host-head .actions")).to be_empty # nothing left to act on
      get "/hosts/#{host.id}/retire"
      expect(response).to have_http_status(:not_found)
    end
  end

  describe "re-enrolling" do
    let!(:enrolled) { enrolled_host(name: "Media server", hostname: "vm-01.example.lan") }
    let(:host) { enrolled.first }
    let(:secret) { @secret }

    before { @secret = enrol_second_factor(operator).first }

    def reenroll_audits(target = host) = AuditEntry.for_target(target).where(actor_type: "operator", action: [ Audit::Actions::HOST_REENROLLMENT_STARTED, Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED ])

    def expect_nothing_done(status)
      expect(response).to have_http_status(status)
      expect(response.headers["Cache-Control"]).to include("no-store")
      expect(page.at_css("#enrollment_token")).to be_nil
      expect(page.at_css(".dialog h2").text).to eq("Re-enroll Media server") # the confirmation again, with why
      expect(host.reload.enrollment_state).to eq("active")
      expect(host.enrollment_tokens.redeemable).to be_empty
      expect(reenroll_audits).to be_empty
      expect(AgentCredential.authenticate("Bearer #{enrolled.last}")).to be_present
    end

    it "explains both ways, asks for a code for an enrolled host, and issues a one-time token only on request" do
      get "/hosts/#{host.id}/reenroll"
      expect(page.at_css(".dialog").text).to include("fleet-agent install --reenroll", "Issue a one-time token", "Whoever uses the token becomes Media server")
      form = page.at_css("form[action='/hosts/#{host.id}/reenroll']")
      expect(form["data-turbo"]).to eq("false") # the token is in the POST response itself
      expect(form.at_css("input#second_factor_code[required][autocomplete='one-time-code']")).to be_present
      expect(page.at_css("head meta[name='turbo-cache-control']")["content"]).to eq("no-cache") # no stale code box from a Turbo snapshot
      expect(host.reload.enrollment_state).to eq("active")

      post "/hosts/#{host.id}/reenroll", params: { second_factor_code: totp_code(secret) }
      expect(response).to have_http_status(:ok)
      expect(response.headers["Cache-Control"]).to include("no-store")
      expect(page.at_css("head meta[name='turbo-cache-control']")["content"]).to eq("no-cache")
      token = page.at_css("#enrollment_token").text
      expect(host.reload.enrollment_state).to eq("pending")
      # Audited as before (the transition and the token, with the operator), plus the step-up's own entry.
      expect(reenroll_audits.order(:id).pluck(:action, :actor_type, :actor_id))
        .to eq([ [ Audit::Actions::HOST_REENROLLMENT_STARTED, "operator", operator.id ], [ Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED, "operator", operator.id ] ])
      expect(second_factor_audits.pluck(:action, :changeset)).to match([ [ Audit::Actions::SECOND_FACTOR_STEP_UP_PASSED,
                                                                         a_hash_including("purpose" => "reenroll_host") ] ])
      expect(AgentCredential.authenticate("Bearer #{enrolled.last}")).to be_present # works until the token is used
      Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
      expect(AgentCredential.authenticate("Bearer #{enrolled.last}")).to be_nil
    end

    it "names the purpose in the audit log, in words" do
      post "/hosts/#{host.id}/reenroll", params: { second_factor_code: totp_code(secret) }
      get "/audit"
      expect(page.css("table tbody tr").map { |row| row.text.squish }).to include(a_string_including("Code accepted", "For re-enrolling a host"))
    end

    it "refuses a POST with no code: nothing is done, 403, and the confirmation says why" do
      post "/hosts/#{host.id}/reenroll"
      expect_nothing_done(:forbidden)
      expect(page.at_css("input#second_factor_code")).to be_present
      expect(second_factor_audits).to be_empty # no code, no attempt to audit
    end

    it "refuses once the step-up window has run out, and passes without a code while it is open" do
      post "/hosts/#{host.id}/reenroll", params: { second_factor_code: totp_code(secret) }
      expect(response).to have_http_status(:ok)
      Enrollment::Redeem.call(token: page.at_css("#enrollment_token").text, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
      enrolled[1] = nil

      travel 4.minutes
      post "/hosts/#{host.id}/reenroll" # same session, window open: no code needed, as for the other step-up actions
      expect(response).to have_http_status(:ok)
      expect(page.at_css("#enrollment_token")).to be_present
      Enrollment::Redeem.call(token: page.at_css("#enrollment_token").text, machine_id: nil, agent_version: "0.1.0", schema_version: 1)

      travel 61.seconds
      expect { post "/hosts/#{host.id}/reenroll" }.not_to(change { [ host.reload.enrollment_state, reenroll_audits.count, host.enrollment_tokens.count ] })
      expect(response).to have_http_status(:forbidden)
      expect(page.at_css(".stepup .notice.error").text).to include("Nothing was done: your second factor check ran out.")
    end

    it "refuses a wrong code, saying how many attempts are left, and answers 429 once locked" do
      post "/hosts/#{host.id}/reenroll", params: { second_factor_code: "000000" }
      expect_nothing_done(:forbidden)
      expect(page.at_css(".stepup .error-text").text).to include("That code was not accepted, and nothing was done.", "4 attempts left")

      4.times { post "/hosts/#{host.id}/reenroll", params: { second_factor_code: "000000" } }
      expect_nothing_done(:too_many_requests)
      expect(page.at_css(".stepup.locked h3").text).to start_with("Second factor locked until")
      post "/hosts/#{host.id}/reenroll", params: { second_factor_code: totp_code(secret) }
      expect_nothing_done(:too_many_requests)
    end

    it "refuses an operator with no second factor, pointing to setting one up" do
      SecondFactor.find_by!(operator:).destroy!
      post "/hosts/#{host.id}/reenroll", params: { second_factor_code: "123456" }
      expect_nothing_done(:forbidden)
      expect(page.at_css(".stepup.locked").text).to include("You have no second factor", "Set up an authenticator app")
    end

    it "needs the code for a revoked host and for a host pending a re-enrollment, so revoking first does not skip it" do
      host.revoke!(actor: operator)
      post "/hosts/#{host.id}/reenroll"
      expect(response).to have_http_status(:forbidden)
      expect(host.reload.enrollment_state).to eq("revoked")

      post "/hosts/#{host.id}/reenroll", params: { second_factor_code: totp_code(secret) }
      expect(response).to have_http_status(:ok)
      expect(host.reload.enrollment_state).to eq("pending")

      travel 6.minutes # pending now, but it has enrolled before: a newer token still needs a code
      expect { post "/hosts/#{host.id}/reenroll" }.not_to(change { host.enrollment_tokens.redeemable.pick(:id) })
      expect(response).to have_http_status(:forbidden)
    end

    it "issues a new token for a pre-registered host that never enrolled without a code, as pre-registering needs none" do
      pending_host = create(:host, name: "Lab sandbox")
      get "/hosts/#{pending_host.id}/reenroll"
      expect(page.at_css("input#second_factor_code")).to be_nil

      post "/hosts/#{pending_host.id}/reenroll"
      expect(response).to have_http_status(:ok)
      expect(page.at_css("#enrollment_token")).to be_present
      expect(pending_host.reload.enrollment_state).to eq("pending")
      expect(second_factor_audits).to be_empty
    end

    it "gives the same 409 message when the host enrolled after the page was drawn, with no code typed (re-check of #350)" do
      pending_host, first_token = Enrollment::RegisterHost.call(attributes_for(:host, name: "Lab sandbox"), actor: Audit::SYSTEM)
      get "/hosts/#{pending_host.id}/reenroll"
      expect(page.at_css("input[name=step_up_shown]")["value"]).to eq("0")
      Enrollment::Redeem.call(token: first_token, machine_id: nil, agent_version: "0.1.0", schema_version: 1)

      post "/hosts/#{pending_host.id}/reenroll", params: { step_up_shown: "0" }
      expect(response).to have_http_status(:conflict)
      expect(page.at_css(".flash.error").text.squish).to eq("Nothing was done: Lab sandbox enrolled a moment ago and does not need a token. Re-enroll it only if that was not your VM.")
      expect(page.at_css("input[name=step_up_shown]")["value"]).to eq("1")
      expect(pending_host.reload.enrollment_state).to eq("active")
      expect(pending_host.enrollment_tokens.redeemable).to be_empty

      post "/hosts/#{pending_host.id}/reenroll", params: { step_up_shown: "1" } # from the page with the box: the plain refusal
      expect(response).to have_http_status(:forbidden)
      expect(page.at_css(".flash.error")).to be_nil
    end

    it "refuses with 409 when a never-enrolled host enrolls between the check and the row lock" do
      pending_host, first_token = Enrollment::RegisterHost.call(attributes_for(:host, name: "Lab sandbox"), actor: Audit::SYSTEM)
      allow(Enrollment::IssueToken).to receive(:new).and_wrap_original do |original, **args|
        Enrollment::Redeem.call(token: first_token, machine_id: nil, agent_version: "0.1.0", schema_version: 1) # the installer wins the race
        original.call(**args)
      end

      post "/hosts/#{pending_host.id}/reenroll"
      expect(response).to have_http_status(:conflict)
      expect(page.at_css(".flash.error").text.squish).to eq("Nothing was done: Lab sandbox enrolled a moment ago and does not need a token. Re-enroll it only if that was not your VM.")
      expect(page.at_css("input#second_factor_code")).to be_present
      expect(pending_host.reload.enrollment_state).to eq("active")
      expect(pending_host.enrollment_tokens.redeemable).to be_empty
      expect(AuditEntry.for_target(pending_host).where(action: Audit::Actions::HOST_REENROLLMENT_STARTED)).to be_empty
    end

    it "refuses cleanly when the host is retired between the step-up and the row lock (review of #350)" do
      allow(Enrollment::IssueToken).to receive(:new).and_wrap_original do |original, **args|
        Host.find(host.id).retire!(actor: Audit::SYSTEM) # another operator retires it first
        original.call(**args)
      end

      post "/hosts/#{host.id}/reenroll", params: { second_factor_code: totp_code(secret) }
      expect(response).to redirect_to("/hosts/#{host.id}")
      follow_redirect!
      expect(page.at_css(".flash.error").text.squish).to eq("Nothing was done: Media server was retired a moment ago.")
      expect(host.reload.enrollment_state).to eq("retired")
      expect(host.enrollment_tokens.redeemable).to be_empty
      expect(reenroll_audits).to be_empty
    end
  end

  describe "the host page" do
    it "offers the actions that apply to the host's state" do
      active = enrolled_host.first
      get "/hosts/#{active.id}"
      expect(page.css(".host-head .actions a").map(&:text)).to eq([ "Run a task on this host", "Edit", "Re-enroll", "Revoke credential", "Retire" ])
      pending = create(:host)
      get "/hosts/#{pending.id}"
      expect(page.css(".host-head .actions a").map(&:text)).to eq([ "Edit", "Re-enroll", "Retire" ])
    end
  end

  describe "requesting fresh reports (P2-S03, the P2-D02 button)" do
    let!(:enrolled) { enrolled_host(name: "Media server") }
    let(:host) { enrolled.first }

    def request_reports(*types) = post("/hosts/#{host.id}/request_reports", params: { report_types: types })

    def flash_text = page.at_css(".flash").text.squish

    it "offers every report type, checked, on an active host's page" do
      get "/hosts/#{host.id}"
      form = page.at_css("#report_request_form")
      expect(form["action"]).to eq("/hosts/#{host.id}/request_reports")
      expect(form.css("input[name='report_types[]']").map { |box| [ box["value"], box["checked"].present? ] })
        .to eq([ [ "config", true ], [ "inventory", true ], [ "packages", true ] ])
      expect(form.at_css("button").text).to eq("Request fresh reports")
    end

    it "records the request, audited with the operator, and shows it as waiting until the agent is asked and answers" do
      freeze_time do
        request_reports("config", "packages")
        expect(response).to redirect_to("/hosts/#{host.id}#report_requests")
        follow_redirect!
        expect(flash_text).to eq("Config and package reports requested. The agent is asked on its next heartbeat.")
        expect(host.report_requests.pluck(:report_type, :requested_by_id)).to contain_exactly([ "config", operator.id ], [ "packages", operator.id ])
        entry = AuditEntry.for_target(host).where(action: Audit::Actions::HOST_REPORT_REQUESTED).sole
        expect([ entry.actor_type, entry.actor_id, entry.changeset["report_types"] ]).to eq([ "operator", operator.id, [ nil, %w[config packages] ] ])
        expect(page.css("#report_requests tr").map { |row| row.text.squish }).to all(include("Waiting for the agent's next heartbeat", "operator@example.com"))
        expect(page.at_css("#audit_heading").parent.text).to include("Fresh reports requested")
      end

      record_heartbeat(host)
      ReportRequests.directive_for(host_id: host.id, agent_time: Time.current)
      ReportRequests.satisfy!(host: host.reload, report_type: "config", report: AgentApi::ConfigReport.new(ApiContract.example("config.request", "typical")
        .merge("report_id" => SecureRandom.uuid, "collected_at" => 1.minute.from_now.utc.iso8601)))
      get "/hosts/#{host.id}"
      rows = page.css("#report_requests tr").to_h { |row| [ row.text.squish.split.first, row.text.squish ] }
      expect(rows["Config"]).to include("Received")
      expect(rows["Package"]).to include("Agent asked", "waiting for the report")
      travel_to(2.hours.from_now) { ReportRequests.expire! }
      get "/hosts/#{host.id}"
      expect(page.at_css("#report_requests tr.expired").text.squish).to include("Package report", "Expired", "no report arrived within 60 minutes")
    end

    it "rate limits a rapid repeat, saying when to try again, and requests only the types not limited" do
      freeze_time do
        request_reports("config")
        expect { request_reports("config") }.not_to change(ReportRequest, :count)
        follow_redirect!
        expect(page.at_css(".flash.error")).to be_present
        expect(flash_text).to eq("Config report requested less than 5 minutes ago. Try again after #{5.minutes.from_now.utc.strftime('%H:%M:%S')} UTC.")

        request_reports("config", "inventory")
        follow_redirect!
        expect(page.at_css(".flash.info")).to be_present
        expect(flash_text).to eq("Inventory report requested. The agent is asked on its next heartbeat. Config report requested less than 5 minutes ago. " \
                                 "Try again after #{5.minutes.from_now.utc.strftime('%H:%M:%S')} UTC.")
      end
      travel_to(10.minutes.from_now) do
        request_reports("inventory")
        follow_redirect!
        expect(flash_text).to eq("Inventory report already requested, waiting for the agent.")
      end
    end

    it "asks for at least one type" do
      expect { request_reports }.not_to change(ReportRequest, :count)
      follow_redirect!
      expect(flash_text).to eq("Choose at least one report to request.")
    end

    it "is not offered for, and refuses, a host whose agent cannot be asked" do
      host.revoke!(actor: Audit::SYSTEM)
      get "/hosts/#{host.id}"
      expect(page.at_css("#report_request_form")).to be_nil
      expect(page.at_css("#report_requests").text).to include("Only an active host's agent can be asked for a report.")
      request_reports("config")
      expect(response).to redirect_to("/hosts/#{host.id}")
      follow_redirect!
      expect(flash_text).to eq("Only an active host's agent can be asked for a report.")
      expect(ReportRequest.count).to eq(0)
    end
  end

  it "refuses every action without the CSRF token (FR-S.4)" do
    host = enrolled_host.first
    ActionController::Base.allow_forgery_protection = true
    post "/hosts/#{host.id}/revoke"
    post "/hosts/#{host.id}/retire", params: { confirm_hostname: host.hostname }
    post "/hosts/#{host.id}/request_reports", params: { report_types: %w[config] }
    secret = enrol_second_factor(operator).first
    post "/hosts/#{host.id}/reenroll", params: { second_factor_code: totp_code(secret) } # a right code does not help (#344)
    expect(response).to have_http_status(:unprocessable_content)
    expect(host.reload.enrollment_state).to eq("active")
    expect(host.report_requests).to be_empty
    expect(host.enrollment_tokens.redeemable).to be_empty
    expect(second_factor_audits).to be_empty # refused before the step-up: the code was not even checked
  ensure
    ActionController::Base.allow_forgery_protection = false
  end
end
