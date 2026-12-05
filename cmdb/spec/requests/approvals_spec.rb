require "rails_helper"

# Onboarding approval in the dashboard (P1-D07, DEC-17, FR-S.1, AC-1.8).
RSpec.describe "Onboarding approval", :signed_in, type: :request do
  let(:started) { start_onboarding(hostname: "vm-08.example.lan", machine_id: "89abcdef0123456789abcdef01234567") }
  let(:request_record) { started.record }
  let(:code) { request_record.user_code }

  def facts = page.css("dl.facts dt").to_h { |dt| [ dt.text, dt.next_element.text.squish ] }

  describe "the waiting list and code box" do
    it "lists waiting VMs without their codes, and shows the empty state otherwise" do
      get "/onboard"
      expect(page.at_css("#nothing_waiting").text).to include("No VMs are waiting for approval.")

      request_record
      get "/onboard"
      row = page.at_css("tr#onboarding_request_#{request_record.id}")
      expect(row.css("td").map { |td| td.text.squish }.first(3)).to eq([ "vm-08.example.lan", "Debian GNU/Linux 13 (trixie)", "192.0.2.10" ])
      expect(page.at_css("main").text).not_to include(code) # compared on the review page, next to the reported facts
      expect(row.at_css("a")["href"]).to eq("/onboard/#{code}")
    end

    it "lists the newest request first, also when two arrived at the same time (#69)" do
      older = start_onboarding(client_ip: "192.0.2.11", hostname: "vm-30.example.lan").record
      newer = start_onboarding(client_ip: "192.0.2.12", hostname: "vm-31.example.lan").record
      OnboardingRequest.where(id: [ older.id, newer.id ]).update_all(created_at: Time.current.change(usec: 0))
      get "/onboard"
      expect(page.css("tr[id^=onboarding_request_]").map { |tr| tr["id"] }).to eq([ "onboarding_request_#{newer.id}", "onboarding_request_#{older.id}" ])
    end

    it "finds a waiting request from the code as typed" do
      [ code, code.downcase, code.delete("-"), " #{code.downcase} " ].each do |typed|
        post "/onboard", params: { code: typed }
        expect(response).to redirect_to("/onboard/#{code}")
      end
    end

    it "gives unknown, expired, and decided codes the same answer, in place" do
      answers = []
      other = start_onboarding(client_ip: "192.0.2.11").record
      Onboarding::Reject.call(request: other, operator:)
      [ "BBBB-BBBB", other.user_code ].each do |typed|
        post "/onboard", params: { code: typed }
        expect(response).to have_http_status(:unprocessable_content)
        answers << page.at_css("#code_error").text
      end
      expired = code # started now, typed after it expired
      travel_to(11.minutes.from_now) { post "/onboard", params: { code: expired } }
      answers << page.at_css("#code_error").text
      expect(answers.uniq).to eq([ "No waiting VM has this code. Check the terminal; codes expire after 10 minutes." ])
      expect(page.at_css("#code")["aria-invalid"]).to eq("true")
    end

    it "limits code lookups per operator" do
      ApprovalsController::CODE_LOOKUPS_PER_MINUTE.times { post "/onboard", params: { code: "BBBB-BBBB" } }
      post "/onboard", params: { code: }
      expect(response).to redirect_to("/onboard")
      follow_redirect!
      expect(page.at_css(".flash").text.squish).to eq("Too many codes tried. Wait a minute and try again.")
    end

    it "spends the same budget on direct code URLs that find nothing, but not on a found request's live refreshes (review of #63)" do
      limit = ApprovalsController::CODE_LOOKUPS_PER_MINUTE
      (limit + 5).times { get "/onboard/#{code}" } # an open review page refreshing
      expect(response).to have_http_status(:ok)

      (limit / 2).times { post "/onboard", params: { code: "BBBB-BBBB" } }
      (limit - (limit / 2)).times do
        get "/onboard/CCCC-CCCC"
        expect(response).to have_http_status(:not_found)
      end
      # Spent: a real code no longer resolves either, so guessed URLs cannot tell a hit from a miss.
      [ -> { get "/onboard/#{code}" }, -> { get "/onboard/DDDD-DDDD" }, -> { post "/onboard/#{code}/reject" }, -> { post "/onboard", params: { code: } } ].each do |attempt|
        attempt.call
        expect(response).to redirect_to("/onboard")
      end
      follow_redirect!
      expect(page.at_css(".flash").text.squish).to eq("Too many codes tried. Wait a minute and try again.")
      expect(request_record.reload.state).to eq("open")
    end

    it "finds the matching hosts for the whole list in a fixed number of queries (review of #63)" do
      add_matched_request = lambda do |n|
        machine_id = format("%032x", 0xabc000 + n)
        by_machine, = enrolled_host(name: "Machine #{n}", hostname: "vm-#{70 + n}.example.lan")
        by_machine.agent_credentials.active.sole.update_column(:machine_id, machine_id)
        create(:host, name: "Name #{n}", hostname: "vm-#{20 + n}.example.lan")
        start_onboarding(client_ip: "192.0.2.#{20 + n}", hostname: "vm-#{20 + n}.example.lan", machine_id:).record
      end
      first = add_matched_request.call(1)
      one = count_queries { get "/onboard" }
      others = (2..5).map { |n| add_matched_request.call(n) }
      five = count_queries { get "/onboard" }
      expect(five).to eq(one)
      [ first, *others ].each.with_index(1) do |request, n|
        expect(page.at_css("tr#onboarding_request_#{request.id} .tag").text).to eq("matches Machine #{n}")
      end
    end
  end

  describe "reviewing" do
    it "shows the code and what the VM reported before the host fields, prefilled from the hostname" do
      get "/onboard/#{code}"
      expect(page.at_css("#user_code").text).to eq(code)
      expect(facts).to include("Hostname" => "vm-08.example.lan", "Machine ID" => "89abcdef0123456789abcdef01234567", "Agent" => "0.1.0", "From address" => "192.0.2.10")
      expect(page.at_css("#host_name")["value"]).to eq("vm-08")
      expect(page.at_css("#host_hostname")["value"]).to eq("vm-08.example.lan")
      expect(response.body).to include("No existing host has this machine ID or hostname.")
      expect(page.css("input[name=choice]")).to be_empty
    end

    it "renders reported text escaped" do
      hostile = start_onboarding(client_ip: "192.0.2.11", os: { "id" => "debian", "version_id" => "13", "pretty_name" => HOSTILE }).record
      get "/onboard/#{hostile.user_code}"
      expect(page.css("script:not([type])").map(&:text).grep(/alert/)).to eq([])
      expect(facts["Operating system"]).to start_with(HOSTILE)
    end

    it "offers re-enrollment of a host with the same machine ID and hostname, chosen by default" do
      media, = enrolled_host(name: "Media server", hostname: "vm-08.example.lan")
      media.agent_credentials.active.sole.update_column(:machine_id, "89abcdef0123456789abcdef01234567")
      get "/onboard/#{code}"
      expect(page.at_css("#onboard_match strong").text).to eq("This VM has the same machine ID as Media server.")
      expect(page.at_css("#onboard_match p").text).not_to include("template")
      expect(page.css("input[name=choice]").map { |i| [ i["value"], i["checked"].present? ] }).to eq([ [ "reenroll-#{media.id}", true ], [ "new", false ] ])
    end

    # The owner's homelab: every VM is cloned from one template, so each new VM reports the machine ID of the hosts
    # already enrolled. Re-enrolling one of them would take it over, so it is never the default.
    it "defaults to a new host when the machine ID matches under another hostname, as for a VM cloned from a template" do
      media, = enrolled_host(name: "Media server", hostname: "vm-01.example.lan")
      media.agent_credentials.active.sole.update_column(:machine_id, "89abcdef0123456789abcdef01234567")
      get "/onboard/#{code}"
      expect(page.at_css("#onboard_match p").text.squish).to include("The hostnames differ, so this is probably a copy made from the same template.")
      expect(page.css("input[name=choice]").map { |i| [ i["value"], i["checked"].present? ] }).to eq([ [ "reenroll-#{media.id}", false ], [ "new", true ] ])
      expect(page.at_css("label.choice:has(input[value=new])").text.squish).to include('give the copy its own machine ID: see "VMs cloned from one template"')
    end

    it "treats a reported hostname with a trailing dot or other case as the same hostname" do
      dotted = start_onboarding(client_ip: "192.0.2.11", hostname: "VM-08.example.lan.").record
      media, = enrolled_host(name: "Media server", hostname: "vm-08.example.lan")
      media.agent_credentials.active.sole.update_column(:machine_id, dotted.machine_id)
      get "/onboard/#{dotted.user_code}"
      expect(page.at_css("#onboard_match p").text).not_to include("template")
      expect(page.css("input[name=choice]").map { |i| [ i["value"], i["checked"].present? ] }).to eq([ [ "reenroll-#{media.id}", true ], [ "new", false ] ])
    end

    it "keeps re-enrollment the default for a machine-ID match when the VM could not read its hostname" do
      blind = start_onboarding(client_ip: "192.0.2.11", hostname: nil).record
      media, = enrolled_host(name: "Media server", hostname: "vm-01.example.lan")
      media.agent_credentials.active.sole.update_column(:machine_id, blind.machine_id)
      get "/onboard/#{blind.user_code}"
      expect(page.css("input[name=choice]").map { |i| [ i["value"], i["checked"].present? ] }).to eq([ [ "reenroll-#{media.id}", true ], [ "new", false ] ])
    end

    it "puts a machine-ID match that also has the reported hostname first, as the default" do
      clone, = enrolled_host(name: "Alpha clone", hostname: "vm-50.example.lan")
      same, = enrolled_host(name: "Zulu", hostname: "vm-08.example.lan")
      [ clone, same ].each { |h| h.agent_credentials.active.sole.update_column(:machine_id, "89abcdef0123456789abcdef01234567") }
      get "/onboard/#{code}"
      expect(page.css("input[name=choice]").map { |i| [ i["value"], i["checked"].present? ] })
        .to eq([ [ "reenroll-#{same.id}", true ], [ "reenroll-#{clone.id}", false ], [ "new", false ] ])
    end

    it "defaults to a new host when only the hostname matches, and never offers a retired host" do
      same_name = create(:host, name: "Old build", hostname: "vm-08.example.lan")
      create(:host, :retired, name: "Gone", hostname: "vm-08.example.lan")
      retired_clone, = enrolled_host(name: "Retired clone", hostname: "vm-77.example.lan")
      retired_clone.agent_credentials.active.sole.update_column(:machine_id, "89abcdef0123456789abcdef01234567")
      retired_clone.retire!(actor: Audit::SYSTEM)
      get "/onboard/#{code}"
      expect(page.at_css("#onboard_match strong").text).to eq("This VM has the same hostname as Old build.")
      expect(page.css("input[name=choice]").map { |i| [ i["value"], i["checked"].present? ] }).to eq([ [ "reenroll-#{same_name.id}", false ], [ "new", true ] ])
    end

    it "orders matching hosts with the same name by age, so the default never changes between renders (#69)" do
      twins = Array.new(2) { |i| enrolled_host(name: "Twin", hostname: "vm-6#{i}.example.lan").first }
      twins.each { |h| h.agent_credentials.active.sole.update_column(:machine_id, "89abcdef0123456789abcdef01234567") }
      named = [ create(:host, name: "Same", hostname: "vm-08.example.lan"), create(:host, name: "Same", hostname: "vm-08.example.lan") ]
      # An UPDATE writes a new row version at the end of the heap, so a scan now returns the older host last:
      # only the id tie-break keeps it first.
      [ twins.first, named.first ].each { |h| h.update_column(:name, h.name) }
      get "/onboard/#{code}"
      expect(page.css("input[name=choice]").map { |i| i["value"] }).to eq((twins + named).map { |h| "reenroll-#{h.id}" } + [ "new" ])
    end

    it "matches by hostname alone when the VM could not read its machine ID" do
      blind = start_onboarding(client_ip: "192.0.2.11", hostname: "vm-05.example.lan", machine_id: nil).record
      dns = create(:host, name: "DNS resolver", hostname: "vm-05.example.lan")
      get "/onboard/#{blind.user_code}"
      expect(facts["Machine ID"]).to eq("Not reported")
      expect(page.css("input[name=choice]").map { |i| i["value"] }).to eq([ "reenroll-#{dns.id}", "new" ])
    end

    it "answers 404 for a code no request ever had" do
      get "/onboard/BBBB-BBBB"
      expect(response).to have_http_status(:not_found)
      expect(page.text).to include("There is no request with this code.")
    end
  end

  describe "approving" do
    it "approves as a new host with the entered fields; the installer's collection creates it (AC-1.8)" do
      post "/onboard/#{code}/approve", params: { choice: "new", host: { name: "Build runner 2", hostname: "", tags: "ci, lab", description: "", notes: "Fast disk" } }
      expect(response).to redirect_to("/onboard/#{code}")
      expect(request_record.reload).to have_attributes(state: "approved", decided_by: operator, reenroll: false)
      follow_redirect!
      expect(page.at_css("#onboard_outcome strong").text).to eq("Approved. Waiting for the installer on vm-08.example.lan.")

      result = collect_onboarding(started.device_code)
      expect(result.host).to have_attributes(name: "Build runner 2", hostname: "vm-08.example.lan", tags: %w[ci lab], notes: "Fast disk")
      get "/onboard/#{code}"
      expect(page.at_css("#onboard_outcome strong").text).to eq("Build runner 2 has joined the fleet.")
      expect(page.at_css("#onboard_outcome a")["href"]).to eq("/hosts/#{result.host.id}")
    end

    it "shows field errors in place and leaves the request waiting" do
      post "/onboard/#{code}/approve", params: { choice: "new", host: { name: "Runner", tags: "ci, Build Runner!" } }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css(".notice.error strong").text).to eq("Not approved yet.")
      expect(page.at_css("#host_tags")["aria-invalid"]).to eq("true")
      expect(page.at_css("#host_tags")["value"]).to eq("ci, build-runner!")
      expect(page.at_css("#user_code").text).to eq(code) # still the review page
      expect(request_record.reload.state).to eq("open")
    end

    it "approves as the re-enrollment of the chosen matching host" do
      media, credential = enrolled_host(name: "Media server", hostname: "vm-08.example.lan")
      secret = enrol_second_factor(operator).first
      post "/onboard/#{code}/approve", params: { choice: "reenroll-#{media.id}", host: { name: "ignored" }, second_factor_code: totp_code(secret) }
      expect(request_record.reload).to have_attributes(state: "approved", reenroll: true, host: media)
      result = collect_onboarding(started.device_code)
      expect(result.host).to eq(media)
      expect(media.reload.name).to eq("Media server")
      expect(AgentCredential.authenticate("Bearer #{credential}")).to be_nil
    end

    it "refuses to attach to a host that is not one of the request's matches" do
      unrelated = create(:host, name: "Unrelated", hostname: "vm-99.example.lan")
      post "/onboard/#{code}/approve", params: { choice: "reenroll-#{unrelated.id}" }
      expect(response).to redirect_to("/onboard/#{code}")
      expect(request_record.reload.state).to eq("open")
      expect(unrelated.reload.enrollment_state).to eq("pending")
    end

    it "shows who decided when another operator got there first" do
      second = create(:operator, name: "Second Operator")
      Onboarding::Approve.call(request: request_record, operator: second, attributes: { name: "VM" })
      post "/onboard/#{code}/approve", params: { choice: "new", host: { name: "Mine" } }
      follow_redirect!
      expect(page.at_css("#onboard_outcome strong").text).to match(/\ASecond Operator approved this request .* ago\.\z/)
      expect(request_record.reload.host_attributes["name"]).to eq("VM")
    end

    it "shows an expired request as expired, even if it was approved but not collected" do
      Onboarding::Approve.call(request: request_record, operator:, attributes: { name: "VM" })
      travel_to(11.minutes.from_now) { get "/onboard/#{code}" }
      expect(page.at_css("#onboard_outcome strong").text).to match(/\AThis request expired at .* UTC\. Nothing was created\.\z/)
    end
  end

  describe "a decision that loses a race" do
    it "shows the request's state instead of an error when it stops being decidable mid-request" do
      %w[approve reject].each do |action|
        klass = action == "approve" ? Onboarding::Approve : Onboarding::Reject
        allow(klass).to receive(:call).and_raise(Onboarding::NotDecidable)
        post "/onboard/#{code}/#{action}", params: { choice: "new", host: { name: "VM" } }
        expect(response).to redirect_to("/onboard/#{code}")
      end
    end
  end

  describe "rejecting" do
    it "keeps showing a rejection after the request's TTL, as the installer is still told (review of #63)" do
      second = create(:operator, name: "Second Operator")
      other = start_onboarding(client_ip: "192.0.2.11")
      post "/onboard/#{code}/reject"
      Onboarding::Reject.call(request: other.record, operator: second)
      travel_to(11.minutes.from_now) do
        get "/onboard/#{code}"
        expect(page.at_css("#onboard_outcome strong").text).to eq("Rejected. Nothing was created.")
        get "/onboard/#{other.record.user_code}"
        expect(page.at_css("#onboard_outcome strong").text).to match(/\ASecond Operator rejected this request .* ago\.\z/)
        expect { collect_onboarding(started.device_code) }.to raise_error(AgentApi::OnboardingRejected)
      end
    end

    it "rejects without creating anything" do
      post "/onboard/#{code}/reject"
      expect(response).to redirect_to("/onboard/#{code}")
      follow_redirect!
      expect(page.at_css("#onboard_outcome strong").text).to eq("Rejected. Nothing was created.")
      expect(request_record.reload.state).to eq("rejected")
      expect(Host.count).to eq(0)
    end

    it "uses the same form as approval, so a typed code is never needed twice" do
      get "/onboard/#{code}"
      expect(page.at_css("button[formaction='/onboard/#{code}/reject']")).to be_present
    end
  end

  describe "the fleet page" do
    it "says how many VMs are waiting, linking to the list, only while some are" do
      get "/"
      expect(page.at_css("#awaiting_approval")).to be_nil
      request_record
      start_onboarding(client_ip: "192.0.2.11")
      get "/"
      expect(page.at_css("#awaiting_approval strong").text).to eq("2 VMs are waiting for approval.")
      expect(page.at_css("#awaiting_approval a")["href"]).to eq("/onboard")
    end
  end

  describe "live updates (P1-D05)" do
    include ActiveJob::TestHelper

    it "refreshes open dashboards when a request arrives or is decided" do
      everywhere = [ FleetBroadcast::STREAM, FleetBroadcast::ALL_HOSTS_STREAM ]
      record_refresh_requests
      request_record
      expect(refresh_requests).to eq([ everywhere ])
      Onboarding::Reject.call(request: request_record, operator:)
      expect(refresh_requests).to eq([ everywhere ] * 2)
      other = start_onboarding(client_ip: "192.0.2.11").record
      refresh_requests.clear
      Onboarding::Approve.call(request: other, operator:, attributes: { name: "VM" })
      expect(refresh_requests).to include(everywhere)
    end
  end

  describe "signing in from an approval link" do
    it "returns to the request after sign-in" do
      delete "/sign_out"
      get "/onboard/#{code}"
      expect(response).to redirect_to("/sign_in")
      sign_in_with_google
      expect(response).to redirect_to("/onboard/#{code}")
    end

    it "never returns to another site" do
      delete "/sign_out"
      ApplicationController.new.then do |controller|
        [ "//evil.example.com/x", "https://evil.example.com", "/\\evil.example.com", "/sign_in", "/#{'a' * 600}" ].each do |path|
          expect(controller.send(:safe_return_path?, path)).to be(false), path
        end
        expect(controller.send(:safe_return_path?, "/onboard/#{code}?x=1")).to be(true)
      end
    end
  end

  describe "re-enrolling a host that has enrolled before needs the step-up (#344)" do
    let!(:enrolled) { enrolled_host(name: "Media server", hostname: "vm-08.example.lan") } # matched on the VM's reported hostname
    let(:media) { enrolled.first }
    let(:secret) { @secret }

    before { @secret = enrol_second_factor(operator).first }

    def approve(choice, **params) = post("/onboard/#{code}/approve", params: { choice:, host: { name: "VM" }, **params })

    def expect_nothing_done(status)
      expect(response).to have_http_status(status)
      expect(response.headers["Cache-Control"]).to include("no-store")
      expect(page.at_css("#user_code").text).to eq(code) # the review again, with why
      expect(page.at_css("input[name=choice][value='reenroll-#{media.id}']")["checked"]).to be_present # the choice is kept
      expect(request_record.reload.state).to eq("open")
      expect(media.reload.enrollment_state).to eq("active")
      expect(AgentCredential.authenticate("Bearer #{enrolled.last}")).to be_present
      expect(AuditEntry.where(action: [ Audit::Actions::ONBOARDING_APPROVED, Audit::Actions::HOST_REENROLLMENT_STARTED ], actor_type: "operator")).to be_empty
    end

    it "shows the code box, not required, naming the hosts that need it" do
      get "/onboard/#{code}"
      box = page.at_css("#approval_form .stepup")
      expect(box.text.squish).to include("Re-enrolling Media server needs a code from your authenticator app, since this VM then becomes that host. A new host needs none.")
      expect(box.at_css("input#second_factor_code")["required"]).to be_nil
    end

    it "approves the re-enrollment with a code, audited as before plus the step-up's entry" do
      approve("reenroll-#{media.id}", second_factor_code: totp_code(secret))
      expect(response).to redirect_to("/onboard/#{code}")
      expect(request_record.reload).to have_attributes(state: "approved", reenroll: true, host: media)
      expect(media.reload.enrollment_state).to eq("pending")
      expect(AuditEntry.where(actor_type: "operator", action: [ Audit::Actions::ONBOARDING_APPROVED, Audit::Actions::HOST_REENROLLMENT_STARTED ]).order(:id).pluck(:action))
        .to eq([ Audit::Actions::HOST_REENROLLMENT_STARTED, Audit::Actions::ONBOARDING_APPROVED ])
      expect(second_factor_audits.pluck(:action, :changeset)).to match([ [ Audit::Actions::SECOND_FACTOR_STEP_UP_PASSED, a_hash_including("purpose" => "reenroll_host") ] ])
    end

    it "refuses with no code, a wrong code, or a window that ran out: nothing is done" do
      approve("reenroll-#{media.id}")
      expect_nothing_done(:forbidden)
      expect(second_factor_audits).to be_empty

      approve("reenroll-#{media.id}", second_factor_code: "000000")
      expect_nothing_done(:forbidden)
      expect(page.at_css(".stepup .error-text").text).to include("That code was not accepted, and nothing was done.")

      SecondFactors.step_up(operator_session: OperatorSession.order(:id).last, code: totp_code(secret), purpose: "reenroll_host")
      travel 6.minutes
      approve("reenroll-#{media.id}")
      expect_nothing_done(:forbidden)
      expect(page.at_css(".stepup .notice.error").text).to include("Nothing was done: your second factor check ran out.")
    end

    it "answers 429 while the step-up is locked" do
      5.times { approve("reenroll-#{media.id}", second_factor_code: "000000") }
      expect_nothing_done(:too_many_requests)
      expect(page.at_css(".stepup.locked h3").text).to start_with("Second factor locked until")
    end

    it "needs the code for a revoked host too, so revoking first does not skip it" do
      media.revoke!(actor: operator)
      approve("reenroll-#{media.id}")
      expect(response).to have_http_status(:forbidden)
      expect(request_record.reload.state).to eq("open")
      expect(media.reload.enrollment_state).to eq("revoked")
    end

    it "refuses cleanly when the host is retired after the code was accepted (re-check of #350)" do
      allow(Onboarding::Approve).to receive(:new).and_wrap_original do |original, **args|
        Host.find(media.id).retire!(actor: Audit::SYSTEM) # another operator retires it first
        original.call(**args)
      end

      approve("reenroll-#{media.id}", second_factor_code: totp_code(secret))
      expect(response).to redirect_to("/onboard/#{code}")
      follow_redirect!
      expect(page.at_css(".flash.error").text.squish).to eq("That host can no longer be re-enrolled. Choose again.")
      expect(request_record.reload.state).to eq("open")
      expect(media.reload.enrollment_state).to eq("retired")
      expect(AuditEntry.where(action: [ Audit::Actions::ONBOARDING_APPROVED, Audit::Actions::HOST_REENROLLMENT_STARTED ], actor_type: "operator")).to be_empty
    end

    it "with a mixed match list, names only the enrolled host and asks a code only for it (re-check of #350)" do
      lab = Enrollment::RegisterHost.call(attributes_for(:host, name: "Lab sandbox", hostname: "vm-08.example.lan"), actor: Audit::SYSTEM).first
      get "/onboard/#{code}"
      expect(page.css("input[name=choice]").map { |box| box["value"] }).to include("reenroll-#{media.id}", "reenroll-#{lab.id}")
      intro = page.at_css("#approval_form .stepup").text.squish
      expect(intro).to include("Re-enrolling Media server needs a code")
      expect(intro).not_to include("Lab sandbox")
      expect(page.at_css("input[name=step_up_host_ids]")["value"]).to eq(media.id.to_s)

      approve("reenroll-#{media.id}", step_up_host_ids: media.id.to_s)
      expect(response).to have_http_status(:forbidden)
      expect(request_record.reload.state).to eq("open")

      approve("reenroll-#{lab.id}", step_up_host_ids: media.id.to_s)
      expect(response).to redirect_to("/onboard/#{code}")
      expect(request_record.reload).to have_attributes(state: "approved", reenroll: true, host: lab)
      expect(second_factor_audits).to be_empty
    end

    it "needs no code to approve a new host, even when an enrolled host matches" do
      approve("new")
      expect(response).to redirect_to("/onboard/#{code}")
      expect(request_record.reload).to have_attributes(state: "approved", reenroll: false)
      expect(second_factor_audits).to be_empty
    end
  end

  describe "re-enrolling a pre-registered host that never enrolled (#344)" do
    let!(:registered) { Enrollment::RegisterHost.call(attributes_for(:host, name: "Lab sandbox", hostname: "vm-08.example.lan"), actor: Audit::SYSTEM) }
    let(:lab) { registered.first }

    it "needs no code, and shows no code box" do
      enrol_second_factor(operator)
      get "/onboard/#{code}"
      expect(page.at_css("#approval_form .stepup")).to be_nil
      post "/onboard/#{code}/approve", params: { choice: "reenroll-#{lab.id}" }
      expect(response).to redirect_to("/onboard/#{code}")
      expect(request_record.reload).to have_attributes(state: "approved", reenroll: true, host: lab)
      expect(second_factor_audits).to be_empty
    end

    it "gives the same 409 message when the host enrolled after the page was drawn, with no code typed (re-check of #350)" do
      enrol_second_factor(operator)
      get "/onboard/#{code}"
      shown = page.at_css("input[name=step_up_host_ids]")["value"]
      expect(shown).to eq("") # no box: the host had not enrolled
      Enrollment::Redeem.call(token: registered.last, machine_id: nil, agent_version: "0.1.0", schema_version: 1)

      post "/onboard/#{code}/approve", params: { choice: "reenroll-#{lab.id}", step_up_host_ids: shown }
      expect(response).to have_http_status(:conflict)
      expect(page.at_css(".flash.error").text.squish).to eq("Nothing was done: Lab sandbox enrolled a moment ago and does not need this VM. Re-enroll it only if that was not your VM.")
      expect(page.at_css("input[name=step_up_host_ids]")["value"]).to eq(lab.id.to_s) # the box is there now
      expect(request_record.reload.state).to eq("open")
      expect(lab.reload.enrollment_state).to eq("active")
    end

    it "refuses with 409 when the host enrolls between the check and the row lock" do
      enrol_second_factor(operator)
      allow(Onboarding::Approve).to receive(:new).and_wrap_original do |original, **args|
        Enrollment::Redeem.call(token: registered.last, machine_id: nil, agent_version: "0.1.0", schema_version: 1) # its token wins the race
        original.call(**args)
      end

      post "/onboard/#{code}/approve", params: { choice: "reenroll-#{lab.id}" }
      expect(response).to have_http_status(:conflict)
      expect(page.at_css(".flash.error").text.squish).to eq("Nothing was done: Lab sandbox enrolled a moment ago and does not need this VM. Re-enroll it only if that was not your VM.")
      expect(page.at_css("#approval_form .stepup input#second_factor_code")).to be_present
      expect(request_record.reload.state).to eq("open")
      expect(lab.reload.enrollment_state).to eq("active")
    end
  end

  it "refuses approvals without the CSRF token (FR-S.4)" do
    media = enrolled_host(name: "Media server", hostname: "vm-08.example.lan").first
    secret = enrol_second_factor(operator).first
    ActionController::Base.allow_forgery_protection = true
    post "/onboard/#{code}/approve", params: { choice: "new", host: { name: "VM" } }
    post "/onboard/#{code}/approve", params: { choice: "reenroll-#{media.id}", second_factor_code: totp_code(secret) } # a right code does not help (#344)
    expect(response).to have_http_status(:unprocessable_content)
    expect(request_record.reload.state).to eq("open")
    expect(media.reload.enrollment_state).to eq("active")
    expect(second_factor_audits).to be_empty # refused before the step-up: the code was not even checked
  ensure
    ActionController::Base.allow_forgery_protection = false
  end
end
