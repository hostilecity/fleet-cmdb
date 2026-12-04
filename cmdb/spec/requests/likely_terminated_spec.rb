require "rails_helper"

# "Likely terminated" on the fleet list and the host page, and the confirmed bulk retire (#343, owner decision
# 2026-12-04; FR-1.1, FR-1.4, FR-1.5, FR-S.3, FR-S.4).
RSpec.describe "Likely terminated hosts", :signed_in, type: :request do
  def words(node) = node.text.squish

  def silent_host(name, ago)
    host = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan").first
    travel_to(ago.ago) { record_heartbeat(host) }
    host
  end

  let!(:gone) { silent_host("Gone VM", 8.days) }
  let!(:also_gone) { silent_host("Also gone", 10.days) }
  let!(:outage) { silent_host("Short outage", 2.days) }
  let!(:online) { silent_host("Online VM", 0.seconds) }

  before { Liveness.evaluate! }

  describe "the fleet list" do
    it "flags the hosts, notes them under the counts, and offers the filter" do
      get "/"
      expect(words(page.at_css("tr#row_host_#{gone.id} td:nth-child(2)"))).to eq("OfflineLikely terminatedA guess from silence") # shown, not only a tooltip (N3)
      expect(words(page.at_css("tr#row_host_#{outage.id} td:nth-child(2)"))).to eq("Offline")
      expect(page.css("#fleet_counts .count").map(&:text).first(4)).to eq(%w[1 0 3 0]) # still offline: not a status of its own
      note = page.at_css("#likely_terminated_note")
      expect(words(note)).to eq("2 offline hosts are likely terminated: no heartbeat for over 7 days. This is a guess from silence: " \
                                "a VM that is powered off or cut off from the network looks the same. Review them")
      expect(note.at_css("a")["href"]).to eq("/?terminated=likely")
      expect(page.css("select#terminated option").map { |o| [ o.text, o["value"] ] }).to eq([ [ "Any", "" ], [ "Offline over 7 days", "likely" ] ])
      expect(page.css("input[name='host_ids[]']")).to be_empty # boxes only under the filter
    end

    it "lists exactly the flagged hosts under the filter, each with a box, and explains the guess" do
      get "/", params: { terminated: "likely" }
      expect(page.css("tbody tr td:nth-child(2) > a:first-child").map(&:text)).to eq([ "Also gone", "Gone VM" ])
      form = page.at_css("form#bulk_retire")
      expect([ form["action"], form["method"] ]).to eq([ "/hosts/retire-likely-terminated", "get" ])
      expect(form.css("input[name='host_ids[]']").map { |box| [ box["value"], box["aria-label"] ] })
        .to eq([ [ also_gone.id.to_s, "Select Also gone" ], [ gone.id.to_s, "Select Gone VM" ] ])
      expect(form.at_css("label[data-select-all-target='reveal']")["hidden"]).not_to be_nil
      expect(words(page.at_css("#likely_terminated_explainer"))).to include("is a guess from silence", "Nothing is retired unless you do it")
      expect(page.at_css("#likely_terminated_note")).to be_nil # the filter says it already
    end

    it "says when no host is flagged, and hides the filter and note while the flag is off" do
      [ gone, also_gone ].each { |host| record_heartbeat(host) }
      get "/", params: { terminated: "likely" }
      expect(words(page.at_css("#no_likely_terminated"))).to start_with("No host is likely terminated.")
      get "/", params: { terminated: "likely", tag: "nothing" }
      expect(words(page.at_css(".sheet.empty"))).to include("likely terminated")

      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      get "/", params: { terminated: "likely" }
      expect(page.at_css("select#terminated")).to be_nil
      expect(page.css("tbody tr").size).to eq(4) # the parameter is ignored
    end
  end

  # Review of #345, S2 (owner decision 2026-12-04: warn only). Here 2 of the 4 active hosts are flagged: half.
  describe "the warning when half of the active hosts are flagged" do
    let(:warning) { "2 of 4 active hosts (50%) are flagged Likely terminated at once. When this many hosts go silent together, it usually means " \
                    "the server or the network could not be reached, not that the VMs were deleted." }

    it "is on the fleet list, its filter, and the confirmation page, and holds nothing back" do
      get "/"
      expect(words(page.at_css("#likely_terminated_widespread"))).to start_with(warning)
      get "/", params: { terminated: "likely" }
      expect(words(page.at_css("#likely_terminated_widespread"))).to start_with(warning)
      expect(page.at_css("form#bulk_retire button[type=submit]")).to be_present
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ] }
      expect(words(page.at_css(".dialog #likely_terminated_widespread"))).to start_with(warning)
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "1" }
      expect(words(page.at_css(".dialog #likely_terminated_widespread"))).to start_with(warning)

      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ], confirm_count: "1" } # no extra gate
      expect(gone.reload.enrollment_state).to eq("retired")
    end

    it "reads no more than the counts the fleet list already reads" do
      get "/" # warm
      queries = count_queries { get "/" }
      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      expect(count_queries { get "/" }).to eq(queries - 1) # the flag's own count only
    end

    it "is not shown below half, or while the flag is off" do
      silent_host("Another online VM", 0.seconds) # 2 of 5
      get "/"
      expect(page.at_css("#likely_terminated_note")).to be_present
      expect(page.at_css("#likely_terminated_widespread")).to be_nil
      get "/", params: { terminated: "likely" }
      expect(page.at_css("#likely_terminated_widespread")).to be_nil
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ] }
      expect(page.at_css("#likely_terminated_widespread")).to be_nil

      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      get "/"
      expect(page.at_css("#likely_terminated_widespread")).to be_nil
    end

    it "says is for a single flagged host" do
      [ also_gone, outage, online ].each { |host| host.retire!(actor: Audit::SYSTEM) }
      get "/"
      expect(words(page.at_css("#likely_terminated_widespread"))).to start_with("1 of 1 active host (100%) is flagged Likely terminated at once.")
    end
  end

  describe "the host page" do
    it "flags the host with what it means and the next step" do
      get "/hosts/#{gone.id}"
      expect(words(page.at_css("#status_host_#{gone.id}"))).to include("OfflineLikely terminated")
      notice = page.at_css("#likely_terminated_host_#{gone.id}")
      expect(words(notice)).to include("This host is likely terminated.", "more than 7 days", "This is a guess from silence",
                                       "the flag clears with its next heartbeat")
      expect(notice.css("a").pluck("href")).to eq([ "/hosts/#{gone.id}/retire", "/?terminated=likely" ])

      get "/hosts/#{outage.id}"
      expect(page.at_css("#likely_terminated_host_#{outage.id}")).to be_nil
      expect(page.at_css(".terminated")).to be_nil
    end
  end

  describe "the confirmation page" do
    it "names every host and the count, leaves out a host no longer flagged, and changes nothing" do
      expect do
        get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id, outage.id, "x" ] }
      end.not_to change(AuditEntry, :count)
      expect(response).to have_http_status(:ok)
      expect(words(page.at_css("#dialog_title"))).to eq("Retire 2 hosts?")
      expect(page.css("#retire_names li strong").map(&:text)).to eq([ "Also gone", "Gone VM" ])
      expect(words(page.at_css(".dialog"))).to include("only a guess that its VM is gone", "one audit entry is written for each host", "cannot be undone")
      expect(words(page.at_css("#not_flagged"))).to eq("Not included, because it is no longer likely terminated: Short outage.")
      form = page.at_css(".dialog form")
      expect([ form["action"], form["method"] ]).to eq([ "/hosts/retire-likely-terminated", "post" ])
      expect(form.css("input[name='host_ids[]']").map { |input| input["value"].to_i }.sort).to eq([ gone.id, also_gone.id ].sort)
      expect(page.at_css("label[for=confirm_count]").text).to eq("Type the number of hosts, 2, to confirm")
      expect(page.at_css(".dialog a.btn")["href"]).to eq("/?terminated=likely")
      expect([ gone, also_gone ].map { |host| host.reload.enrollment_state }).to eq(%w[active active])
    end

    it "sends the operator back when nothing, too much, or nothing flagged is selected" do
      get "/hosts/retire-likely-terminated"
      expect(response).to redirect_to("/?terminated=likely")
      expect(flash[:alert]).to eq("Select at least one host to retire.")

      stub_const("LikelyTerminated::MAX_PER_REQUEST", 1)
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ] }
      expect(flash[:alert]).to eq("Select at most 1 hosts at a time. Nothing was retired.")

      get "/hosts/retire-likely-terminated", params: { host_ids: [ outage.id ] }
      expect(response).to redirect_to("/?terminated=likely")
      expect(flash[:alert]).to eq("None of the selected hosts is likely terminated now. Nothing was retired.")
    end

    it "is closed while the flag is off" do
      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ] }
      expect(response).to redirect_to("/")
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ], confirm_count: "1" }
      expect(response).to redirect_to("/")
      expect(flash[:alert]).to eq("The Likely terminated flag is off. Turn it on in Settings to use it.")
      expect(gone.reload.enrollment_state).to eq("active")
    end
  end

  describe "retiring" do
    let(:operator) { Operator.sole }

    it "requires the count typed, then retires each host as the single Retire does" do
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "1" }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css("#confirm_count_error").text).to eq("Type 2 to retire these 2 hosts.")
      expect(page.at_css("#confirm_count")["aria-invalid"]).to eq("true")
      expect(gone.reload.enrollment_state).to eq("active")

      expect do
        post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: " 2 " }
      end.to change { AuditEntry.where(action: Audit::Actions::HOST_RETIRED).count }.by(2)
      expect(response).to redirect_to("/?terminated=likely")
      expect(flash[:notice]).to eq("2 hosts retired: Gone VM and Also gone. Their credentials are revoked; their history and audit entries are kept.")
      [ gone, also_gone ].each do |host|
        expect(host.reload.enrollment_state).to eq("retired")
        expect(host.agent_credentials.active).to be_empty
        entry = AuditEntry.for_target(host).where(action: Audit::Actions::HOST_RETIRED).sole
        expect(entry).to have_attributes(actor_type: "operator", actor_id: operator.id)
        expect(entry.changeset).to include("enrollment_state" => %w[active retired], "revoked_key_id" => be_present)
      end
      expect(FleetList.new.hosts.map(&:name)).to eq([ "Online VM", "Short outage" ])
    end

    it "asks again for the hosts still flagged when one came back before the confirmation was typed" do
      record_heartbeat(gone)
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "x" }
      expect(page.at_css("#confirm_count_error").text).to eq("Type 1 to retire this host.")
      expect(page.css("#retire_names li strong").map(&:text)).to eq([ "Also gone" ])
    end

    it "sends the operator back when every host came back before the confirmation was typed" do
      [ gone, also_gone ].each { |host| record_heartbeat(host) }
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "x" }
      expect(response).to redirect_to("/?terminated=likely")
    end

    it "leaves a host that came back after the confirmation, and names it" do
      record_heartbeat(gone)
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "2" }
      expect(flash[:notice]).to eq("1 host retired: Also gone. Their credentials are revoked; their history and audit entries are kept. " \
                                   "1 host was left as it was, no longer likely terminated (back online, or already retired): Gone VM.")
      expect(gone.reload.enrollment_state).to eq("active")
    end

    it "alerts, naming at most five, when none was retired" do
      hosts = Array.new(6) { |i| enrolled_host(name: "Back #{i}", hostname: "back-#{i}.example.lan").first }
      post "/hosts/retire-likely-terminated", params: { host_ids: hosts.map(&:id), confirm_count: "6" }
      expect(flash[:notice].to_s).not_to include("retired")
      expect(flash[:alert]).to eq("6 hosts were left as they were, no longer likely terminated (back online, or already retired): " \
                                  "Back 0, Back 1, Back 2, Back 3, Back 4, and 1 more.")
    end

    it "says nothing was retired when no selected id is a host (review of #345, N1)" do
      post "/hosts/retire-likely-terminated", params: { host_ids: [ "999999999" ], confirm_count: "1" }
      expect(response).to redirect_to("/?terminated=likely")
      expect(flash[:alert]).to eq("None of the selected hosts was retired.")
    end

    it "refuses a request without a CSRF token" do
      ActionController::Base.allow_forgery_protection = true
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ], confirm_count: "1" }
      expect(response).to have_http_status(:unprocessable_content)
      expect(gone.reload.enrollment_state).to eq("active")
    ensure
      ActionController::Base.allow_forgery_protection = false
    end

    it "changes nothing when cancelled" do
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ] }
      cancel = page.at_css(".dialog a.btn")["href"]
      expect { get cancel }.not_to change(AuditEntry, :count)
      expect(gone.reload.enrollment_state).to eq("active")
      expect(gone.agent_credentials.active).to be_present
    end
  end
end
