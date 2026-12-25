require "rails_helper"

# The baseline on the pages (UB-DEVIATIONS #388, FR-S.7, AC-4.6; approved mockups docs/mockups/ubuntu/baseline-panels.html,
# queue-vulns.html, states.html, build-packages.html, fleet.html and risk.html).
RSpec.describe "Host baseline", :signed_in, type: :request do
  let(:now) { Time.utc(2026, 12, 8, 11, 58) }
  let(:mockups) { Rails.root.join("../docs/mockups/ubuntu") }

  before do
    allow(CisEvaluationJob).to receive(:perform_later)
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    travel_to(now)
    # The mockups' hosts install from a mirror, which the settings add.
    mirrors = Baselines::HOST_SETTINGS.values.index_with("mirror.example.lan")
    allow(Baselines).to receive(:all).and_return(Baselines.load(Baselines::DIR, env: mirrors))
  end

  def words(node) = node.xpath(".//text()").map(&:text).join(" ").squish.gsub(/ (?=[.,)])/, "").gsub("( ", "(")

  # The approved panel with this id, in words. The page says "config report" where some panels say "config snapshot".
  def drawn(id) = words(Nokogiri::HTML5(mockups.join("baseline-panels.html").read).at_css("##{id}")).gsub("config snapshot", "config report")

  def unread(state, reason = "why") = { "state" => state, "value" => nil, "reason" => reason }

  def reported(id, version, facts: nil, kernel: false, release: nil, pro_fixes: {}, **attributes)
    enrolled_host(**attributes).first.tap do |host|
      host.update_columns(agent_version: "0.5.2")
      record_inventory(host, os: { "id" => id, "version_id" => version, "pretty_name" => "x" }, **{ kernel_version: release }.compact)
      record_config(host, facts, Time.current) if facts
      vulns_evaluated!(host, ecosystem: id == "ubuntu" ? "Ubuntu:26.04:LTS" : "Debian:13")
      kernel_checked!(host, kernel) if id == "ubuntu"
      pro_fixes!(host, pro_fixes) if pro_fixes.any?
    end
  end

  # Open findings in Needs attention whose only fix is Ubuntu Pro's, by the service that has it, with their verdicts.
  def pro_fixes!(host, by_service)
    chunk = PackageChunk.create!(bucket: 0, content_hash: SecureRandom.bytes(32), package_count: 0, last_used_at: Time.current)
    set = PackageSet.create!(content_hash: SecureRandom.bytes(32), chunk_ids: [ chunk.id ] + Array.new(63, 0), package_count: 0, last_used_at: Time.current)
    ecosystem = ProEvidence.of(host.id).profile("Ubuntu:26.04:LTS") # as matching has it
    HostVulnerabilityEvaluation.where(host:).update_all(package_set_id: set.id, ecosystem:)
    by_service.each do |service, count|
      findings!(host, *Array.new(count, "low"), rule: "N3").each do |finding|
        finding.update_columns(pro_fix: true)
        ChunkMatch.create!(package_chunk_id: chunk.id, ecosystem:, source: "acme", installed_version: "1.0-1", pro_fixed_version: "1.0-1+esm1", pro_pocket: service,
                           **finding.slice(:advisory_id, :package, :architecture))
      end
    end
  end

  def ubuntu!(changes = {}, **given) = reported("ubuntu", "26.04", facts: ubuntu_baseline_facts(changes), **given)
  def debian!(changes = {}, **given) = reported("debian", "13", facts: baseline_facts(changes), **given)

  def panel(host)
    get "/hosts/#{host.id}"
    expect(response).to have_http_status(:ok)
    words(page.at_css("#baseline"))
  end

  describe "the panel, in the approved mockup's words" do
    let(:vendor) { ->(host, *names) { names.map { |name| "#{name} amd64 1.0-1 #{host}" } } }
    let(:both) { { "pro.attached" => true, "pro.services" => %w[esm-apps esm-infra] } }

    it "matches" do
      expect(panel(debian!)).to eq(drawn("d-match"))
      expect(panel(ubuntu!)).to eq(drawn("u-match"))
      expect(panel(ubuntu!(both))).to eq(drawn("u-pro"))
      packages = vendor.("download.docker.com", "docker-ce", "docker-ce-cli", "containerd.io") + vendor.("apt.postgresql.org", "libpq5")
      # The agent's list is sorted, so the names are too.
      expect(panel(debian!({ "apt.vendor_packages" => packages })).gsub("containerd.io, docker-ce, docker-ce-cli", "docker-ce, docker-ce-cli, containerd.io")).to eq(drawn("d-vendor"))
      expect(page.at_css("#baseline .matches")).to be_present
    end

    it "deviates" do
      expect(panel(debian!({ "apt.sources" => [ "packages.example.lan stable main", "security.debian.org trixie-security main" ] }))).to eq(drawn("d-outside"))
      sources = [ "mirror.example.lan resolute-backports main restricted universe multiverse", "mirror.example.lan resolute main multiverse", "mirror.example.lan resolute-security main" ]
      host = ubuntu!({ "apt.sources" => sources, "needrestart.mode" => "ubuntu_auto", "apt.vendor_packages" => vendor.("download.docker.com", "docker-ce", "containerd.io") })
      # Both lists come from the agent in its own order, which is sorted here.
      expect(panel(host).gsub("containerd.io, docker-ce", "docker-ce, containerd.io")
                        .gsub("mirror.example.lan resolute multiverse mirror.example.lan resolute-backports main restricted universe multiverse",
                              "mirror.example.lan resolute-backports main restricted universe multiverse mirror.example.lan resolute multiverse")).to eq(drawn("u-deviates"))
      expect(panel(ubuntu!({ "pro.attached" => true, "pro.services" => [ "esm-infra" ] }, pro_fixes: { "esm-apps" => 5, "esm-infra" => 2, "other" => 1 }))).to eq(drawn("u-incomplete"))
      expect(panel(ubuntu!(both.merge("livepatch.state" => "applied", "snaps.count" => 4)))).to eq(drawn("u-livepatch"))
      expect(panel(ubuntu!(both.merge("pro.contract_expires" => "2026-11-30"), pro_fixes: { "esm-apps" => 3, "esm-infra" => 2 }))).to eq(drawn("u-expired"))
      expect(panel(ubuntu!({ "kernel.metapackage" => [ "linux-generic-hwe-26.04" ], "auto_updates.enabled" => false }, kernel: true, release: "7.1.0-9-generic"))).to eq(drawn("u-hwe"))
      expect(page.at_css("#baseline .matches")).to be_nil
    end

    it "is not known" do
      expect(panel(debian!({}).tap { |host| record_config(host, baseline_facts.transform_values { unread("unsupported") }, Time.current) })).to eq(drawn("d-unknown"))
      # The mockup drew an agent that reports the package sources and not the rest: 6 facts then, 7 with the contract's date.
      old = %w[kernel.metapackage livepatch.state needrestart.mode pro.attached pro.contract_expires pro.services snaps.count]
      text = panel(reported("ubuntu", "26.04", facts: ubuntu_baseline_facts.merge(old.index_with(unread("unsupported")))))
      expect(text).to eq(drawn("u-unknown").sub("6 facts", "7 facts").sub("pro.attached, pro.services, livepatch", "pro.attached, pro.services, pro.contract_expires, livepatch"))
      facts = ubuntu_baseline_facts("pro.attached" => true).merge("pro.services" => unread("unreadable", "the Pro client's status file could not be parsed"))
      expect(panel(reported("ubuntu", "26.04", facts:))).to eq(drawn("u-prounknown"))
      drawn_none = Nokogiri::HTML5(mockups.join("baseline-panels.html").read).css(".sheet.baseline")
      { [ "debian", "13" ] => "none-d-h", [ "ubuntu", "26.04" ] => "none-u-h", [ "debian", "14" ] => "d14-h", [ "ubuntu", "26.10" ] => "u2610-h" }.each do |(id, version), heading|
        expect(panel(reported(id, version))).to eq(words(drawn_none.find { |sheet| sheet.at_css("##{heading}") }))
      end
    end

    it "credits no Pro fix while the contract's date cannot be read" do
      facts = ubuntu_baseline_facts(both).merge("pro.contract_expires" => unread("unreadable", "expires is not a date"))
      text = panel(reported("ubuntu", "26.04", facts:))
      expect(text).to include("Ubuntu Pro: attached, esm-infra and esm-apps. Contract expiry not known.")
      expect(text).to include("Not known: pro.contract_expires could not be read. The agent reported: expires is not a date. " \
                                                                   "Pro is attached, so no Pro fix is credited on this host until the contract's date can be read. baseline_unknown")
      expect(panel(ubuntu!(both.merge("pro.contract_expires" => "soon")))).to include("Contract expiry not known.", "The agent reported: it is not a date.")
    end

    it "says that no security update source is enabled, on both distributions, and never matches" do
      [ debian!({ "apt.sources" => [ "mirror.example.lan trixie main" ] }), debian!({ "apt.sources" => [] }), ubuntu!({ "apt.sources" => [ "mirror.example.lan resolute main" ] }) ].each do |host|
        expect(panel(host)).to include("No security update source is enabled. security_source_missing").and(satisfy { |text| text.exclude?("Matches") && text.exclude?("Packages come only") })
      end
      expect(page.css("#baseline .dev-list > li").size).to eq(1)
    end

    it "does not say that a host waiting for a new machine matches" do
      [ debian!, ubuntu! ].each do |host|
        Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM) # pending until the token is redeemed
        expect(panel(host)).to include("Not checked yet: the agent has sent no config report.")
        expect(page.at_css("#baseline .matches")).to be_nil
        expect(HostComplianceSummary.find(host.id).baseline_state).to eq(2)
      end
    end

    # Review of #499: the panel dates a report as it ages it, by when it was collected when that is earlier.
    it "gives a report that came late one date, that of its facts" do
      host = debian!
      record_config(host, baseline_facts, now - 2.days)
      expect(panel(host)).to include("(as of 2026-12-06 11:58 UTC)").and(satisfy { |text| text.exclude?("2026-12-08") })
      record_config(host, baseline_facts, now - 4.days)
      expect(panel(host)).to include("As of the config report of 2026-12-04 11:58 UTC", "Not known: no config report since 2026-12-04 11:58 UTC.").and(satisfy { |text| text.exclude?("2026-12-08") })
      record_config(host, baseline_facts, now + 1.day) # a clock that is ahead
      expect(panel(host)).to include("(as of 2026-12-08 11:58 UTC)")
    end

    # The page, the filter and the API agree while nothing is known of the new machine (re-review of #499).
    it "says not checked yet, and names no release, while a host whose old release was outside the fleet profile waits for its new machine" do
      { [ "ubuntu", "26.10" ] => "Baseline", [ "debian", "14" ] => "Package sources", [ "ubuntu", "26.04" ] => "Baseline" }.each do |(id, version), heading|
        host = reported(id, version, facts: ubuntu_baseline_facts)
        waiting = lambda do
          expect(panel(host)).to eq("#{heading} Not checked yet: the agent has sent no config report.")
          expect(HostComplianceSummary.find(host.id).baseline_state).to eq(2)
          expect(FleetList.new({ baseline: "deviates" }).hosts.map(&:id).include?(host.id)).to eq(host.reload.enrollment_state == "active")
          codes = HostComplianceRead.new(host).as_json.dig("vulnerabilities", "caveats").map { |caveat| caveat["code"] }
          expect(codes & [ "distribution_not_in_profile", *BaselineEvaluation::CODES ]).to eq([ "distribution_not_in_profile" ])
        end
        travel 1.minute
        token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
        waiting.call
        Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.5.2", schema_version: 1)
        waiting.call
        travel 1.minute
        record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "x" })
        expect(panel(host)).to include("Ubuntu 26.10: not in the fleet profile.") # the new machine's own
      end
    end

    # Review of #499: the previous machine's kernel check is no evidence for the new one, whatever kernel it runs.
    it "does not match a rebuilt Ubuntu host on the previous machine's kernel check" do
      host = ubuntu!
      kernel = HostInventory.where(host:).pick(Arel.sql("stable ->> 'kernel_version'"))
      expect(panel(host)).to include("Matches the op-works baseline")
      travel 1.minute
      token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
      Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.5.2", schema_version: 1)
      travel 1.minute
      # The state the database function works out now, whatever a trigger marked.
      stored = lambda do
        ApplicationRecord.connection.execute("SELECT host_compliance_summaries_baseline(ARRAY[#{host.id}]::bigint[])")
        HostComplianceSummary.find(host.id).baseline_state
      end
      # A re-enrollment clears the check (HostEvidence, #430). Put back as it was, it is still the previous machine's.
      check = ->(release) { HostVulnerabilityEvaluation.where(host:).update_all(kernel_not_matched: false, kernel_release: release) }
      [ [ kernel, kernel ], [ "9.9.9-custom", kernel ], [ "9.9.9-custom", "9.9.9-custom" ], [ kernel, kernel ] ].each do |running, checked|
        record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "x" }, kernel_version: running)
        record_config(host, ubuntu_baseline_facts, Time.current)
        expect([ panel(host).include?("Not known: the running kernel has not been checked yet."), stored.call ]).to eq([ true, 2 ])
        check.(checked)
        expect(panel(host)).to include("Not known: the running kernel has not been checked yet.")
        expect(stored.call).to eq(2)
        expect(HostComplianceRead.new(host.reload).as_json.dig("vulnerabilities", "caveats").map { |caveat| caveat["code"] }).to include("baseline_unknown")
      end
      # The new machine's packages are in, and no run has read them.
      old = HostPackageSet.find_by!(host:).received_at
      HostPackageSet.where(host:).update_all(received_at: Time.current)
      expect(panel(host)).to include("Not known: the running kernel has not been checked yet.")
      expect(stored.call).to eq(2)
      HostPackageSet.where(host:).update_all(received_at: old)
      # A run between the enrollment and the new machine's packages read the previous machine's.
      HostVulnerabilityEvaluation.where(host:).update_all(evaluated_at: Time.current)
      expect(panel(host)).to include("Not known: the running kernel has not been checked yet.")
      expect(stored.call).to eq(2)
      HostPackageSet.where(host:).update_all(received_at: Time.current)
      kernel_checked!(host, false, at: 1.second.from_now)
      expect(panel(host)).to include("Matches the op-works baseline")
      expect(HostComplianceSummary.find(host.id).baseline_state).to eq(0)
      # A new kernel on the same machine, not matched yet.
      record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "x" }, kernel_version: "7.0.0-99-generic")
      expect(panel(host)).to include("Not known: the running kernel has not been checked yet.")
      expect(HostComplianceSummary.find(host.id).baseline_state).to eq(2)
      expect(HostComplianceSummary.drift).to eq([])
    end

    it "says what the mockup has no words for" do
      expect(panel(ubuntu!({ "pro.attached" => true }))).to include("Ubuntu Pro: attached, no ESM service. Contract expiry is not checked yet.", "Ubuntu Pro is attached without esm-infra and esm-apps.")
      expect(panel(ubuntu!(both.merge("pro.contract_expires" => "2027-01-31")))).to include("esm-infra and esm-apps. Contract expires 2027-01-31. Matches the op-works baseline")
      expect(panel(ubuntu!({ "needrestart.mode" => "i" }))).to include("needrestart is not in list mode (effective mode: i). needrestart_not_list")
      expect(panel(ubuntu!(kernel: nil))).to include("Not known: the running kernel has not been checked yet. baseline_unknown")
      expect(panel(ubuntu!({ "snaps.count" => 1 }))).to include("1 snap installed. Packages from these sources are not checked: snaps are outside dpkg. snaps_installed")
      quiet = ubuntu!
      travel 73.hours
      expect(panel(quiet)).to include("Not known: no config report since 2026-12-08 11:58 UTC. baseline_unknown")
      expect(page.at_css("#baseline .matches")).to be_nil
    end

    it "is left out while the host's operating system is not known, and escapes what an agent sends" do
      get "/hosts/#{enrolled_host.first.id}"
      expect(page.at_css("#baseline")).to be_nil
      host = ubuntu!({ "needrestart.mode" => "<i>" })
      # A report cannot bring such a source (AptPlaces); a row from elsewhere can.
      HostConfig.where(host:).update_all(facts: ubuntu_baseline_facts("apt.sources" => [ "<b>x</b> s main" ], "needrestart.mode" => "<i>"))
      get "/hosts/#{host.id}"
      expect(response.body).to include("&lt;b&gt;x&lt;/b&gt; s main", "effective mode: &lt;i&gt;")
      expect(page.css("#baseline b, #baseline i")).to be_empty
    end
  end

  describe "the fleet list" do
    def names = page.css("tbody tr td:first-child > a").map(&:text)
    def line(host) = page.at_css("#row_host_#{host.id} td:nth-child(4)").text.squish

    it "says under the distribution what the filter lists: hosts that deviate or are not known to match, and those off the profile" do
      web = debian!(name: "Web A")
      vendor = debian!({ "apt.vendor_packages" => [ "docker-ce amd64 1 download.docker.com" ] }, name: "Build runner")
      git = debian!({ "apt.sources" => [ "packages.example.lan stable main", "security.debian.org trixie-security main" ] }, name: "Git mirror")
      old = reported("ubuntu", "26.04", facts: {}, name: "Old agent")
      sandbox = reported("ubuntu", "26.10", facts: ubuntu_baseline_facts, name: "Sandbox")
      kernel = ubuntu!({}, kernel: true, name: "Lab kernel")
      pending, = Enrollment::RegisterHost.call(attributes_for(:host).merge(name: "Lab sandbox"), actor: Audit::SYSTEM)
      get "/"
      expect([ web, vendor, git, old, sandbox, kernel, pending ].map { |host| line(host) }).to eq(
        [ "Debian 13", "Debian 13", "Debian 13Deviates from the baseline", "Ubuntu 26.04 LTSBaseline not known", "Ubuntu 26.10: not in the fleet profile",
          "Ubuntu 26.04 LTSDeviates from the baseline", "Not reported" ]
      )
      expect(page.css("#baseline_filter option").map(&:text)).to eq([ "Any", "Deviates or not known" ])

      get "/", params: { baseline: "deviates" }
      expect(names).to eq([ "Git mirror", "Lab kernel", "Old agent", "Sandbox" ])
      expect(page.at_css("#baseline_filter option[selected]")["value"]).to eq("deviates")
      expect(page.at_css("thead th a")["href"]).to include("baseline=deviates")
      get "/", params: { baseline: "bogus" }
      expect(names.size).to eq(7)
    end

    it "says so when no host deviates, and names the filter beside others" do
      debian!
      get "/", params: { baseline: "deviates" }
      expect(words(page.at_css("#no_deviations"))).to eq(words(Nokogiri::HTML5(mockups.join("states.html").read).at_css("#no_deviations")))
      get "/", params: { baseline: "deviates", tag: "lab" }
      expect(page.at_css(".empty").text).to include('No hosts match tag "lab" with baseline "Deviates or not known".')
    end

    it "keeps the filter on the next page" do
      3.times { debian!({ "apt.sources" => [] }) }
      debian!
      stub_const("FleetList::PER_PAGE", 2)
      get "/", params: { baseline: "deviates" }
      expect(names.size).to eq(2)
      get page.css("a").find { |link| link.text.include?("Next") }["href"]
      expect(names.size).to eq(1)
      expect(page.at_css("#baseline_filter option[selected]")["value"]).to eq("deviates")
    end

    it "reads a filtered page in the index's order" do
      scope = FleetList.new({ baseline: "deviates" })
      settle_indexes!("hosts", "host_compliance_summaries") # the name index has the same order
      plan = ApplicationRecord.transaction do
        ApplicationRecord.connection.execute("SET LOCAL enable_seqscan = off")
        ApplicationRecord.connection.execute("SET LOCAL enable_sort = off")
        scope.scope.order(Arel.sql("summaries.name_key, summaries.host_id")).limit(100).explain.inspect
      end
      expect(plan).to include("host_compliance_summaries_baseline")
    end
  end

  describe "the tier on a kernel this server does not know" do
    let!(:host) { ubuntu!({ "kernel.metapackage" => [ "linux-generic-hwe-26.04" ] }, kernel: true, release: "7.1.0-9-generic") }

    before do
      findings!(host, "high", rule: "N1")
    end

    it "is qualified on the host's tile, the fleet list and the Risk page, and the notice names the metapackage" do
      get "/hosts/#{host.id}/vulnerabilities"
      expect(page.at_css("#glance_exposure").text).to include("kernel findings may be incomplete")
      expect(words(page.at_css("#kernel_not_matched"))).to eq(words(Nokogiri::HTML5(mockups.join("states.html").read).at_css("#kernel_not_matched")))
      expect(page.at_css("#kernel_not_matched a")["href"]).to eq("/hosts/#{host.id}#baseline")
      get "/"
      expect(page.at_css("#row_host_#{host.id} td:nth-child(6)").text).to include("kernel findings may be incomplete")
      get "/risk"
      expect(page.at_css("#tier_qualifiers").text.squish).to include("kernel findings may be incomplete on 1 Ubuntu 26.04 LTS host (kernel not recognised)")

      # A host that is not evaluated has no tier to qualify.
      off = ubuntu!({}, kernel: true)
      HostVulnerabilityEvaluation.where(host: off).update_all(state: "not_evaluated", reason: "no_advisory_data")
      get "/risk"
      expect(page.at_css("#tier_qualifiers").text.squish).to include("on 1 Ubuntu 26.04 LTS host (kernel not recognised)")

      HostVulnerabilityEvaluation.where(host:).update_all(kernel_not_matched: false)
      %W[/hosts/#{host.id}/vulnerabilities / /risk].each do |path|
        get path
        expect(response.body).not_to include("kernel findings may be incomplete"), path
      end
    end
  end

  describe "the pointer on the Vulnerabilities tab" do
    def pointer(host)
      get "/hosts/#{host.id}/vulnerabilities"
      page.at_css("#baseline_pointer")&.then { |notice| words(notice) }
    end

    it "is the approved notice for a missing ESM service, and names the other codes the counts depend on" do
      queue = words(Nokogiri::HTML5(mockups.join("queue-vulns.html").read).at_css("#baseline_pointer"))
      expect(pointer(ubuntu!({ "pro.attached" => true, "pro.services" => [ "esm-infra" ] }, pro_fixes: { "esm-apps" => 5 }))).to eq(queue)
      expect(pointer(debian!({ "apt.sources" => [ "packages.example.lan stable main", "security.debian.org trixie-security main" ] }))).to eq(
        "Package sources outside the baseline (1 entry). Packages from these sources are not checked: Debian's data covers only Debian's archive. See package sources."
      )
      both = pointer(ubuntu!({ "snaps.count" => 2, "pro.attached" => true, "pro.services" => %w[esm-infra esm-apps], "pro.contract_expires" => "2026-12-01" }))
      expect(both).to include("The Ubuntu Pro contract expired on 2026-12-01.", "2 snaps installed.").and end_with("See the baseline.")
      unknown = ubuntu_baseline_facts("pro.attached" => true).merge("pro.services" => unread("unreadable"))
      expect(pointer(reported("ubuntu", "26.04", facts: unknown))).to include("Not known: pro.services could not be read.")
    end

    it "is not drawn for what does not touch the counts" do
      expect(pointer(ubuntu!({ "needrestart.mode" => "a", "auto_updates.enabled" => false }))).to be_nil
      expect(pointer(debian!)).to be_nil
    end
  end

  describe "the Packages tab" do
    def rows = page.css("#package_list tbody tr").to_h { |row| [ row.at_css(".mono").text, [ row.at_css(".vendor")&.text, words(row.css("td").last) ] ] }

    it "marks the vendor packages at the version the agent found, and never as checked and clean" do
      vendor = [ "containerd.io amd64 2.2.1-1 download.docker.com", "libpq5 amd64 17.6-1.pgdg13+1 apt.postgresql.org", "curl amd64 9 download.docker.com" ]
      host = debian!({ "apt.vendor_packages" => vendor })
      report_packages(host, [ [ "containerd.io", "2.2.1-1" ], [ "libpq5", "17.6-1.pgdg13+1" ], [ "curl", "8.0-1" ] ])
      HostVulnerabilityEvaluation.where(host:).update_all(state: "evaluated")
      finding, = findings!(host, "high", rule: "L5")
      finding.update_columns(package: "libpq5")
      get "/hosts/#{host.id}/packages"
      expect(rows).to eq("containerd.io" => [ "vendor, not tracked", "None found may be incomplete" ], "libpq5" => [ "vendor, not tracked", "1 open may be incomplete" ], "curl" => [ nil, "—" ])
      drawn = words(Nokogiri::HTML5(mockups.join("build-packages.html").read).at_css("#vendor_note"))
      expect(words(page.at_css("#vendor_note"))).to eq(drawn.sub("4 packages", "3 packages"))

      HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "no_advisory_data")
      get "/hosts/#{host.id}/packages"
      expect(rows["containerd.io"]).to eq([ "vendor, not tracked", "—" ])
    end

    it "says it in the singular, and nothing without a vendor package" do
      host = debian!({ "apt.vendor_packages" => [ "containerd.io amd64 2.2.1-1 download.docker.com" ] })
      report_packages(host, [ [ "containerd.io", "2.2.1-1" ] ])
      get "/hosts/#{host.id}/packages"
      expect(words(page.at_css("#vendor_note"))).to start_with("1 package comes from allow-listed vendor repositories (Docker) and is marked vendor, not tracked. It is matched")
      record_config(host, baseline_facts, Time.current)
      get "/hosts/#{host.id}/packages"
      expect(page.at_css("#vendor_note")).to be_nil
      expect(page.at_css(".vendor")).to be_nil
    end
  end
end
