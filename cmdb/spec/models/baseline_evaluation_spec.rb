require "rails_helper"

# A host compared with its distribution's baseline (UB-DEVIATIONS #388, FR-S.7, AC-4.6; ADR 0036 sections 9 and 10).
RSpec.describe BaselineEvaluation do
  let(:now) { Time.utc(2026, 12, 21, 12) }
  let(:ubuntu) { { "id" => "ubuntu", "version_id" => "26.04" } }
  let(:debian) { { "id" => "debian", "version_id" => "13" } }

  # given: { "<fact>" => value } changes to a matching host's facts, and the evaluation's own keywords.
  def on_ubuntu(changes = {}, **given)
    options, more = given.partition { |key, _| key.is_a?(Symbol) }.map(&:to_h)
    described_class.new(os: ubuntu, facts: ubuntu_baseline_facts(changes.merge(more)), dated_at: now - 1.hour, kernel_not_matched: false, now:, **options)
  end

  def on_debian(facts: nil, **changes) = described_class.new(os: debian, facts: facts || baseline_facts(changes), dated_at: now - 1.hour, now:)

  def unread(state, reason = "why") = { "state" => state, "value" => nil, "reason" => reason }

  it "gives a baseline host no code, with and without Ubuntu Pro" do
    pro = { "pro.attached" => true, "pro.services" => %w[esm-apps esm-infra] }
    esm = [ "archive.ubuntu.com resolute main", "security.ubuntu.com resolute-security main", "esm.ubuntu.com resolute-apps-security main", "esm.ubuntu.com resolute-infra-updates main" ]
    [ on_ubuntu, on_ubuntu(pro), on_ubuntu(pro.merge("pro.contract_expires" => "2026-12-22")), on_ubuntu(pro.merge("apt.sources" => esm)),
      on_ubuntu("kernel.metapackage" => [ "linux-virtual" ]), on_debian ].each do |host|
      expect(host).to have_attributes(codes: [], state: :matches, matches?: true)
    end
  end

  {
    "kernel_track_hwe" => { "kernel.metapackage" => %w[linux-generic linux-image-generic-hwe-26.04] },
    "apt_sources_outside_baseline" => { "apt.sources" => [ "ppa.example.lan resolute main", "security.ubuntu.com resolute-security main" ] },
    "security_source_missing" => { "apt.sources" => [ "archive.ubuntu.com resolute main", "archive.ubuntu.com resolute-updates main" ] },
    "needrestart_not_list" => { "needrestart.mode" => "ubuntu_auto" },
    "pro_services_incomplete" => { "pro.attached" => true, "pro.services" => [ "esm-infra" ] },
    "pro_contract_expired" => { "pro.attached" => true, "pro.services" => %w[esm-apps esm-infra], "pro.contract_expires" => "2026-12-20" },
    "livepatch_active" => { "livepatch.state" => "applied" },
    "auto_updates_off" => { "auto_updates.enabled" => false },
    "snaps_installed" => { "snaps.count" => 4 }
  }.each do |code, changes|
    it "gives #{code} for its evidence and no other code" do
      expect(on_ubuntu(changes)).to have_attributes(codes: [ code ], state: :deviates)
    end
  end

  it "gives a Ubuntu host's running kernel that this server does not know, and is not known while none was checked" do
    expect(on_ubuntu(kernel_not_matched: true, kernel_release: "7.1.0-9-generic")).to have_attributes(codes: [ "kernel_not_matched" ], state: :deviates)
    expect(on_ubuntu(kernel_not_matched: nil)).to have_attributes(codes: [ "baseline_unknown" ], state: :unknown)
    expect(on_debian.codes).to eq([])
  end

  describe "package sources" do
    def outside(host) = host.find("apt_sources_outside_baseline")&.facts&.fetch(:entries)

    it "names what is outside: the whole entry, or of an allowed suite the components that are not" do
      entries = [ "archive.ubuntu.com resolute main universe multiverse", "archive.ubuntu.com resolute-backports main", "archive.ubuntu.com:3142 resolute main", "file: ./",
                  "download.docker.com resolute stable test", "download.docker.com trixie stable", "apt.postgresql.org resolute-pgdg main", "archive.ubuntu.com resolute-security main" ]
      expect(outside(on_ubuntu("apt.sources" => entries))).to eq(
        [ "archive.ubuntu.com resolute multiverse", "archive.ubuntu.com resolute-backports main", "archive.ubuntu.com:3142 resolute main", "file: ./", "download.docker.com resolute test", "download.docker.com trixie stable" ]
      )
      expect(outside(on_debian("apt.sources" => [ "deb.debian.org trixie-backports main non-free", "download.docker.com trixie stable", "deb.debian.org sid main" ]))).to eq([ "deb.debian.org sid main" ])
    end

    it "allows Ubuntu Pro's own sources only where the host does not say that it is not attached" do
      esm = { "apt.sources" => [ "esm.ubuntu.com resolute-apps-security main" ] }
      expect(outside(on_ubuntu(esm))).to eq([ "esm.ubuntu.com resolute-apps-security main" ])
      expect(outside(on_ubuntu(facts: ubuntu_baseline_facts(esm).merge("pro.attached" => unread("unreadable"))))).to be_nil
      expect(outside(on_debian(**esm))).to eq([ "esm.ubuntu.com resolute-apps-security main" ])
    end

    it "notes the packages of allow-listed vendor repositories, which is no deviation, on both distributions" do
      packages = [ "docker-ce amd64 5:29.1.3-1 download.docker.com", "libpq5 amd64 18.1-1 apt.postgresql.org", "odd amd64 1 elsewhere.example.lan" ]
      [ on_ubuntu("apt.vendor_packages" => packages), on_debian("apt.vendor_packages" => packages) ].each do |host|
        expect(host).to have_attributes(codes: [ "vendor_packages_untracked" ], state: :matches)
        expect(host.vendor_packages.transform_values(&:name)).to eq([ "docker-ce", "amd64", "5:29.1.3-1" ] => "Docker", [ "libpq5", "amd64", "18.1-1" ] => "PostgreSQL PGDG")
      end
    end
  end

  describe "Ubuntu Pro (Amendment 1)" do
    def pro(services, expires = "not_present") = on_ubuntu("pro.attached" => true, "pro.services" => services, "pro.contract_expires" => expires)

    it "names each missing ESM service, whatever else is enabled" do
      expect(pro([ "esm-infra" ]).find("pro_services_incomplete").facts).to eq(missing: [ "esm-apps" ])
      expect(pro(%w[esm-apps fips-updates]).find("pro_services_incomplete").facts).to eq(missing: [ "esm-infra" ])
      expect(pro([]).find("pro_services_incomplete").facts).to eq(missing: %w[esm-infra esm-apps])
    end

    it "gives an expired contract its own code and no other Pro code, from 00:00 UTC of the day it names, by the clock alone" do
      expect(pro([ "esm-infra" ], "2026-12-20").codes).to eq([ "pro_contract_expired" ])
      facts = ubuntu_baseline_facts("pro.attached" => true, "pro.services" => %w[esm-apps esm-infra], "pro.contract_expires" => "2026-12-22")
      host = ->(time) { described_class.new(os: ubuntu, facts:, dated_at: time, kernel_not_matched: false, now: time).codes }
      expect(host.(Time.utc(2026, 12, 21, 23, 59))).to eq([])
      expect(host.(Time.utc(2026, 12, 22))).to eq([ "pro_contract_expired" ])
    end

    it "credits nothing it cannot read, and ignores a detached host's services and date" do
      attached = ubuntu_baseline_facts("pro.attached" => true)
      expect(on_ubuntu(facts: attached.merge("pro.services" => unread("unreadable"))).codes).to eq([ "baseline_unknown" ])
      expect(on_ubuntu(facts: attached.merge("pro.services" => ok_fact(%w[esm-apps esm-infra]), "pro.contract_expires" => unread("unreadable"))).codes).to eq([ "baseline_unknown" ])
      expect(pro(%w[esm-apps esm-infra], "soon").codes).to eq([ "baseline_unknown" ])
      expect(on_ubuntu("pro.services" => [ "esm-infra" ]).codes).to eq([])
    end
  end

  it "asks for the archive's own security updates: not Ubuntu Pro's, nor a component's beside main" do
    codes = ->(*sources) { on_ubuntu("pro.attached" => true, "pro.services" => %w[esm-apps esm-infra], "apt.sources" => [ "archive.ubuntu.com resolute main", *sources ]).codes }
    expect(codes.("security.ubuntu.com resolute-security main universe")).to eq([])
    expect(codes.("esm.ubuntu.com resolute-infra-security main", "esm.ubuntu.com resolute-apps-security main")).to eq([ "security_source_missing" ])
    expect(codes.("security.ubuntu.com resolute-security universe")).to eq([ "security_source_missing" ])
    expect(on_debian("apt.sources" => []).codes).to eq([ "security_source_missing" ])
    expect(on_debian(facts: baseline_facts.merge("apt.sources" => unread("unreadable"))).codes).to eq([ "baseline_unknown" ])
  end

  it "counts Livepatch as on from its own state, whether or not a patch is applied" do
    states = %w[enabled applied disabled absent].index_with { |state| on_ubuntu("livepatch.state" => state).codes }
    expect(states).to eq("enabled" => [ "livepatch_active" ], "applied" => [ "livepatch_active" ], "disabled" => [], "absent" => [])
  end

  describe "what is not known (honesty rule 6)" do
    it "never matches while any fact was not reported or could not be read" do
      described_class::FACTS.each do |key|
        %w[missing unsupported unreadable].each do |state|
          host = on_ubuntu(facts: ubuntu_baseline_facts.merge(key => unread(state)))
          expect(host).to have_attributes(codes: [ "baseline_unknown" ], state: :unknown), "#{key} #{state}"
        end
        expect(on_ubuntu(facts: ubuntu_baseline_facts.except(key)).state).to eq(:unknown)
      end
    end

    it "asks a Debian host for its package sources only, and gives it no Ubuntu code" do
      everything = ubuntu_baseline_facts("snaps.count" => 3, "livepatch.state" => "applied", "needrestart.mode" => "a", "auto_updates.enabled" => false, "pro.attached" => true,
                                         "kernel.metapackage" => [ "linux-generic-hwe-26.04" ])
      expect(on_debian(facts: everything.merge(baseline_facts)).codes).to eq([])
      expect(on_debian(facts: baseline_facts.merge("snaps.count" => unread("unsupported"))).codes).to eq([])
      expect(on_debian(facts: { "apt.sources" => unread("missing") }).codes).to eq([ "baseline_unknown" ])
    end

    it "is not known without a config report, and once the last one is 3 days old, with what that one said" do
      expect(on_ubuntu(facts: nil, dated_at: nil)).to have_attributes(codes: [ "baseline_unknown" ], state: :unknown, reported?: false)
      expect(on_ubuntu(dated_at: now - 3.days + 1.second).state).to eq(:matches)
      expect(on_ubuntu(dated_at: now - 3.days)).to have_attributes(codes: [ "baseline_unknown" ], state: :unknown)
      expect(on_ubuntu({ "snaps.count" => 1 }, dated_at: now - 4.days)).to have_attributes(codes: %w[snaps_installed baseline_unknown], state: :deviates)
    end

    it "has no baseline outside the fleet profile, which never reads as a match" do
      [ { "id" => "ubuntu", "version_id" => "26.10" }, { "id" => "debian", "version_id" => "14" }, { "id" => "fedora" } ].each do |os|
        host = described_class.new(os:, facts: ubuntu_baseline_facts, dated_at: now, now:)
        expect(host).to have_attributes(in_profile?: false, codes: [], state: :deviates, matches?: false, vendor_packages: {})
      end
    end
  end

  # The state stored for the fleet list must say what the page says, however the rows got there.
  describe "the summary's state, kept by the database" do
    let!(:host) { enrolled_host.first }

    before { allow(CisEvaluationJob).to receive(:perform_later) }

    def stored = HostComplianceSummary.find(host.id).baseline_state
    def page = described_class::STATES.fetch(HostSummary.new(host.reload).baseline&.state || :unknown)

    def report(facts) = record_config(host, facts, Time.current)
    def on(os) = record_inventory(host, os: os.merge("pretty_name" => "x"))
    def kernel!(value) = kernel_checked!(host, value)

    it "follows the reports, the operating system, the kernel check and the machine" do
      steps = [
        [ 2, "enrolled" ], [ 2, "config before inventory", -> { report(ubuntu_baseline_facts) } ], [ 2, "no kernel check yet", -> { on(ubuntu) } ],
        [ 0, "matches", -> { kernel!(false) } ], [ 1, "unknown kernel", -> { kernel!(true) } ], [ 0, "known again", -> { kernel!(false) } ],
        [ 1, "a snap", -> { report(ubuntu_baseline_facts("snaps.count" => 1)) } ], [ 0, "gone", -> { report(ubuntu_baseline_facts) } ],
        [ 1, "off the profile", -> { on("id" => "ubuntu", "version_id" => "26.10") } ], [ 0, "back", -> { on(ubuntu) } ],
        [ 2, "Debian's sources not known", -> { on(debian); report(ubuntu_baseline_facts.except("apt.sources")) } ], [ 0, "Debian matches", -> { report(baseline_facts) } ],
        [ 2, "not evaluated any more", -> { on(ubuntu); report(ubuntu_baseline_facts); HostVulnerabilityEvaluation.where(host:).delete_all } ],
        [ 1, "off the profile, with no config report", -> { HostConfig.where(host:).delete_all; on("id" => "ubuntu", "version_id" => "26.10") } ]
      ]
      steps.each do |expected, what, step|
        step&.call
        expect([ what, stored, page ]).to eq([ what, expected, expected ])
      end
      expect(HostComplianceSummary.drift).to eq([])
    end

    it "stores no match from an old report when the operating system changes" do
      report(baseline_facts)
      travel 5.days
      on(debian)
      expect([ stored, page ]).to eq([ 2, 2 ])
      expect(HostConfig.find_by!(host:).baseline_state).to eq(2)
      on(ubuntu)
      record_config(host, baseline_facts, 4.days.ago) # received now, with facts from then
      on(debian)
      expect(HostConfig.find_by!(host:).baseline_state).to eq(2)
    end

    it "takes a report's age from when it was collected, as the Ubuntu Pro evidence does" do
      on(debian)
      record_config(host, baseline_facts, 3.days.ago) # sent again after the server was away
      expect([ stored, page ]).to eq([ 2, 2 ])
      record_config(host, baseline_facts, 3.days.ago + 1.minute)
      expect([ stored, page ]).to eq([ 0, 0 ])
      expect(BaselineAgeJob.perform_now(now: 1.minute.from_now)).to eq(1)
      expect(stored).to eq(2)
    end

    it "is not known from the previous machine's report, until the new one's, even when that says the same" do
      on(debian)
      report(baseline_facts)
      expect(stored).to eq(0)
      travel 1.minute
      token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
      Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
      expect([ stored, page ]).to eq([ 2, 2 ])
      travel 1.minute
      on(debian)
      expect([ stored, page ]).to eq([ 2, 2 ]) # the inventory is the new machine's, the config report is not
      report(baseline_facts)
      expect([ stored, page ]).to eq([ 0, 0 ])
    end
  end
end
