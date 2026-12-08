require "rails_helper"

# Ubuntu 26.04 LTS in the fleet profile tables and host context (UB-PROFILE #380, FR-S.7, FR-1.5, FR-2.4; ADR 0036
# sections 1 to 3, ADR 0001). A ubuntu 26.04 host gets the profile Ubuntu:26.04:LTS and the dpkg comparator; any other
# Ubuntu release is "not in the fleet profile", never zero findings; a Debian-only fleet reads as it did before.
RSpec.describe "Ubuntu 26.04 LTS in the fleet profile" do
  include ActiveJob::TestHelper

  let(:now) { Time.utc(2026, 12, 8, 12) }

  def without_jobs
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    yield
  end

  def ubuntu_host(version_id: "26.04", packages: [ [ "tar", "1.35+dfsg-4ubuntu0.1", "tar" ] ])
    without_jobs { debian_host(os: { "id" => "ubuntu", "version_id" => version_id, "pretty_name" => "Ubuntu #{version_id}" }, packages:) }
  end

  def match(*hosts) = VulnerabilityMatcher.match!(hosts.map(&:id), now:)

  def evaluation(host) = HostVulnerabilityEvaluation.find_by!(host:)

  # USN-8477-1's shape: tar for 26.04, fixed in an ubuntu0.N revision (spec/fixtures/ubuntu/osv has the real record).
  def usn(id: "USN-9001-1", ecosystem: "Ubuntu:26.04:LTS", package: "tar", fixed: "1.35+dfsg-4ubuntu0.4")
    osv_record(id:, ecosystem:, package:, fixed:)
  end

  describe "the host context" do
    it "gives a ubuntu 26.04 host the profile Ubuntu:26.04:LTS, not evaluated until Ubuntu advisory data is imported" do
      host = ubuntu_host
      without_jobs { import_advisories(osv_record(id: "DSA-1-1")) } # Debian's data covers no Ubuntu host
      match(host)
      expect(HostContext.load([ host.id ]).sole).to have_attributes(ecosystem: "Ubuntu:26.04:LTS", reason: "no_advisory_data")
      expect(evaluation(host)).to have_attributes(state: "not_evaluated", ecosystem: "Ubuntu:26.04:LTS", reason: "no_advisory_data",
                                                  detail: "No advisory data has been imported for Ubuntu:26.04:LTS.")
      expect(VulnerabilityFinding.where(host:)).to be_empty
    end

    it "gives ubuntu 26.10, ubuntu 24.04 and an os-release without VERSION_ID unmapped_distribution with the os name, even with Ubuntu data" do
      hosts = [ ubuntu_host(version_id: "26.10"), ubuntu_host(version_id: "24.04"), ubuntu_host(version_id: nil) ]
      without_jobs { import_advisories(usn, usn(id: "USN-9002-1", ecosystem: "Ubuntu:24.04:LTS"), usn(id: "USN-9003-1", ecosystem: "Ubuntu:26.10")) }
      expect(match(*hosts)).to have_attributes(evaluated: 0, not_evaluated: 3)
      expect(HostVulnerabilityEvaluation.where(host: hosts).order(:host_id).pluck(:state, :ecosystem, :reason, :detail)).to eq([
        [ "not_evaluated", nil, "unmapped_distribution", "ubuntu 26.10 is not in the fleet profile (DEC-01), so no advisory data applies to it." ],
        [ "not_evaluated", nil, "unmapped_distribution", "ubuntu 24.04 is not in the fleet profile (DEC-01), so no advisory data applies to it." ],
        [ "not_evaluated", nil, "unmapped_distribution", "ubuntu is not in the fleet profile (DEC-01), so no advisory data applies to it." ]
      ])
      expect(VulnerabilityFinding.where(host: hosts)).to be_empty # not evaluated, never "no findings"
      expect(Advisory.joins(:packages).distinct.pluck("advisory_packages.ecosystem")).to eq([ "Ubuntu:26.04:LTS" ]) # only the profile's are kept
    end

    it "is covered once its verdicts ecosystem has data: Pro data alone means only that no Pro fix is known" do
      host = ubuntu_host
      without_jobs { import_advisories(usn(id: "USN-9004-1", ecosystem: "Ubuntu:Pro:26.04:LTS")) }
      expect(HostContext.load([ host.id ]).sole.reason).to eq("no_advisory_data")
      expect(AdvisoryImport.covering("Ubuntu:26.04:LTS")).to be_empty
      expect(AdvisoryImport.covering("Ubuntu:Pro:26.04:LTS").count).to eq(1) # an ecosystem that is no profile is taken as it is
      without_jobs { import_advisories(usn) }
      expect(HostContext.load([ host.id ]).sole).to be_evaluable
      expect(AdvisoryImport.covering("Ubuntu:26.04:LTS+pro").count).to eq(1) # a Pro profile reads Ubuntu:26.04:LTS's coverage
    end
  end

  describe "matching with the dpkg comparator" do
    it "orders Ubuntu's revisions as dpkg does: an ubuntu0.26.04.N update is newer than ubuntu0.N" do
      affected = ubuntu_host(packages: [ [ "tar", "1.35+dfsg-4ubuntu0.1", "tar" ] ])
      fixed = ubuntu_host(packages: [ [ "tar", "1.35+dfsg-4ubuntu0.26.04.1", "tar" ] ])
      debian = without_jobs { debian_host(packages: [ [ "tar", "1.35+dfsg-4", "tar" ] ]) }
      without_jobs { import_advisories(usn, osv_record(id: "DSA-2-1", package: "tar", fixed: "1.35+dfsg-4+deb13u1")) }
      match(affected, fixed, debian)
      expect(VulnerabilityFinding.with_details.order(:host_id).pluck(:host_id, :ecosystem, :installed_version, :fixed_version, :state)).to eq([
        [ affected.id, "Ubuntu:26.04:LTS", "1.35+dfsg-4ubuntu0.1", "1.35+dfsg-4ubuntu0.4", "open" ],
        [ debian.id, "Debian:13", "1.35+dfsg-4", "1.35+dfsg-4+deb13u1", "open" ] # each host only against its own release's data
      ])
      expect(evaluation(fixed)).to have_attributes(state: "evaluated", ecosystem: "Ubuntu:26.04:LTS")
    end
  end

  describe "the importer" do
    # #304's held rows are for the releases read only for backports, not for every ecosystem outside the fleet profile.
    it "keeps Ubuntu:Pro:26.04:LTS entries, and never holds them when a full archive drops them as it holds Debian:14's" do
      record = ->(*ecosystems) { osv_record(id: "USN-9006-1").merge("affected" => ecosystems.map { |e| osv_record(ecosystem: e, package: "vim")["affected"].first }) }
      without_jobs { import_advisories(record.call("Ubuntu:26.04:LTS", "Ubuntu:Pro:26.04:LTS"), full: true) }
      expect(AdvisoryPackage.order(:ecosystem).pluck(:ecosystem)).to eq(%w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS])
      dropped = record.call("Ubuntu:26.04:LTS").merge("modified" => "2026-10-21T08:00:00Z")
      result = without_jobs { import_advisories(dropped, full: true) }
      expect(AdvisoryPackage.pluck(:ecosystem)).to eq(%w[Ubuntu:26.04:LTS])
      expect(result.import.counts).not_to have_key("held_entries")
    end
  end

  # ADR 0036 section 3: a change in an ecosystem touches the evaluations of every profile that reads it.
  describe "what an advisory change touches" do
    it "re-matches Ubuntu:26.04:LTS for a Pro change, the Pro profiles for a standard one, and Debian as before" do
      touches = ->(changes) { VulnerabilityMatcher::Chunks.touches(changes).map { |profile, sources, backports| [ profile, sources, backports ] } }
      pro_profiles = %w[Ubuntu:26.04:LTS+pro Ubuntu:26.04:LTS+pro-infra Ubuntu:26.04:LTS+pro-apps]
      expect(touches.call("Ubuntu:Pro:26.04:LTS" => %w[vim])).to eq([ "Ubuntu:26.04:LTS", *pro_profiles ].map { |p| [ p, %w[vim], false ] })
      expect(touches.call("Ubuntu:26.04:LTS" => %w[tar])).to eq([ "Ubuntu:26.04:LTS", *pro_profiles ].map { |p| [ p, %w[tar], false ] })
      # Both feeds' ecosystems in one import: one entry per profile, with the sources of both.
      expect(touches.call("Ubuntu:26.04:LTS" => %w[tar], "Ubuntu:Pro:26.04:LTS" => %w[vim tar]).first).to eq([ "Ubuntu:26.04:LTS", %w[tar vim], false ])
      expect(touches.call("Debian:13" => %w[openssl], "Debian:14" => %w[linux], "Debian:15" => %w[linux]))
        .to eq([ [ "Debian:13", %w[openssl], false ], [ "Debian:13", %w[linux], true ] ])
      expect(touches.call("Ubuntu:24.04:LTS" => %w[tar], "Debian:13" => [])).to eq([]) # read by no profile, or no source
    end

    it "re-matches a signed-source change only in the profiles whose family has rows in the table" do
      expect(EvaluationRun::Advisories.matching_scope(%w[linux])).to eq("packages" => { "Debian:13" => %w[linux] }, "reason" => "matching")
      ubuntu_rows = { "linux-signed" => SignedSources::Rule.new(signed: "linux-signed", source: "linux", version: "binary", binaries: nil) }
      allow(SignedSources).to receive(:table).and_return(SignedSources.table.merge("Ubuntu" => ubuntu_rows))
      expect(EvaluationRun::Advisories.matching_scope(%w[linux])["packages"]).to eq("Debian:13" => %w[linux], "Ubuntu:26.04:LTS" => %w[linux])
      expect(SignedSources.reported(%w[linux], "Ubuntu:26.04:LTS+pro")).to eq(%w[linux linux-signed]) # by the profile's family
      expect(SignedSources.reported(%w[linux], "Debian:13")).to eq(%w[linux linux-signed-amd64 linux-signed-arm64])
    end

    it "moves a Ubuntu chunk's stamp past a Debian import, and keeps it behind a Pro import of one of its sources" do
      host = ubuntu_host
      without_jobs { import_advisories(usn) }
      match(host)
      stamped = -> { ChunkEvaluation.where(ecosystem: "Ubuntu:26.04:LTS").pluck(:advisory_import_id).uniq }
      first = stamped.call
      without_jobs { import_advisories(osv_record(id: "DSA-3-1", package: "tar")) }
      VulnerabilityMatcher::Chunks.restamp!(AdvisoryImport.newest_succeeded_id)
      expect(stamped.call).to eq([ AdvisoryImport.newest_succeeded_id ])
      expect(stamped.call).not_to eq(first)
      debian_stamp = stamped.call
      without_jobs { import_advisories(usn(id: "USN-9005-1", ecosystem: "Ubuntu:Pro:26.04:LTS", fixed: "1.35+dfsg-4ubuntu0.1+esm1")) }
      VulnerabilityMatcher::Chunks.restamp!(AdvisoryImport.newest_succeeded_id)
      expect(stamped.call).to eq(debian_stamp) # its Pro fix may have changed: matched again, never restamped
    end
  end

  # Test notes: a Debian-only fleet's results, counts and Data sources rows are identical before and after.
  describe "a Debian-only fleet", :signed_in, type: :request do
    DEBIAN_ONLY = {
      "Ecosystems::TABLE" => { [ "debian", "13" ] => "Debian:13" },
      "Ecosystems::PROFILES" => Ecosystems::PROFILES.slice("Debian:13"),
      "Ecosystems::MANAGERS" => Ecosystems::MANAGERS.slice("Debian:13", "Debian:14", "Debian:15"),
      "Ecosystems::NAMES" => Ecosystems::NAMES.slice("Debian:13", "Debian:14", "Debian:15")
    }.freeze

    # The page as text, without what differs on every request (the CSRF token, the request id).
    def body_of(path)
      get path
      expect(response).to have_http_status(:ok)
      Nokogiri::HTML(response.body).tap { |doc| doc.css("meta[name=csrf-token], input[name=authenticity_token]").each(&:remove) }.at_css("main").to_html
    end

    def snapshot
      { data_sources: body_of("/data-sources"), hosts: body_of("/"), compliance: body_of("/compliance"), risk: body_of("/risk"),
        tabs: @hosts.map { |host| body_of("/hosts/#{host.id}/vulnerabilities") },
        freshness: Advisories::Freshness.statuses(now:), sources: AdvisoryDataSources.new(now:).ecosystems.map(&:to_h),
        findings: VulnerabilityFinding.with_details.order(:id).pluck(:host_id, :ecosystem, :package, :state, :fixed_version),
        evaluations: HostVulnerabilityEvaluation.order(:host_id).pluck(:host_id, :state, :ecosystem, :reason) }
    end

    it "reads the same as with the tables before Ubuntu was added" do
      hosts = [ debian_host(packages: [ [ "openssl", "3.5.0-1", "openssl" ], [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ] ]),
                debian_host(packages: [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ] ]) ]
      import_advisories(osv_record(id: "DSA-4-1"), osv_record(id: "DSA-5-1", package: "linux", fixed: "6.12.57-1"), full: true)
      perform_enqueued_jobs
      perform_evaluation_jobs
      VulnerabilityMatcher.match!(hosts.map(&:id), now:)
      get "/" # shows the sign-in flash once
      @hosts = hosts
      with_ubuntu = snapshot
      DEBIAN_ONLY.each { |name, value| stub_const(name, value) }
      expect(Ecosystems.check!).to be(true)
      expect(snapshot).to eq(with_ubuntu)
      expect(with_ubuntu[:findings].size).to eq(2)
      expect(with_ubuntu[:freshness].map(&:ecosystem)).to eq([ "Debian:13" ])
    end
  end

  describe "advisory freshness" do
    it "lists Ubuntu once data was imported for it, as Debian's always, and goes stale like any" do
      expect(Advisories::Freshness.statuses(now:).map(&:ecosystem)).to eq([ "Debian:13" ]) # no Ubuntu feed until UB-OSV
      at = now - 1.hour
      AdvisoryImport.create!(origin: "file", source: "ubuntu.zip", full: false, state: "succeeded", ecosystems: [ "Ubuntu:26.04:LTS" ], started_at: at, finished_at: at)
      statuses = Advisories::Freshness.statuses(now:)
      expect(statuses.map { |s| [ s.ecosystem, s.updated_at, s.stale ] }).to eq([ [ "Debian:13", nil, true ], [ "Ubuntu:26.04:LTS", nil, true ] ]) # never a full import
      AdvisoryImport.create!(origin: "file", source: "ubuntu.zip", full: true, state: "succeeded", ecosystems: [ "Ubuntu:26.04:LTS" ], started_at: at, finished_at: at)
      ubuntu = Advisories::Freshness.statuses(now:).last
      expect([ ubuntu.updated_at, ubuntu.stale ]).to eq([ at, false ])
      expect(Advisories::Freshness.for_profile(Advisories::Freshness.statuses(now:), "Ubuntu:26.04:LTS+pro-infra")).to eq(ubuntu)
      expect(Advisories::Freshness.for_profile(Advisories::Freshness.statuses(now:), "Ubuntu:24.04:LTS")).to be_nil
      expect(Advisories::Freshness.statuses(now: now + Advisories.config.max_age + 2.hours).last.stale).to be(true)
    end
  end
end
