require "rails_helper"

# UB-MATCH (#383, FR-2.4, FR-S.7, NFR-3; ADR 0036 section 3 and Amendment 1, ADR 0028, ADR 0034): Ubuntu 26.04 LTS hosts
# are matched per chunk on the standard profile Ubuntu:26.04:LTS, their signed kernel images (source linux-signed) as
# linux, and a fix that only Ubuntu Pro publishes is kept beside the verdict (chunk_matches.pro_fixed_version and
# pro_pocket), never as the host's fix. The records are UB-SPIKE's (spec/fixtures/ubuntu/osv, Canonical's data under CC
# BY-SA 4.0; that directory's README), some changed in the spec where it says so; the kernel versions are pairs from the
# dpkg corpus's Ubuntu section (spec/fixtures/dpkg/compare-versions.tsv).
RSpec.describe "Matching Ubuntu 26.04 LTS hosts (UB-MATCH)" do # rubocop:disable RSpec/DescribeClass
  include ActiveJob::TestHelper

  def standard = "Ubuntu:26.04:LTS"
  def pro_ecosystem = "Ubuntu:Pro:26.04:LTS"
  def ubuntu_os = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }
  # The kernel the API examples' Ubuntu host runs (docs/api/examples/v1/packages.request/valid/ubuntu-26.04.json).
  def image = [ "linux-image-7.0.0-44-generic", "7.0.0-44.44", "linux-signed" ]
  def uc_image = [ "linux-image-uc-7.0.0-44-generic", "7.0.0-44.44", "linux-signed" ]
  def modules = [ "linux-modules-7.0.0-44-generic", "7.0.0-44.44", "linux" ]
  def newer_image = [ "linux-image-7.0.0-48-generic", "7.0.0-48.48", "linux-signed" ]

  def fixture(name) = JSON.parse(Rails.root.join("spec/fixtures/ubuntu/osv/#{name}.json").read)

  def without_jobs
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    yield
  end

  def ubuntu_host(packages, kernel: "7.0.0-44-generic")
    without_jobs do
      host = enrolled_host.first
      record_inventory(host, os: ubuntu_os, kernel_version: kernel)
      report_packages(host, packages)
      host
    end
  end

  def match(*hosts) = VulnerabilityMatcher.match!(hosts.map(&:id), now: Time.current)

  def findings(host) = VulnerabilityFinding.with_details.where(host:).order(:advisory_id, :package)

  def verdicts(ecosystem = standard)
    ChunkMatch.joins(:advisory).where(ecosystem:).order("advisories.advisory_id", :package)
              .pluck("advisories.advisory_id", :package, :source, :installed_version, :fixed_version, :pro_fixed_version, :pro_pocket)
  end

  # UBUNTU-CVE-2015-7837 names linux for 26.04 with no fix (spec/fixtures/ubuntu/osv). With fixed, its linux entry is
  # given that fix, as a released kernel CVE would have.
  def kernel_cve(fixed: nil, modified: nil)
    record = fixture("UBUNTU-CVE-2015-7837")
    record["modified"] = modified if modified
    return record unless fixed

    entry = record["affected"].find { |a| a.dig("package", "ecosystem") == standard && a.dig("package", "name") == "linux" }
    entry["ranges"] = [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" }, { "fixed" => fixed } ] } ]
    record
  end

  # USN-9386-1 names node-postcss only under Ubuntu:Pro:26.04:LTS, fixed in esm-apps: the shape of almost every Pro
  # entry for 26.04 (2,507 of 2,512 live ones in UB-SPIKE's archive had no standard entry for their source in the record;
  # review of #461). With with_standard, it also names it for Ubuntu:26.04:LTS with no fix, the rare shape of a Pro fix
  # beside a standard verdict (5 entries in that archive, and UB-SEED's simulated Pro-only records).
  def pro_only(with_standard: false, distro: "esm-apps/resolute", modified: nil, fixed: nil)
    record = fixture("USN-9386-1")
    record["modified"] = modified if modified
    pro = record["affected"].find { |a| a.dig("package", "ecosystem") == pro_ecosystem }
    pro["package"]["purl"] = pro["package"]["purl"].sub("distro=esm-apps/resolute", distro.to_s.empty? ? "" : "distro=#{distro}")
    pro["ranges"] = [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" }, { "fixed" => fixed } ] } ] if fixed
    return record unless with_standard

    record["affected"] << { "package" => { "ecosystem" => standard, "name" => "node-postcss", "purl" => "pkg:deb/ubuntu/node-postcss@8.5.8%2B~cs9.3.30-1?arch=source&distro=resolute" },
                            "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" } ] } ] }
    record
  end

  def pro_fix = "8.5.8+~cs9.3.30-1ubuntu0.1~esm1"
  def postcss = [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ]

  describe "an advisory for an installed version" do
    it "opens a finding on a Ubuntu host from USN-8477-1, and an upgrade to the fix resolves it" do
      host = ubuntu_host([ [ "tar", "1.35+dfsg-4", "tar" ] ])
      without_jobs { import_advisories(fixture("USN-8477-1")) }
      match(host)
      expect(findings(host).pluck(:ecosystem, :package, :installed_version, :fixed_version, :state)).to eq([ [ standard, "tar", "1.35+dfsg-4", "1.35+dfsg-4ubuntu0.1", "open" ] ])
      expect(findings(host).sole.fixable).to be(true)
      expect(verdicts).to eq([ [ "USN-8477-1", "tar", "tar", "1.35+dfsg-4", "1.35+dfsg-4ubuntu0.1", nil, nil ] ])
      expect(ChunkEvaluation.where(ecosystem: standard).count).to be_positive
      expect(ChunkEvaluation.where.not(ecosystem: standard)).to be_empty # matched for its own profile only

      without_jobs { report_packages(host, [ [ "tar", "1.35+dfsg-4ubuntu0.1", "tar" ] ]) }
      match(host)
      expect(VulnerabilityFinding.where(host:).pluck(:state, :resolution)).to eq([ %w[resolved fixed] ])
    end

    it "opens USN and UBUNTU-CVE records alike (ADR 0036 decided here 9) and none for a withdrawn record" do
      host = ubuntu_host([ [ "klibc-utils", "2.0.14-1", "klibc" ], [ "zsync", "0.6.2-9", "zsync" ], [ "ruby-nokogiri", "1.18.10+dfsg-3", "ruby-nokogiri" ] ])
      without_jobs { import_advisories(fixture("UBUNTU-CVE-2016-9843"), fixture("UBUNTU-CVE-2022-50999")) }
      match(host)
      expect(findings(host).pluck(:package, :fixed_version, :state)).to eq([ [ "klibc-utils", "2.0.14-1ubuntu2", "open" ], [ "zsync", nil, "open" ] ])
    end
  end

  describe "a fix only in Ubuntu Pro" do
    def imagemagick(version = "8:7.1.2.18+dfsg1-1") = [ "imagemagick-7.q16", version, "imagemagick" ]
    def imagemagick_fix = "8:7.1.2.18+dfsg1-1ubuntu0.1~esm6"

    # ADR 0036 Amendment 3 (owner, 2026-12-14): a Pro entry for a source the advisory does not name under
    # Ubuntu:26.04:LTS opens a finding on a standard host. UBUNTU-CVE-2026-106571 names imagemagick only under Pro.
    it "opens a finding from a Pro-only entry, with the Pro fix beside it and never as the fix: not fixable, not F1, not Fix available" do
      host = ubuntu_host([ imagemagick ])
      without_jobs { import_advisories(fixture("USN-8477-1"), fixture("UBUNTU-CVE-2026-106571")) } # USN-8477-1: the profile has data
      expect(AdvisoryPackage.where(ecosystem: pro_ecosystem).pluck(:package, :fixed_version, :pocket)).to eq([ [ "imagemagick", imagemagick_fix, "esm-apps" ] ])
      match(host)
      expect(verdicts).to eq([ [ "UBUNTU-CVE-2026-106571", "imagemagick-7.q16", "imagemagick", "8:7.1.2.18+dfsg1-1", nil, imagemagick_fix, "esm-apps" ] ])
      finding = findings(host).sole
      expect(finding).to have_attributes(state: "open", ecosystem: standard, source: "imagemagick", fixed_version: nil)
      expect(finding.fixable).to be(false)
      expect(finding.bucket_rule).not_to eq(VulnerabilityTriage::RULE_IDS.fetch("F1"))
      expect(finding.bucket).not_to eq(VulnerabilityTriage::BUCKETS.fetch("fix"))
      expect(HostComplianceSummary.find_by!(host_id: host.id)).to have_attributes(vuln_fix: 0)
    end

    it "never resolves it: the Pro version installed keeps the finding open, with the Pro note" do
      host = ubuntu_host([ imagemagick ])
      without_jobs { import_advisories(fixture("USN-8477-1"), fixture("UBUNTU-CVE-2026-106571")) }
      match(host)
      without_jobs { report_packages(host, [ imagemagick(imagemagick_fix) ]) }
      match(host)
      expect(findings(host).pluck(:installed_version, :fixed_version, :state)).to eq([ [ imagemagick_fix, nil, "open" ] ])
      expect(verdicts.find { |row| row[3] == imagemagick_fix }.last(2)).to eq([ imagemagick_fix, "esm-apps" ]) # the entry's own fix
      expect(VulnerabilityFinding.where(host:, state: "resolved")).to be_empty
    end

    # UBUNTU-CVE-2009-3560 names matanza, paraview and sitecopy under Ubuntu:26.04:LTS, and swish-e only under Pro, with
    # no fix: an ordinary unfixed finding, with no Pro note.
    it "opens an ordinary unfixed finding from a Pro-only entry with no fix, beside the record's standard ones" do
      host = ubuntu_host([ [ "swish-e", "2.4.7-7.1", "swish-e" ], [ "sitecopy", "1:0.16.6-16build1", "sitecopy" ] ])
      without_jobs { import_advisories(fixture("UBUNTU-CVE-2009-3560")) }
      match(host)
      expect(verdicts).to eq([ [ "UBUNTU-CVE-2009-3560", "sitecopy", "sitecopy", "1:0.16.6-16build1", nil, nil, nil ],
                               [ "UBUNTU-CVE-2009-3560", "swish-e", "swish-e", "2.4.7-7.1", nil, nil, nil ] ])
      expect(findings(host).pluck(:package, :fixed_version, :state)).to eq([ [ "sitecopy", nil, "open" ], [ "swish-e", nil, "open" ] ])
      without_jobs { report_packages(host, [ [ "swish-e", "2.4.7-7.1ubuntu0.1~esm1", "swish-e" ] ]) } # the Pro build: still no fix anywhere
      match(host)
      expect(findings(host).where(package: "swish-e").pluck(:state)).to eq([ "open" ])
    end

    it "keeps the Pro fix beside a standard verdict for the same source, the rare shape" do
      host = ubuntu_host([ postcss ])
      without_jobs { import_advisories(pro_only(with_standard: true)) }
      expect(AdvisoryPackage.order(:ecosystem).pluck(:ecosystem, :fixed_version, :pocket)).to eq([ [ standard, nil, nil ], [ pro_ecosystem, pro_fix, "esm-apps" ] ])
      match(host)
      expect(verdicts).to eq([ [ "USN-9386-1", "node-postcss", "node-postcss", "8.5.8+~cs9.3.30-1", nil, pro_fix, "esm-apps" ] ]) # one verdict, from the standard entry
      expect(findings(host).sole.fixable).to be(false)
    end

    it "opens nothing when the standard entry says the installed version is fixed, whatever the Pro entry says" do
      record = pro_only(with_standard: true)
      record["affected"].last["ranges"] = [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" }, { "fixed" => "8.5.8+~cs9.3.30-1" } ] } ]
      host = ubuntu_host([ postcss ])
      without_jobs { import_advisories(record) }
      match(host)
      expect(VulnerabilityFinding.where(host:)).to be_empty
    end

    it "keeps a pocket other than esm-infra and esm-apps as other, and an entry with no distro qualifier as none (A1)" do
      host = ubuntu_host([ postcss ])
      without_jobs { import_advisories(fixture("USN-8477-1"), pro_only(distro: "resolute")) }
      match(host)
      expect(verdicts.sole.last(2)).to eq([ pro_fix, "other" ])
      without_jobs { import_advisories(pro_only(distro: nil, modified: "2026-12-10T00:00:00Z")) }
      match(host)
      expect(verdicts.sole.last(2)).to eq([ pro_fix, nil ])
      expect(findings(host).sole.fixable).to be(false)
    end

    it "leaves a Pro-only entry it cannot compare not evaluated, and a withdrawn one out" do
      host = ubuntu_host([ [ "node-postcss", "not a version!", "node-postcss", "all" ] ])
      withdrawn = pro_only.merge("id" => "USN-9386-2", "withdrawn" => "2026-12-09T00:00:00Z")
      without_jobs { import_advisories(fixture("USN-8477-1"), pro_only, withdrawn) }
      match(host)
      expect(VulnerabilityFinding.where(host:)).to be_empty
      expect(ChunkEvaluation.where(ecosystem: standard).sole.not_evaluated.map { |e| e.values_at("advisory", "reason") })
        .to eq([ [ "USN-9386-1", "Ubuntu:Pro:26.04:LTS: installed version not a version! is not valid: #{PackageVersions.for('dpkg').parse('not a version!').reason}" ] ])
    end

    it "re-matches the standard profile's chunks when only the Pro data changes, so the stamp never hides a stale Pro fix" do
      host = ubuntu_host([ postcss ])
      without_jobs { import_advisories(fixture("USN-8477-1"), pro_only) }
      match(host)
      version = ChunkEvaluation.where(ecosystem: standard).pick(:verdicts_version)
      newer = "8.5.8+~cs9.3.30-1ubuntu0.1~esm2"
      perform_enqueued_jobs { import_advisories(pro_only(fixed: newer, modified: "2026-12-10T00:00:00Z")) }
      perform_evaluation_jobs
      run = EvaluationRun.where(kind: "advisories").order(:id).last
      expect(run).to have_attributes(state: "finished", host_count: 1) # the changed column moved the chunk's number: its host is in the run
      expect(run.scope["packages"]).to eq(pro_ecosystem => [ "node-postcss" ])
      expect(verdicts.sole.last(2)).to eq([ newer, "esm-apps" ])
      expect(ChunkEvaluation.where(ecosystem: standard).pick(:verdicts_version)).to be > version
    end

    it "is not read for Debian: a Debian profile reads no Pro ecosystem, and its verdicts keep no Pro fix" do
      expect(Ecosystems.pro_fix_ecosystems("Debian:13")).to eq([])
      expect(Ecosystems.pro_fix_ecosystems(standard)).to eq([ pro_ecosystem ])
      expect(Ecosystems.pro_fix_ecosystems("Ubuntu:26.04:LTS+pro")).to eq([ pro_ecosystem ]) # until UB-PRO makes it decide
      expect(Ecosystems.pocketed?(pro_ecosystem)).to be(true)
      expect(Ecosystems.pocketed?(standard)).to be(false)
      expect(Ecosystems.pocketed?("Debian:13")).to be(false)
      expect(Ecosystems.pro_release(pro_ecosystem)).to eq("resolute")
    end
  end

  describe "the pocket of a Pro entry" do
    def entry(purl) = { "package" => { "purl" => purl } }

    it "reads esm-infra and esm-apps from the purl's distro qualifier, any other value as other, and none without one" do
      pocket = ->(*purls) { Advisories::Record.pocket_of(purls.map { |purl| entry(purl) }, "resolute") }
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source&distro=esm-apps/resolute")).to eq("esm-apps")
      expect(pocket.call("pkg:deb/ubuntu/a@1?distro=esm-infra/resolute&arch=source")).to eq("esm-infra")
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source&distro=esm-apps%2Fresolute")).to eq("esm-apps") # percent-encoded
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source&distro=resolute")).to eq("other") # the Livepatch entries'
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source&distro=fips-updates/resolute")).to eq("other")
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source&distro=esm-apps/resolute/x")).to eq("other")
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source&distro=esm-apps/")).to eq("other")
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source&distro=esm-apps/noble")).to eq("other") # another release's pocket (review of #461, N2)
      expect(Advisories::Record.pocket_of([ entry("pkg:deb/ubuntu/a@1?distro=esm-apps/resolute") ], nil)).to eq("other") # no release known
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source&distro=esm-apps%ZZ")).to eq("other") # not decodable
      expect(pocket.call("pkg:deb/ubuntu/a@1?arch=source")).to be_nil
      expect(pocket.call("pkg:deb/ubuntu/a@1#distro=esm-apps/resolute")).to be_nil # a subpath, not a qualifier
      expect(pocket.call(nil)).to be_nil
      expect(pocket.call("x" * 3000)).to be_nil
      # Entries for one source that disagree, or where only some name a pocket: other, never a fix (A1).
      expect(pocket.call("pkg:deb/ubuntu/a@1?distro=esm-apps/resolute", "pkg:deb/ubuntu/a@1?distro=esm-infra/resolute")).to eq("other")
      expect(pocket.call("pkg:deb/ubuntu/a@1?distro=esm-apps/resolute", "pkg:deb/ubuntu/a@1")).to eq("other")
      expect(pocket.call("pkg:deb/ubuntu/a@1?distro=esm-apps/resolute", "pkg:deb/ubuntu/a@2?distro=esm-apps/resolute")).to eq("esm-apps")
    end

    it "is kept only for an ecosystem read for Pro fixes" do
      without_jobs { import_advisories(fixture("USN-8477-1"), pro_only) }
      expect(AdvisoryPackage.joins(:advisory).order("advisories.advisory_id", :ecosystem).pluck("advisories.advisory_id", :ecosystem, :pocket))
        .to eq([ [ "USN-8477-1", standard, nil ], [ "USN-9386-1", pro_ecosystem, "esm-apps" ] ])
    end

    # Pro rows stored before advisory_packages.pocket existed read NULL; the next import of an unchanged record writes it
    # again, once, and counts its Pro source as changed, so the chunks holding it are matched again with the pocket.
    it "refills a stored record whose Pro pockets differ, once, and re-matches its Pro source" do
      without_jobs { import_advisories(pro_only) }
      AdvisoryPackage.where(ecosystem: pro_ecosystem).update_all(pocket: nil)
      result = without_jobs { import_advisories(pro_only) }
      expect(result.import.counts).to include("updated" => 1, "unchanged" => 0)
      expect(result.changed_packages).to eq(pro_ecosystem => [ "node-postcss" ])
      expect(AdvisoryPackage.where(ecosystem: pro_ecosystem).pluck(:pocket)).to eq([ "esm-apps" ])
      again = without_jobs { import_advisories(pro_only) }
      expect(again.import.counts).to include("updated" => 0, "unchanged" => 1)
      expect(again.changed_packages).to eq({})
    end
  end

  describe "signed kernel images" do
    it "matches linux-signed's images as linux, at the kernel's own version, beside the modules" do
      host = ubuntu_host([ image, uc_image, modules ])
      without_jobs { import_advisories(kernel_cve) }
      match(host)
      expect(findings(host).pluck(:package, :source, :installed_version, :fixed_version))
        .to eq([ [ "linux-image-7.0.0-44-generic", "linux", "7.0.0-44.44", nil ], [ "linux-image-uc-7.0.0-44-generic", "linux", "7.0.0-44.44", nil ],
                 [ "linux-modules-7.0.0-44-generic", "linux", "7.0.0-44.44", nil ] ])
    end

    it "resolves the image's finding once the fix's image is the one installed (7.0.0-44.44 < 7.0.0-48.48 in dpkg order)" do
      host = ubuntu_host([ image ])
      without_jobs { import_advisories(kernel_cve(fixed: "7.0.0-48.48")) }
      match(host)
      expect(findings(host).pluck(:package, :fixed_version, :state)).to eq([ [ "linux-image-7.0.0-44-generic", "7.0.0-48.48", "open" ] ])
      without_jobs { report_packages(host, [ newer_image ]) }
      match(host)
      expect(VulnerabilityFinding.where(host:).pluck(:package, :state, :resolution)).to eq([ [ "linux-image-7.0.0-44-generic", "resolved", "removed" ] ])
      expect(VulnerabilityFinding.where(host:, package: newer_image.first)).to be_empty # the new image is fixed
    end

    it "gives the image no finding without Ubuntu's row, which is what the row adds" do
      allow(SignedSources).to receive(:table).and_return(SignedSources.table.slice("Debian"))
      host = ubuntu_host([ image, modules ])
      without_jobs { import_advisories(kernel_cve) }
      match(host)
      expect(findings(host).pluck(:package)).to eq([ "linux-modules-7.0.0-44-generic" ])
    end
  end

  # ADR 0034 item 3 and ADR 0036 section 3: the bound comes from one sequence for every import, and a run takes the hosts
  # on sets holding any chunk numbered above it, whatever its profile. So a Ubuntu import re-matches no Debian chunk,
  # and a Debian host is in its run only when its own chunks were re-matched after the bound.
  describe "a Ubuntu import's run in a mixed fleet" do
    let(:debian_kernel) { [ [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ], [ "linux-libc-dev", "6.12.48-1", "linux" ] ] }

    let!(:hosts) do
      perform_enqueued_jobs do
        import_advisories(osv_record(id: "DEBIAN-CVE-2026-91001", package: "linux", fixed: "6.12.88-1"), kernel_cve(fixed: "7.0.0-48.48"))
        { debian: debian_host(packages: debian_kernel),
          quiet: debian_host(packages: [ [ "openssl", "3.5.0-1", "openssl" ] ]),
          ubuntu: ubuntu_host([ image, modules ]) }.tap { |all| match(*all.values) }
      end
    end

    before { clear_enqueued_jobs }

    def matched_hosts
      seen = []
      allow(VulnerabilityMatcher).to receive(:match!).and_wrap_original { |original, ids, **options| seen.concat(ids) && original.call(ids, **options) }
      seen
    end

    def debian_chunks = ChunkEvaluation.where(ecosystem: "Debian:13").order(:package_chunk_id).pluck(:package_chunk_id, :verdicts_version, :evaluated_at)

    it "re-matches no Debian chunk, and only the Ubuntu host, for a changed Ubuntu kernel advisory" do
      before = debian_chunks
      ensured = []
      allow(VulnerabilityMatcher::Chunks).to receive(:ensure!).and_wrap_original { |original, ids, ecosystem, **options| ensured << ecosystem && original.call(ids, ecosystem, **options) }
      seen = matched_hosts
      import_advisories(kernel_cve(fixed: "7.0.0-46.46", modified: "2026-12-10T00:00:00Z"))
      run = EvaluationRun.where(kind: "advisories").order(:id).last
      perform_evaluation_jobs
      expect(run.reload).to have_attributes(state: "finished", host_count: 1, scope: include("changed_after" => be_a(Integer)))
      expect(run.scope["packages"].keys).to eq([ standard ]) # the record's kernel sources, all under Ubuntu:26.04:LTS
      expect(seen).to eq([ hosts[:ubuntu].id ])
      expect(ensured.uniq).to eq([ standard ])
      expect(debian_chunks).to eq(before) # not one Debian chunk matched again: same numbers, same evaluation times
      expect(findings(hosts[:ubuntu]).pluck(:fixed_version).uniq).to eq([ "7.0.0-46.46" ])
    end

    it "takes a Debian host whose own report re-matched its chunks after the bound, which is harmless" do
      seen = matched_hosts
      before = VulnerabilityFinding.where(host: hosts[:debian]).pluck(:advisory_id, :package, :state)
      import_advisories(kernel_cve(fixed: "7.0.0-46.46", modified: "2026-12-10T00:00:00Z"))
      run = EvaluationRun.where(kind: "advisories").order(:id).last
      # Before the run executes, the Debian host reports a new package: its new chunk is matched, numbered above the bound.
      without_jobs { report_packages(hosts[:debian], debian_kernel + [ [ "curl", "8.14.1-1", "curl" ] ]) }
      VulnerabilityMatcher.match!([ hosts[:debian].id ])
      seen.clear
      perform_evaluation_jobs
      expect(run.reload).to have_attributes(state: "finished", host_count: 2)
      expect(seen).to contain_exactly(hosts[:ubuntu].id, hosts[:debian].id)
      expect(seen).not_to include(hosts[:quiet].id)
      expect(VulnerabilityFinding.where(host: hosts[:debian]).pluck(:advisory_id, :package, :state)).to match_array(before) # nothing moved
    end

    it "re-matches no Ubuntu chunk for a Debian import either" do
      ubuntu_chunks = -> { ChunkEvaluation.where(ecosystem: standard).pluck(:package_chunk_id, :verdicts_version, :evaluated_at) }
      before = ubuntu_chunks.call
      seen = matched_hosts
      import_advisories(osv_record(id: "DEBIAN-CVE-2026-91001", package: "linux", fixed: "6.12.80-1", modified: "2026-12-10T00:00:00Z"))
      perform_evaluation_jobs
      expect(seen).to eq([ hosts[:debian].id ])
      expect(ubuntu_chunks.call).to eq(before)
    end
  end

  # From the review of #420 (UB-KERNEL's note, done here because this issue adds Ubuntu's linux-signed row): a re-match
  # is scoped to the profiles whose family maps its sources. Imports are per feed, so an import supersedes a re-match of
  # its own family's profile only; one spanning both families is superseded only by a later re-match.
  describe "superseding a failed re-match" do
    let!(:hosts) do
      perform_enqueued_jobs do
        import_advisories(osv_record(id: "DEBIAN-CVE-2026-91001", package: "linux", fixed: "6.12.88-1"), kernel_cve(fixed: "7.0.0-48.48"))
        { debian: debian_host(packages: [ [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ] ]), ubuntu: ubuntu_host([ image ]) }.tap { |all| match(*all.values) }
      end
    end

    before { clear_enqueued_jobs }

    def failed(scope) = EvaluationRun.create!(kind: "advisories", scope:, state: "failed", finished_at: Time.current)

    def debian_import = import_advisories(osv_record(id: "DEBIAN-CVE-2026-91001", package: "linux", fixed: "6.12.80-1", modified: "2026-12-10T00:00:00Z"))

    def ubuntu_import = import_advisories(kernel_cve(fixed: "7.0.0-46.46", modified: "2026-12-10T00:00:00Z"))

    it "scopes linux to both families, shim to Debian's, and a source no row maps to every profile" do
      scope = ->(sources, **options) { EvaluationRun::Advisories.matching_scope(sources, **options)&.fetch("packages") }
      expect(scope.call(%w[linux])).to eq("Debian:13" => %w[linux], standard => %w[linux])
      expect(scope.call(%w[shim])).to eq("Debian:13" => %w[shim])
      expect(scope.call(%w[shim linux openssl])).to eq("Debian:13" => %w[linux openssl shim], standard => %w[linux openssl])
      expect(scope.call(%w[gone-signed-source])).to eq("Debian:13" => %w[gone-signed-source], standard => %w[gone-signed-source]) # a row just removed
      expect(scope.call(%w[shim], profile: standard)).to eq(standard => %w[shim])
      expect(scope.call([])).to be_nil
      expect { scope.call(%w[linux], profile: "Ubuntu:26.04:LTS+pro") }.to raise_error(ArgumentError, /not a profile of the fleet/)
    end

    it "supersedes a Debian-only re-match by a Debian import, never by a Ubuntu one" do
      run = failed(EvaluationRun::Advisories.matching_scope(%w[linux], profile: "Debian:13"))
      ubuntu_import
      perform_evaluation_jobs
      expect(run.reload.state).to eq("failed")
      debian_import
      perform_evaluation_jobs
      expect(run.reload.state).to eq("superseded")
    end

    it "supersedes a Ubuntu-only re-match by a Ubuntu import, never by a Debian one" do
      run = failed(EvaluationRun::Advisories.matching_scope(%w[linux], profile: standard))
      debian_import
      perform_evaluation_jobs
      expect(run.reload.state).to eq("failed")
      ubuntu_import
      perform_evaluation_jobs
      expect(run.reload.state).to eq("superseded")
    end

    it "supersedes a re-match spanning both families by no import, only by a later re-match covering it" do
      run = failed(EvaluationRun::Advisories.matching_scope(%w[linux]))
      expect(run.scope["packages"].keys).to eq([ "Debian:13", standard ])
      debian_import
      ubuntu_import
      perform_evaluation_jobs
      expect(run.reload.state).to eq("failed")
      expect(EvaluationRun.shown_for_advisories).to eq(run)
      later = EvaluationRun.start!("advisories", EvaluationRun::Advisories.matching_scope(%w[linux]))
      perform_evaluation_jobs
      expect(run.reload).to have_attributes(state: "superseded", superseded_by_id: later.id)
      expect(later.reload).to have_attributes(state: "finished", host_count: 2)
      expect(EvaluationRun.shown_for_advisories).to be_nil
    end
  end

  # Test notes: a mixed fleet's Debian findings are identical to a Debian-only fleet's. The same Debian hosts and data,
  # matched in a rolled-back savepoint once alone and once beside Ubuntu hosts and Ubuntu data.
  describe "a mixed fleet's Debian findings" do
    def debian_scenario(with_ubuntu:)
      result = nil
      ApplicationRecord.transaction(requires_new: true) do
        hosts = [ debian_host(name: "Debian A", packages: [ [ "openssl", "3.5.0-1", "openssl" ], [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ],
                                                            [ "linux-libc-dev", "6.12.48-1", "linux" ], [ "tar", "1.35+dfsg-4", "tar" ] ]),
                  debian_host(name: "Debian B", packages: [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ], [ "tar", "1.35+dfsg-4", "tar" ] ]) ]
        records = [ osv_record(id: "DSA-4-1"), osv_record(id: "DSA-5-1", package: "linux", fixed: "6.12.57-1"), osv_record(id: "DSA-6-1", package: "tar", fixed: "1.35+dfsg-4+deb13u1") ]
        if with_ubuntu
          hosts << ubuntu_host([ image, [ "tar", "1.35+dfsg-4", "tar" ], postcss ])
          records += [ fixture("USN-8477-1"), kernel_cve(fixed: "7.0.0-48.48"), pro_only ]
        end
        without_jobs { import_advisories(*records) }
        match(*hosts)
        names = Host.pluck(:id, :name).to_h
        result = { findings: VulnerabilityFinding.with_details.where(ecosystem: "Debian:13").map { |f| [ names[f.host_id], f.advisory.advisory_id, f.package, f.source, f.installed_version, f.fixed_version, f.state, f.bucket_rule ] }.sort,
                   verdicts: verdicts("Debian:13").sort, evaluations: HostVulnerabilityEvaluation.where(ecosystem: "Debian:13").map { |e| [ names[e.host_id], e.state, e.reason ] }.sort }
        raise ActiveRecord::Rollback
      end
      result
    end

    it "is the same as a Debian-only fleet's" do
      alone = debian_scenario(with_ubuntu: false)
      mixed = debian_scenario(with_ubuntu: true)
      expect(alone[:findings].size).to eq(5)
      expect(alone[:verdicts].map { |row| row.last(2) }.uniq).to eq([ [ nil, nil ] ]) # no Pro fix on a Debian verdict
      expect(mixed).to eq(alone)
    end
  end
end
