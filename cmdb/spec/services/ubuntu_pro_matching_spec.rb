require "rails_helper"

# Hosts with Ubuntu Pro evidence, matched on a Pro profile (UB-PRO #389, UB-S18; FR-2.4, FR-2.6, FR-S.7; ADR 0036 section 3,
# Amendments 1 and 3): a Pro fix is the host's fix only from an ESM pocket it has enabled, installing it resolves the
# finding only there, and a change of evidence moves the host. The advisories are UB-SPIKE's (spec/fixtures/ubuntu/osv)
# unless a name says otherwise; the Pro facts are synthetic (spec/support/ubuntu_pro.rb).
RSpec.describe "Matching hosts with Ubuntu Pro (UB-PRO)" do # rubocop:disable RSpec/DescribeClass
  include ActiveJob::TestHelper

  before do
    with_pro_facts
    allow(CisEvaluationJob).to receive(:perform_later)
  end

  def standard = "Ubuntu:26.04:LTS"
  def pro_data = "Ubuntu:Pro:26.04:LTS"
  def both = %w[esm-apps esm-infra]
  def postcss = [ "node-postcss", "8.5.8+~cs9.3.30-1", "node-postcss", "all" ]
  def postcss_esm = [ "node-postcss", "8.5.8+~cs9.3.30-1ubuntu0.1~esm1", "node-postcss", "all" ]
  def pro_fix = "8.5.8+~cs9.3.30-1ubuntu0.1~esm1"

  def ubuntu_host(packages, services: nil, expires: nil)
    enrolled_host.first.tap do |host|
      record_inventory(host, os: UbuntuProHelpers::UBUNTU_OS, kernel_version: "7.0.0-44-generic")
      report_packages(host, packages)
      services ? report_pro(host, services:, expires:) : report_pro(host, attached: false, services: [])
      clear_enqueued_jobs
    end
  end

  def match(*hosts) = VulnerabilityMatcher.match!(hosts.map(&:id))
  # Runs the matches the last report queued, and only those.
  def run_queued = perform_enqueued_jobs(only: ProProfileMoveJob)
  def moves = enqueued_jobs.select { |j| j["job_class"] == "ProProfileMoveJob" }
  def profile(host) = HostVulnerabilityEvaluation.find_by!(host_id: host.id).ecosystem
  def pro_fix_count(host) = HostComplianceSummary.find_by!(host_id: host.id).pro_fix_count

  # [advisory, state, rule, fixed version, profile it was matched on, pro_fix] of a host's findings.
  def findings(host)
    VulnerabilityFinding.joins(:advisory).where(host:).order("advisories.advisory_id", :package)
                        .pluck("advisories.advisory_id", :state, :bucket_rule, :last_fixed_version, :last_ecosystem, :pro_fix)
                        .map { |id, state, rule, *rest| [ id, state, VulnerabilityTriage.rule_for(rule), *rest ] }
  end

  # A record in the archive's shape. entries: [source, the ecosystem's pocket (nil: no distro qualifier), fixed or nil, Pro?].
  def record(id, *entries, modified: "2026-12-01T00:00:00Z")
    affected = entries.map do |source, distro, fixed, pro|
      { "package" => { "ecosystem" => pro ? pro_data : standard, "name" => source, "purl" => "pkg:deb/ubuntu/#{source}@1?arch=source#{"&distro=#{distro}" if distro}" },
        "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" }, ({ "fixed" => fixed } if fixed) ].compact } ] }
    end
    { "schema_version" => "1.7.0", "id" => id, "modified" => modified, "published" => "2026-11-01T00:00:00Z", "upstream" => [ id.delete_prefix("UBUNTU-") ],
      "summary" => "A flaw", "affected" => affected }
  end

  describe "a change of evidence" do
    before { import_advisories(ubuntu_fixture("USN-9386-1"), ubuntu_fixture("USN-8477-1"), ubuntu_fixture("UBUNTU-CVE-2009-3560")) }

    let(:packages) { [ postcss, [ "tar", "1.35+dfsg-4", "tar" ], [ "swish-e", "2.4.7-6.2build3", "swish-e" ] ] }

    it "attach: the Pro fix becomes F1, the count drops, and nothing else moves; detach: back as it was" do
      host = ubuntu_host(packages)
      plain = ubuntu_host(packages)
      match(host, plain)
      before = [ [ "UBUNTU-CVE-2009-3560", "open", "L5", nil, standard, false ], [ "USN-8477-1", "open", "F1", "1.35+dfsg-4ubuntu0.1", standard, false ],
                 [ "USN-9386-1", "open", "N3", nil, standard, true ] ]
      expect(findings(host).map { |f| f.values_at(0, 1, 3, 4, 5) }).to eq(before.map { |f| f.values_at(0, 1, 3, 4, 5) })
      started = findings(host)
      expect(started.last[2]).to eq("N3")
      expect(pro_fix_count(host)).to eq(1)

      report_pro(host)
      run_queued
      expect(profile(host)).to eq("#{standard}+pro")
      expect(findings(host)).to eq([ [ *started[0].first(4), "#{standard}+pro", false ], [ *started[1].first(4), "#{standard}+pro", false ],
                                     [ "USN-9386-1", "open", "F1", pro_fix, "#{standard}+pro", false ] ])
      expect(pro_fix_count(host)).to eq(0)

      report_pro(host, attached: false, services: [])
      run_queued
      expect(profile(host)).to eq(standard)
      expect(findings(host)).to eq(started)
      expect(pro_fix_count(host)).to eq(1)
      expect(findings(plain)).to eq(started) # a host without evidence never moved
      expect(ChunkEvaluation.distinct.pluck(:ecosystem)).to contain_exactly(standard, "#{standard}+pro")
    end

    it "queues a match only when a report changes the profile, and once per change" do
      host = ubuntu_host(packages)
      report_pro(host) # not matched yet: its package report's job reads the evidence
      expect(moves.size).to eq(0)
      match(host)
      report_pro(host)
      report_pro(host, services: both + %w[livepatch])
      expect(moves.size).to eq(0)
      report_pro(host, services: %w[esm-infra])
      expect(moves.map { |j| j.values_at("queue_name", "priority") }).to eq([ [ "evaluation", ProProfileMoveJob::CHANGED_PRIORITY ] ])

      debian = debian_host
      vulns_evaluated!(debian)
      clear_enqueued_jobs
      report_pro(debian)
      expect(moves.size).to eq(0)
    end

    it "moves every active finding to each profile and back, those that could not be compared included" do
      import_advisories(record("UBUNTU-CVE-2026-95002", [ "odd", "resolute", nil ]), record("UBUNTU-CVE-2026-95003", [ "odd", "resolute", nil ]))
      host = ubuntu_host([ *packages, [ "odd", "1.0-1", "odd" ] ])
      match(host)
      # A range no version can be compared with: its finding is left as it was, on whatever profile the host is.
      AdvisoryPackage.where(package: "odd", advisory_id: Advisory.find_by!(advisory_id: "UBUNTU-CVE-2026-95002").id)
                     .update_all(ranges: [ [ { "introduced" => "0" }, { "fixed" => "not a version" } ] ])
      { both => "+pro", %w[esm-infra] => "+pro-infra", %w[esm-apps] => "+pro-apps", [] => "" }.each do |services, suffix|
        report_pro(host, services:)
        run_queued
        expect(findings(host).size).to eq(5)
        expect(findings(host).map { |f| f[4] }.uniq).to eq([ "#{standard}#{suffix}" ]), suffix
        expect(HostVulnerabilityEvaluation.find_by!(host_id: host.id).not_evaluated_count).to eq(suffix.empty? ? 0 : 1)
      end
    end

    it "writes the moved profile in one statement, and none for a host that did not move" do
      host = ubuntu_host(packages)
      match(host)
      updates = lambda do |&work|
        seen = []
        watch = ->(*, payload) { seen << payload[:sql] if payload[:sql].start_with?('UPDATE "vulnerability_findings"') }
        ActiveSupport::Notifications.subscribed(watch, "sql.active_record", &work)
        seen.size
      end
      expect(updates.call { match(host) }).to eq(0)
      report_pro(host)
      expect(updates.call { match(host) }).to eq(1)
      expect(updates.call { match(host) }).to eq(0)
    end

    it "attach with the Pro fix installed resolves the finding as fixed, with no work done; detach reopens it" do
      host = ubuntu_host([ postcss_esm ])
      match(host)
      expect(findings(host)).to eq([ [ "USN-9386-1", "open", "N3", nil, standard, true ] ]) # not credited without evidence

      report_pro(host)
      run_queued
      expect(VulnerabilityFinding.sole).to have_attributes(state: "resolved", resolution: "fixed", last_source: "node-postcss", last_installed_version: pro_fix, pro_fix: false)
      expect(VulnerabilityWorkEvent.count).to eq(0)

      report_pro(host, services: %w[esm-infra])
      run_queued
      expect(findings(host)).to eq([ [ "USN-9386-1", "reopened", "N3", nil, "#{standard}+pro-infra", true ] ])
      expect(pro_fix_count(host)).to eq(1)
    end

    it "installing the Pro fix on a Pro host resolves the finding and is an upgrade done" do
      host = ubuntu_host([ postcss ], services: both)
      match(host)
      report_packages(host, [ postcss_esm ])
      match(host)
      expect(VulnerabilityFinding.sole).to have_attributes(state: "resolved", resolution: "fixed", last_fixed_version: pro_fix)
      expect(VulnerabilityWorkEvent.pluck(:kind, :subject, :findings_cleared)).to eq([ [ "upgrade", "node-postcss", 1 ] ])
    end

    it "credits an upgrade that arrives together with a detach to the profile it was done on" do
      host = ubuntu_host([ [ "tar", "1.35+dfsg-4", "tar" ] ], services: both)
      match(host)
      report_pro(host, attached: false, services: [])
      report_packages(host, [ [ "tar", "1.35+dfsg-4ubuntu0.1", "tar" ] ])
      match(host)
      expect(VulnerabilityFinding.sole).to have_attributes(state: "resolved", resolution: "fixed")
      expect(VulnerabilityWorkEvent.pluck(:kind, :subject, :findings_cleared)).to eq([ [ "upgrade", "tar", 1 ] ])
    end

    it "an expired contract moves the host at its next report, whose facts did not change" do
      host = ubuntu_host([ postcss ], services: both, expires: "2027-01-31")
      match(host)
      expect(profile(host)).to eq("#{standard}+pro")
      snapshots = ConfigSnapshot.count
      travel_to Time.utc(2027, 1, 30, 23) do
        report_pro(host, expires: "2027-01-31")
        expect(moves.size).to eq(0)
      end
      travel_to Time.utc(2027, 1, 31, 5) do
        report_pro(host, expires: "2027-01-31")
        expect(moves.sole["priority"]).to eq(ProProfileMoveJob::LAPSED_PRIORITY)
        run_queued
      end
      expect(ConfigSnapshot.count).to eq(snapshots)
      expect(profile(host)).to eq(standard)
      expect(findings(host)).to eq([ [ "USN-9386-1", "open", "N3", nil, standard, true ] ])
    end

    it "does nothing in a queued move whose host was matched meanwhile" do
      host = ubuntu_host([ postcss ])
      match(host)
      report_pro(host)
      match(host)
      allow(VulnerabilityMatcher).to receive(:match!).and_call_original
      run_queued
      expect(VulnerabilityMatcher).not_to have_received(:match!)
    end

    it "re-triages a host whose move is still queued on the profile its findings are from" do
      host = ubuntu_host([ postcss ])
      match(host, ubuntu_host([ postcss ], services: both)) # so the new profile has verdicts for the same packages
      before = findings(host)
      report_pro(host)
      retriage = -> { VulnerabilityMatcher.retriage!([ host.id ], advisory_ids: Advisory.pluck(:id)) }
      retriage.call
      expect(findings(host)).to eq(before) # N3 and flagged, never F1 with no fix
      KevEntry.create!(cve_id: "CVE-2023-44270", date_added: Date.current)
      VulnerabilityTriage::Base.refresh!(ChunkEvaluation.pluck(:package_chunk_id))
      retriage.call
      expect(findings(host)).to eq([ [ "USN-9386-1", "open", "N1", nil, standard, true ] ]) # and no signal waits for the move
    end

    it "keeps a host that cannot be matched now on the profile its findings are from, so they are still re-triaged" do
      host = ubuntu_host([ postcss ])
      match(host)
      report_packages(host, [], manager: "unreadable", unsupported_reason: "locked")
      match(host)
      report_pro(host)
      match(host)
      expect(HostVulnerabilityEvaluation.find_by!(host_id: host.id)).to have_attributes(state: "not_evaluated", ecosystem: standard)
      KevEntry.create!(cve_id: "CVE-2023-44270", date_added: Date.current)
      VulnerabilityTriage::Base.refresh!(ChunkEvaluation.pluck(:package_chunk_id))
      VulnerabilityMatcher.retriage!([ host.id ], advisory_ids: Advisory.pluck(:id))
      expect(findings(host).map { |f| f[2] }).to eq([ "N1" ])

      report_packages(host, [ postcss ])
      match(host)
      expect(findings(host)).to eq([ [ "USN-9386-1", "open", "F1", pro_fix, "#{standard}+pro", false ] ])
    end

    it "a host that leaves the fleet profile keeps no Pro profile" do
      host = ubuntu_host([ postcss ], services: both)
      match(host)
      record_inventory(host, os: UbuntuProHelpers::UBUNTU_OS.merge("version_id" => "26.10"))
      match(host)
      expect(HostVulnerabilityEvaluation.find_by!(host_id: host.id)).to have_attributes(state: "not_evaluated", reason: "unmapped_distribution", ecosystem: nil)
      expect(findings(host).map { |f| f[4] }).to eq([ "#{standard}+pro" ])
    end
  end

  describe "which entry decides" do
    before { import_advisories(ubuntu_fixture("USN-8477-1")) } # so that the standard archive has data here

    def rule_and_fix(host) = findings(host).to_h { |id, state, rule, fixed, _, pro_only| [ id, [ state, rule, fixed, pro_only ] ] }

    it "takes a Pro fix only from an enabled ESM service's pocket" do
      import_advisories(record("UBUNTU-CVE-2026-95010", [ "apps", "esm-apps/resolute", "1.0-1ubuntu0.1~esm1", true ]),
                        record("UBUNTU-CVE-2026-95011", [ "infra", "esm-infra/resolute", "1.0-1ubuntu0.1~esm1", true ]),
                        record("UBUNTU-CVE-2026-95012", [ "live", "resolute", "1.0-1ubuntu0.1", true ]),
                        record("UBUNTU-CVE-2026-95013", [ "bare", nil, "1.0-1ubuntu0.1", true ]))
      packages = %w[apps infra live bare].map { |name| [ name, "1.0-1", name ] }
      fix = [ "open", "F1", "1.0-1ubuntu0.1~esm1", false ]
      none = [ "open", "N3", nil, true ]
      { both => [ fix, fix, none, none ], %w[esm-apps] => [ fix, none, none, none ], %w[esm-infra] => [ none, fix, none, none ], [] => [ none ] * 4, nil => [ none ] * 4 }.each do |services, expected|
        host = ubuntu_host(packages, services:)
        match(host)
        expect(rule_and_fix(host).values).to eq(expected), services.inspect
        expect(pro_fix_count(host)).to eq(expected.count(none))
      end
    end

    it "installing a fix of a pocket the host has no service for resolves nothing" do
      import_advisories(record("UBUNTU-CVE-2026-95010", [ "apps", "esm-apps/resolute", "1.0-1ubuntu0.1~esm1", true ]),
                        record("UBUNTU-CVE-2026-95012", [ "live", "resolute", "1.0-1ubuntu0.1", true ]))
      host = ubuntu_host([ [ "apps", "1.0-1ubuntu0.1~esm1", "apps" ], [ "live", "1.0-1ubuntu0.1", "live" ] ], services: %w[esm-infra])
      match(host)
      expect(rule_and_fix(host).values).to eq([ [ "open", "N3", nil, true ] ] * 2)
      report_pro(host)
      match(host)
      expect(VulnerabilityFinding.order(:package).pluck(:package, :state)).to eq([ %w[apps resolved], %w[live open] ])
    end

    # The archive's four tomcat11 records of 2026-12-08 and USN-8450-1: the standard archive's update 11.0.22 sorts above the
    # ESM fix of 11.0.18 and does not have it.
    it "never clears a standard build because it sorts above an ESM fix" do
      import_advisories(record("UBUNTU-CVE-2026-41293", [ "tomcat11", "resolute", "11.0.27~us1-0ubuntu1~26.04.1" ], [ "tomcat11", "esm-apps/resolute", "11.0.18-1ubuntu0.1~esm1", true ]),
                        record("USN-8450-1", [ "tomcat11", "esm-apps/resolute", "11.0.18-1ubuntu0.1~esm1", true ]).merge("upstream" => [ "UBUNTU-CVE-2026-41293" ]))
      both_open = lambda do |version|
        host = ubuntu_host([ [ "tomcat11", version, "tomcat11" ] ], services: both)
        match(host)
        rule_and_fix(host)
      end
      esm = [ "open", "F1", "11.0.18-1ubuntu0.1~esm1", false ]
      expect(both_open.call("11.0.18-1")).to eq("UBUNTU-CVE-2026-41293" => esm, "USN-8450-1" => esm)
      outranked = both_open.call("11.0.22-2ubuntu2~26.04.1")
      expect(outranked["UBUNTU-CVE-2026-41293"]).to eq([ "open", "F1", "11.0.27~us1-0ubuntu1~26.04.1", false ])
      expect(outranked["USN-8450-1"].values_at(0, 2, 3)).to eq([ "open", nil, false ]) # as on the standard profile, and no Pro fix to wait for
      expect(both_open.call("11.0.18-1ubuntu0.1~esm1")).to eq({}) # the ESM build has it, though the standard entry says affected
      expect(both_open.call("11.0.27~us1-0ubuntu1~26.04.1").keys).to eq([ "USN-8450-1" ])

      TriageEntry.create!(tracker: "ubuntu", release: "resolute", package: "tomcat11", cve_id: "CVE-2026-41293", status: "released", fixed_version: "11.0.27~us1-0ubuntu1~26.04.1")
      ChunkEvaluation.delete_all
      expect(both_open.call("11.0.22-2ubuntu2~26.04.1")["USN-8450-1"]).to eq([ "open", "F2", nil, false ])
      expect(both_open.call("11.0.27~us1-0ubuntu1~26.04.1")["USN-8450-1"]).to eq([ "open", "I4", nil, false ])
    end

    # The shapes of ESM fixes for older releases in the same archive: openjdk's have no mark, haveged's has it before the end.
    it "resolves a finding once exactly its Pro fix is installed, whether the fix is marked as an ESM build or not" do
      fixes = { "openjdk-lts" => "11.0.30+7-1ubuntu1~26.04", "haveged" => "1.9.14-1ubuntu2+esm1~26.04.1", "linux" => "7.0.0-48.48" }
      import_advisories(*fixes.each_with_index.map { |(source, fix), i| record("UBUNTU-CVE-2026-9506#{i}", [ source, "esm-apps/resolute", fix, true ]) })
      host = ubuntu_host([ [ "openjdk-lts", "11.0.20+8-1", "openjdk-lts" ], [ "haveged", "1.9.14-1ubuntu2", "haveged" ], [ "linux", "7.0.0-44.44", "linux" ] ], services: both)
      match(host)
      expect(VulnerabilityFinding.pluck(:package, :last_fixed_version).to_h).to eq(fixes)
      report_packages(host, fixes.map { |source, fix| [ source, fix, source ] })
      match(host)
      expect(VulnerabilityFinding.pluck(:state, :resolution).uniq).to eq([ %w[resolved fixed] ])

      # A standard build above each: evidence of the unmarked fix, not of the marked one.
      other = ubuntu_host([ [ "openjdk-lts", "11.0.31+1-1", "openjdk-lts" ], [ "haveged", "1.9.14-2", "haveged" ] ], services: both)
      match(other)
      expect(VulnerabilityFinding.where(host: other).pluck(:package, :state, :last_fixed_version)).to eq([ [ "haveged", "open", nil ] ])
    end

    it "the Pro entry decides over a standard one, with or without a fix, and a withdrawn one never does" do
      import_advisories(record("UBUNTU-CVE-2026-95020", [ "one", "resolute", nil ], [ "one", "esm-apps/resolute", "1.0-1ubuntu0.1~esm1", true ]),
                        record("UBUNTU-CVE-2026-95021", [ "two", "resolute", "1.0-1ubuntu0.1" ], [ "two", "esm-apps/resolute", nil, true ]),
                        record("UBUNTU-CVE-2026-95022", [ "three", "resolute", "1.0-1ubuntu0.1" ]),
                        record("UBUNTU-CVE-2026-95023", [ "four", "esm-apps/resolute", "1.0-1ubuntu0.1~esm1", true ]).merge("withdrawn" => "2026-12-01T00:00:00Z"))
      host = ubuntu_host(%w[one two three four].map { |name| [ name, "1.0-1", name ] }, services: both)
      match(host)
      expect(rule_and_fix(host).transform_values { |v| v[2] })
        .to eq("UBUNTU-CVE-2026-95020" => "1.0-1ubuntu0.1~esm1", "UBUNTU-CVE-2026-95021" => nil, "UBUNTU-CVE-2026-95022" => "1.0-1ubuntu0.1")
      report_packages(host, [ [ "one", "1.0-1ubuntu0.1~esm1", "one" ], [ "two", "1.0-1ubuntu0.1", "two" ], [ "three", "1.0-1ubuntu0.1", "three" ] ])
      match(host)
      expect(VulnerabilityFinding.order(:package).pluck(:package, :state)).to eq([ %w[one resolved], %w[three resolved], %w[two open] ])
    end

    it "takes the affected one of a signed image's two sources, and lists a Pro range it cannot compare" do
      import_advisories(record("UBUNTU-CVE-2026-95030", [ "linux", "esm-infra/resolute", "7.0.0-48.48~esm1", true ], [ "linux-signed", "esm-infra/resolute", "7.0.0-40.40~esm1", true ]))
      host = ubuntu_host([ [ "linux-image-7.0.0-44-generic", "7.0.0-44.44", "linux-signed" ] ], services: both)
      match(host)
      expect(ChunkMatch.sole).to have_attributes(source: "linux", fixed_version: "7.0.0-48.48~esm1", pro_pocket: "esm-infra")
      AdvisoryPackage.update_all(ranges: [ [ { "introduced" => "0" }, { "fixed" => "not a version" } ] ])
      ChunkEvaluation.delete_all
      match(host)
      expect(HostVulnerabilityEvaluation.find_by!(host_id: host.id).not_evaluated.map { |e| e["reason"] }).to all(start_with("Ubuntu:Pro:26.04:LTS: advisory version not a version is not valid"))
      expect(VulnerabilityFinding.sole.state).to eq("open") # left as it was
    end
  end

  describe "Ubuntu's triage on a Pro profile" do
    before { import_advisories(ubuntu_fixture("USN-8477-1")) } # so that the standard archive has data here

    def triage(cve_id, release, status, fixed = nil) = TriageEntry.create!(tracker: "ubuntu", release:, package: "thing", cve_id:, status:, fixed_version: fixed)
    def rules(version, services)
      host = ubuntu_host([ [ "thing", version, "thing" ] ], services:)
      match(host)
      findings(host).to_h { |id, _, rule, *| [ id[/\d+\z/], rule ] }
    end

    it "reads an ESM pocket's row for an ESM build, and for a standard one only a newer release (F2)" do
      import_advisories(*(41..44).map { |n| record("UBUNTU-CVE-2026-950#{n}", [ "thing", "esm-apps/resolute", nil, true ]) })
      triage("CVE-2026-95041", "esm-apps/resolute", "not_affected")
      triage("CVE-2026-95042", "esm-apps/resolute", "dne")
      triage("CVE-2026-95043", "esm-apps/resolute", "released", "1.0-1ubuntu0.1~esm1")
      triage("CVE-2026-95044", "esm-apps/resolute", "ignored")
      expect(rules("1.0-1", both)).to eq("95041" => "L5", "95042" => "L5", "95043" => "F2", "95044" => "N3")
      expect(rules("1.0-1ubuntu0.1~esm1", both)).to eq("95041" => "I3", "95042" => "I3", "95043" => "I4", "95044" => "N3")
      expect(rules("1.0-2", both)).to include("95043" => "L5") # sorts above the ESM fix, and is no ESM build
      TriageEntry.find_by!(cve_id: "CVE-2026-95043").update!(fixed_version: "1.0-1ubuntu1") # no mark, as openjdk's: compared in normal order
      ChunkEvaluation.delete_all
      expect(rules("1.0-1ubuntu1", both)).to include("95043" => "I4", "95041" => "L5")
      expect(rules("1.0-1", %w[esm-infra]).values.uniq).to eq([ "L5" ]) # another pocket's rows describe another build
    end

    it "is N3, not F2, for a release in the service the host lacks" do
      import_advisories(record("UBUNTU-CVE-2026-95041", [ "thing", "esm-apps/resolute", "1.0-1ubuntu0.1~esm1", true ]))
      triage("CVE-2026-95041", "esm-apps/resolute", "released", "1.0-1ubuntu0.1~esm1")
      expect(rules("1.0-1", %w[esm-infra])).to eq("95041" => "N3")
      expect(rules("1.0-1", both)).to eq("95041" => "F1")
    end
  end

  describe "an import" do
    it "of a new standard or Pro advisory matches a Pro host's chunks again, whichever ecosystem changed" do
      import_advisories(ubuntu_fixture("USN-9386-1"))
      host = ubuntu_host([ postcss, [ "tar", "1.35+dfsg-4", "tar" ] ], services: both)
      match(host)
      clear_enqueued_jobs
      perform_evaluation_jobs { import_advisories(ubuntu_fixture("USN-8477-1")) }
      expect(findings(host).map { |f| f.values_at(0, 2, 3) }).to eq([ [ "USN-8477-1", "F1", "1.35+dfsg-4ubuntu0.1" ], [ "USN-9386-1", "F1", pro_fix ] ])
      moved = ubuntu_fixture("USN-9386-1").merge("modified" => "2026-12-19T00:00:00Z")
      moved["affected"].each { |a| a["ranges"] = [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" }, { "fixed" => "8.5.8+~cs9.3.30-1ubuntu0.1~esm2" } ] } ] }
      perform_evaluation_jobs { import_advisories(moved) }
      expect(findings(host).last.values_at(2, 3)).to eq([ "F1", "8.5.8+~cs9.3.30-1ubuntu0.1~esm2" ])
      perform_evaluation_jobs { import_advisories(moved.merge("modified" => "2026-12-20T00:00:00Z", "withdrawn" => "2026-12-20T00:00:00Z")) }
      expect(VulnerabilityFinding.order(:package).pluck(:package, :state, :resolution)).to eq([ [ "node-postcss", "resolved", "withdrawn" ], [ "tar", "open", nil ] ])
    end
  end
end
