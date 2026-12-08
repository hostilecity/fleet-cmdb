require "rails_helper"

# UB-CVE-IDS (#399, ADR 0036 section 4, FR-2.4, FR-2.6): every site that turns an advisory's id and aliases into CVE
# ids reads the one rule (AdvisoryCves). A USN names its CVEs only as UBUNTU-CVE-… ids in upstream, which the import
# stores as aliases, so before this rule it joined nothing. The USN here is written by hand as a Debian:13 record (the
# only imported ecosystem until UB-OSV), so it matches a Debian host's openssl; UB-SPIKE's real records replace it in
# UB-OSV. Advisory, CVE and package ids are made up. Debian's own records keep their results: the existing specs of
# each site run unchanged, and the last example puts a Debian record beside the USN.
RSpec.describe "One CVE id rule for every distribution's advisory ids", :signed_in, type: :request do
  let(:usn) { "USN-9001-1" }
  let(:cve) { "CVE-2026-5704" }
  let(:local) { [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" } ] }
  let(:host) { debian_host }

  around do |example|
    saved = DebianTriage.config.tracker_url
    DebianTriage.config.tracker_url = "https://security-tracker.example.org/tracker/data/json"
    example.run
  ensure
    DebianTriage.config.tracker_url = saved
  end

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
  end

  def import_usn(upstream: [ "UBUNTU-CVE-2026-5704" ], modified: "2026-10-20T08:00:00Z")
    import_advisories(osv_record(id: usn, package: "openssl", fixed: nil, upstream:, modified:, severity: local, summary: "Example: a USN."))
  end

  # Every signal for the CVE: KEV, EPSS in the high band, and a triage entry with a no-DSA note.
  def signals
    import_kev(kev_file(cve))
    import_epss(epss_file([ [ cve, "0.31", "0.98" ] ]))
    import_triage(tracker_document("openssl" => { cve => { "trixie" => tracker_release(repositories: { "trixie" => "3.5.0-1" }, nodsa: "Minor issue", nodsa_reason: "postponed") } }))
  end

  def finding = VulnerabilityFinding.joins(:advisory).find_by!(advisories: { advisory_id: usn })

  def tab_rows(params = {})
    get "/hosts/#{host.id}/vulnerabilities", params: params
    page.css("table tbody tr").map { |row| row.text.squish }
  end

  it "joins a USN whose upstream names UBUNTU-CVE-2026-5704 to CVE-2026-5704's KEV entry, EPSS score and triage entry, at every site" do
    host
    import_usn
    signals
    VulnerabilityMatcher.match!([ host.id ])
    advisory = Advisory.find_by!(advisory_id: usn)

    # Signals::ADVISORY_CVES: the EPSS import keeps the scores of the CVEs stored advisories name.
    expect(EpssScore.where(cve_id: cve).pluck(:band)).to eq([ "high" ])
    # VulnerabilityTriage::Base.cve_ids: the finding's stored KEV flag and its Needs attention bucket (rule N1).
    expect(finding).to have_attributes(kev: true, bucket_rule: VulnerabilityTriage::RULE_IDS.fetch("N1"))
    # FindingTriage: its CVE list and its triage entry.
    triage = FindingTriage.load([ finding ])[finding]
    expect([ triage.cve_ids, triage.entries.map(&:cve_id), triage.reason ]).to eq([ [ cve ], [ cve ], nil ])
    # FindingTriage::NO_DSA: the "no security update planned" chip's SQL.
    status = DebianTriage::Freshness.statuses.find { |s| s.release == "trixie" }
    scope = VulnerabilityFinding.with_details.where(host_id: host.id).active.joins(:advisory)
    expect(FindingTriage.no_dsa(scope, release: "trixie", status:).pluck(:id)).to eq([ finding.id ])
    # FindingDecisions.signals, through VulnerabilityTriage::Base.
    expect(FindingDecisions.signals([ advisory.id ]).fetch(advisory.id)).to have_attributes(kev_cves: [ cve ], epss_high: true)
    # Signals.matching_open_findings: the KEV listing's advisory lookup, by alias.
    expect(Signals.matching_open_findings([ cve ])).to eq(1)
    # EvaluationRun::Triage: the advisories a changed CVE names.
    expect(EvaluationRun::Triage.new({ "reason" => "kev" }).send(:advisories_for, [ cve ], [])).to eq([ advisory.id ])
    # HostVulnerabilitiesController's EPSS filter, and the chip's filter.
    expect(tab_rows(signal: "epss").join(" ")).to include(usn)
    expect(tab_rows(debian: "no_dsa").join(" ")).to include(usn)
    # DebianTriageHelper#triage_cve_named?: a USN is not the CVE's own record, so its triage line names the CVE; a
    # distribution's own record of the CVE does not.
    expect(tab_rows.join(" ")).to include("For #{cve}.")
    entry = triage.entries.sole
    helpers = ApplicationController.helpers
    named = ->(id) { helpers.send(:triage_cve_named?, VulnerabilityFinding.new(advisory: Advisory.new(advisory_id: id)), entry) }
    expect([ usn, "UBUNTU-#{cve}", "DEBIAN-#{cve}", cve, "DSA-9001-1" ].map(&named)).to eq([ true, false, false, true, true ])
  end

  # Advisories::Import#cves: an import that drops a UBUNTU-CVE alias in KEV hands the advisory to the re-triage.
  it "hands a USN to the re-triage when an import changes its UBUNTU-CVE aliases and the CVE is in KEV" do
    import_usn
    import_kev(kev_file(cve))
    TriageSignalChange.delete_all
    import_usn(upstream: [ "UBUNTU-CVE-2026-0002" ], modified: "2026-10-21T08:00:00Z")
    expect(TriageSignalChange.where(kind: "advisory").pluck(:advisory_id)).to eq([ Advisory.find_by!(advisory_id: usn).id ])
  end

  it "finds every advisory that names a changed CVE, in any of its forms, and none other" do
    named = { "DEBIAN-#{cve}" => [], "UBUNTU-#{cve}" => [], cve => [], "DSA-9001-1" => [ cve ], usn => [ "UBUNTU-#{cve}" ],
              "DLA-9001-1" => [ "DEBIAN-#{cve}" ] }
    other = { "USN-9002-1" => [ "UBUNTU-CVE-2026-57040" ], "UBUNTU-CVE-2026-57041" => [], "ALPINE-#{cve}" => [], "DSA-9002-1" => [ "ALPINE-#{cve}" ] }
    ids = named.merge(other).to_h do |id, aliases|
      [ id, Advisory.create!(advisory_id: id, source: "test", aliases:, severity: "low", modified_at: Time.current).id ]
    end
    expected = ids.values_at(*named.keys)
    expect(EvaluationRun::Triage.new({ "reason" => "kev" }).send(:advisories_for, [ cve ], []).sort).to eq(expected.sort)
    ids.each_value { |id| open_finding_for(Advisory.find(id)) }
    expect(Signals.matching_open_findings([ cve, "CVE-2026-57042" ])).to eq(1)
    # An Ubuntu CVE record with no aliases is found by its id alone.
    open_finding_for(Advisory.create!(advisory_id: "UBUNTU-CVE-2026-0101", source: "test", aliases: [], severity: "low", modified_at: Time.current))
    expect(Signals.matching_open_findings(%w[CVE-2026-0101])).to eq(1)
  end

  # Debian unchanged: a DEBIAN-CVE record and a DSA beside the USN keep their own CVE ids and joins.
  it "keeps a Debian record's and a DSA's CVE ids, beside a USN's" do
    debian = Advisory.create!(advisory_id: "DEBIAN-CVE-2026-0001", source: "test", aliases: [ "CVE-2026-0001" ], severity: "low", modified_at: Time.current)
    dsa = Advisory.create!(advisory_id: "DSA-9003-1", source: "test", aliases: %w[CVE-2026-0003 CVE-2026-0002 TEMP-0000000-ABCDEF], severity: "low", modified_at: Time.current)
    expect(FindingTriage.cve_ids(debian)).to eq([ "CVE-2026-0001" ])
    expect(VulnerabilityTriage::Base.cve_ids(dsa.advisory_id, dsa.aliases)).to eq(%w[CVE-2026-0002 CVE-2026-0003])
    stored = Advisory.connection.select_rows("SELECT advisory_id, #{AdvisoryCves::ADVISORIES_SQL} FROM advisories ORDER BY advisory_id")
    expect(stored).to eq([ [ "DEBIAN-CVE-2026-0001", "{CVE-2026-0001}" ], [ "DSA-9003-1", "{CVE-2026-0002,CVE-2026-0003}" ] ])
  end
end
