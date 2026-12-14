require "rails_helper"

# The fleet compliance query (P2-D05, FR-2.5): per-host and fleet-wide counts aggregated in the database, checked against
# the same rows counted again in Ruby, and the filters and sorts of the approved mockup (owner decision Q9); CIS-aligned
# checks only since #335, with the fleet list's and the Risk page's per-host rows (every count) built here too.
RSpec.describe FleetCompliance do
  def names(params = {}) = described_class.new(params).rows.map { |row| row.host.name }

  def row(host) = described_class.new.rows.find { |r| r.host.id == host.id }

  # The SQL a block sends on this thread.
  def capture_sql(&)
    statements = []
    collect = ->(*, payload) { statements << payload[:sql] unless payload[:name] == "SCHEMA" }
    ActiveSupport::Notifications.subscribed(collect, "sql.active_record", &)
    statements
  end

  let!(:rules) { compliance_rules(3) }
  let(:rule) { ->(key) { rules.values.flatten.find { |r| r.key == key } } }
  let(:all_rules) { rules.values.flatten }

  # Every rule passes except the ones named.
  def results(host, **named)
    by_key = named.flat_map { |result, keys| Array(keys).map { |key| [ key.to_s, result.to_s ] } }.to_h
    cis_results!(host, all_rules.to_h { |r| [ r, by_key.fetch(r.key, "pass") ] })
  end

  let!(:build) { enrolled_host(name: "Build runner", tags: %w[ci]).first }
  let!(:web) { enrolled_host(name: "Web A", tags: %w[web lab]).first }
  let!(:media) { enrolled_host(name: "Media server", tags: %w[media]).first }
  let!(:backup) { enrolled_host(name: "Backup target", tags: %w[storage]).first }
  let!(:dns) { enrolled_host(name: "DNS resolver", tags: %w[infra]).first }
  let!(:old) { enrolled_host(name: "Old findings", tags: %w[lab]).first }
  let!(:pending) { create(:host, name: "Lab sandbox", tags: %w[lab]) }
  let!(:revoked) { create(:host, :revoked, name: "Old proxy", tags: %w[web]) }
  let!(:retired) { create(:host, :retired, name: "Gone", tags: %w[lab]) }

  before do
    results(build, fail: %w[critical-0 high-0 medium-0 low-0], not_readable: %w[medium-1])
    host_config!(build)
    record_inventory(build) # inventoried, but no package report: matching has not run

    results(web, fail: %w[medium-0 low-0], not_applicable: %w[low-1])
    host_config!(web)
    package_set!(web)
    vulns_evaluated!(web)
    findings!(web, "critical", "low")

    results(media, fail: %w[high-0 high-1 medium-0 medium-1 low-0])
    host_config!(media)
    package_set!(media)
    vulns_evaluated!(media)
    findings!(media, "high", "medium", "low", "unknown")
    findings!(media, "medium", state: "reopened")
    findings!(media, "critical", state: "resolved")

    results(backup)
    host_config!(backup)
    package_set!(backup)
    vulns_evaluated!(backup)
    findings!(backup, "high", state: "resolved")

    results(old)
    host_config!(old)
    vulns_evaluated!(old, state: "not_evaluated", reason: "unreadable_packages")
    findings!(old, "high") # from an earlier evaluation

    [ revoked, retired, pending ].each do |host|
      results(host, fail: %w[critical-0 critical-1])
      findings!(host, "critical")
    end

    # A disabled rule's results are not evaluated, and count nowhere.
    disabled, = define_cis_rules(cis_rule_hash(key: "disabled-0", severity: "critical"))
    CisRule.transaction { disabled.disable!(actor: Audit::SYSTEM) }
    cis_results!(backup, disabled => "not_evaluated")

    # Raising a rule's severity after it failed leaves the result on the version that produced it, as the host tab shows.
    CisRule.transaction { rule.("high-1").revise!(CisRules::Definition.from_h(cis_rule_hash(key: "high-1", severity: "critical", title: "High check 1")), actor: Audit::SYSTEM) }
  end

  # The fleet list's and the Risk page's row: every count, the vulnerability ones too.
  def fleet_row(host) = described_class.rows_for(described_class.with_counts(Host.where(id: host.id)).to_a).fetch(host.id)

  it "counts each active host's open CIS failures by severity on the page, and its vulnerability findings for the fleet list, as the rows say" do
    active = [ build, web, media, backup, dns, old ]
    expect(described_class.new.rows.map(&:host)).to match_array(active)
    compliance = CisCompliance.for_hosts(active.map(&:id))
    active.each do |host|
      r = row(host)
      expect(r.cis).to eq(expected_cis(host)), host.name
      expect(r.pass_rate).to eq(compliance.fetch(host.id).pass_rate), host.name
      expect(r.cis_counted).to eq(compliance.fetch(host.id).counted), host.name
      expect(fleet_row(host).cis).to eq(expected_cis(host)), host.name
      expect(fleet_row(host).vulns).to eq(expected_vulns(host)), host.name
    end
    expect(row(media).cis).to eq("critical" => 0, "high" => 2, "medium" => 2, "low" => 1)
    expect(fleet_row(media).vulns).to eq("critical" => 0, "high" => 1, "medium" => 2, "low" => 1, "unknown" => 1)
    expect(row(build).pass_rate).to eq(7.fdiv(12))
    expect(row(build)).not_to respond_to(:vulns) # CIS-aligned checks only (#335)
  end

  it "counts the whole fleet as the sum of its active hosts, whatever the filters" do
    totals = described_class.totals
    active = [ build, web, media, backup, dns, old ]
    expect(totals.hosts).to eq(6)
    expect(totals.cis).to eq(FleetCompliance::CIS_SEVERITIES.index_with { |s| active.sum { |h| expected_cis(h)[s] } })
    expect(totals.cis).to eq("critical" => 1, "high" => 3, "medium" => 4, "low" => 3)
    expect(totals.vulns).to eq(Advisory::SEVERITIES.index_with { |s| active.sum { |h| expected_vulns(h)[s] } })
    expect(totals.vulns).to eq("critical" => 1, "high" => 2, "medium" => 2, "low" => 2, "unknown" => 1)
    summaries = CisCompliance.for_hosts(active.map(&:id)).values
    expect([ totals.cis_passed, totals.cis_counted ]).to eq([ summaries.sum(&:passed), summaries.sum(&:counted) ])
    expect(totals.pass_rate).to eq(summaries.sum(&:passed).fdiv(summaries.sum(&:counted)))
    expect([ totals.cis_evaluated, totals.vulns_evaluated, totals.vulns_not_evaluated ]).to eq([ 5, 3, 3 ])
    expect(totals.cis_failed).to eq(11)
    expect(totals.vulns_open).to eq(8)
    # The Compliance page's totals are the CIS part, from one sum that reads no vulnerability count (#335).
    cis = described_class.cis_totals
    expect(cis.to_h.except(:by_distribution)).to eq(totals.to_h.slice(*FleetCompliance::CisTotals.members))
    expect(cis.pass_rate).to eq(totals.pass_rate)
    sql = capture_sql { described_class.cis_totals }.join
    expect(sql).not_to match(/vuln_|exposure|work_items/)
  end

  it "reads only the CIS counts and the report times for the page (#335)" do
    sql = capture_sql { described_class.new.rows && described_class.new(status: "attention").total }.join("\n")
    expect(sql).not_to match(/vuln_|exposure|work_|host_vulnerability_evaluations/)
  end

  it "tells not evaluated apart from nothing open" do
    expect(row(dns)).to have_attributes(cis_evaluated?: false, pass_rate: nil, config_report?: false)
    expect(row(backup)).to have_attributes(cis_evaluated?: true, cis_failed: 0, config_report?: true)
    expect(fleet_row(dns)).to have_attributes(cis_evaluated?: false, vulns_evaluated?: false, vuln_reason: "no_inventory", config_report?: false)
    expect(fleet_row(build)).to have_attributes(cis_evaluated?: true, vulns_evaluated?: false, vuln_reason: "no_package_report")
    expect(fleet_row(backup)).to have_attributes(cis_evaluated?: true, cis_failed: 0, vulns_evaluated?: true, vulns_open: 0)
    expect(fleet_row(old)).to have_attributes(vulns_evaluated?: false, vulns_open: 1, vuln_reason: "unreadable_packages", vuln_ecosystem: "Debian:13")
  end

  it "sorts worst first by open CIS-aligned failures, with hosts that have nothing evaluated last (Q9, #335)" do
    expect(names).to eq([ "Build runner", "Media server", "Web A", "Backup target", "Old findings", "DNS resolver" ])
  end

  it "sorts worst first by each severity in turn, down to low failures, before the pass rate (review of #336, N2)" do
    more_low, fewer_low = [ "Tie Low-two", "Tie Low-one" ].map { |name| enrolled_host(name:).first }
    results(more_low, fail: %w[medium-0 low-0 low-1]) # 1 medium and 2 low failures, passes 9 of 12
    results(fewer_low, fail: %w[medium-0 low-0], not_readable: %w[high-2 medium-1]) # 1 medium and 1 low, a lower pass rate: 8 of 12
    expect(names(q: "Tie Low")).to eq([ "Tie Low-two", "Tie Low-one" ])
  end

  it "sorts by lowest pass rate, not evaluated hosts last, and by name; an old sort falls back to worst first" do
    expect(names(sort: "pass_rate")).to eq([ "Build runner", "Media server", "Web A", "Backup target", "Old findings", "DNS resolver" ])
    expect(names(sort: "name")).to eq([ "Backup target", "Build runner", "DNS resolver", "Media server", "Old findings", "Web A" ])
    expect(names(sort: "vulns")).to eq(names) # most open vulnerabilities is gone (#335)
    expect(names(sort: "bogus")).to eq(names)
  end

  it "breaks a tie in failures and pass rate by name, whatever the vulnerability findings (review of #128, #335)" do
    zulu, alpha = [ "Tie Zulu", "Tie Alpha" ].map { |name| enrolled_host(name:).first.tap { |h| results(h, fail: %w[low-0]) && vulns_evaluated!(h) } }
    findings!(zulu, "critical", "critical")
    findings!(alpha, "low")
    expect(names(q: "Tie ")).to eq([ "Tie Alpha", "Tie Zulu" ])
  end

  it "filters by CIS-aligned status, severity, tag, and search, and composes them" do
    expect(names(status: "attention", sort: "name")).to eq([ "Build runner", "Media server", "Web A" ])
    expect(names(status: "critical_high", sort: "name")).to eq([ "Build runner", "Media server" ])
    expect(names(status: "clean", sort: "name")).to eq([ "Backup target", "Old findings" ]) # Old findings' open finding is not counted here
    expect(names(status: "not_evaluated")).to eq([ "DNS resolver" ])
    expect(names(cis: "high", sort: "name")).to eq([ "Build runner", "Media server" ])
    expect(names(tag: "LAB", sort: "name")).to eq([ "Old findings", "Web A" ])
    expect(names(q: "MEDIA")).to eq([ "Media server" ])
    expect(names(tag: "lab", status: "clean")).to eq([ "Old findings" ])
    expect(names(status: "bogus", cis: "bogus").size).to eq(6)
    expect(names(vuln: "high", bucket: "fix").size).to eq(6) # the old vulnerability filters are ignored here (#335)
    expect(described_class.new(vuln: "high", bucket: "fix")).not_to be_filtered
  end

  it "counts the triage buckets, the work items, and the exposure on each fleet list row (VT-SCORES #262)" do
    findings!(web, "low", "low", fixed: "2.0-1", rule: "F1", source: "curl")
    findings!(media, "high", rule: "N4")
    findings!(media, "high", state: "resolved") # resolved: not counted
    findings!(old, "critical", rule: "F1") # kept from an earlier evaluation: in its bucket, but the host is not scored
    expect(fleet_row(web).scores.scored?).to be(false) # the before block's findings are not triaged yet
    triage_all!(web, media, old)
    expect([ web, media, old ].map { |host| fleet_row(host).buckets.values }).to eq([ [ 2, 0, 2, 0 ], [ 0, 1, 5, 0 ], [ 1, 0, 1, 0 ] ])
    # Web A: two low F1 (1 each) and its critical and low L5 (2 and 0); Media server: a high N4 (20), its high L5 (1).
    expect([ web, media, old ].map { |host| fleet_row(host).scores.then { |sc| [ sc.exposure_tier, sc.exposure_points, sc.work_items ] } }).to eq([ [ 1, 4, 1 ], [ 3, 21, 0 ], [ nil, nil, nil ] ])
    expect(described_class.totals).to have_attributes(buckets: { "fix" => 3, "attention" => 1, "low_risk" => 8, "ignorable" => 0 }, work_items: 1)
  end

  it "filters by distribution from the summary's copy (UB-DASH), for the select and the Data sources page's link" do
    record_inventory(media)
    record_inventory(web, os: { "id" => "alpine", "version_id" => "3.20", "pretty_name" => "Alpine Linux v3.20" })
    expect(names(distribution: "debian-13", sort: "name")).to eq([ "Build runner", "Media server" ])
    expect(names(distribution: "not_in_profile")).to eq([ "Web A" ])
    expect(names(distribution: "not_reported", sort: "name")).to eq([ "Backup target", "DNS resolver", "Old findings" ])
    expect(names(distribution: "ubuntu-26.04")).to be_empty
    expect(names(distribution: "Debian:13").size).to eq(6) # not a filter value: ignored
    expect(names(ecosystem: "Debian:13").size).to eq(6) # the parameter before UB-DASH: ignored
    expect(described_class.new(distribution: "debian-13").params_with).to eq(distribution: "debian-13")
    expect(described_class.new(distribution: "debian-13")).to be_filtered
  end

  it "lists the tags of active hosts only" do
    expect(described_class.tags).to eq(%w[ci infra lab media storage web])
  end

  it "keeps the filters in link parameters, leaving defaults out" do
    list = described_class.new(q: "a", tag: "lab", status: "clean", cis: "low", sort: "worst", page: "2", vuln: "high", bucket: "fix")
    expect(list.params_with(sort: "name")).to eq(q: "a", tag: "lab", status: "clean", cis: "low", sort: "name")
    expect(list.params_with(cis: nil)).to eq(q: "a", tag: "lab", status: "clean")
    expect(list).to be_filtered
    expect(described_class.new).not_to be_filtered
    expect([ list.aria_sort("worst"), list.aria_sort("name") ]).to eq(%w[ascending none])
  end

  it "pages by 100, after and before a cursor host, in the sort's order (#193)" do
    stub_const("FleetCompliance::PER_PAGE", 4)
    first = described_class.new(sort: "name")
    expect(first.rows.map { |r| r.host.name }).to eq([ "Backup target", "Build runner", "DNS resolver", "Media server" ])
    expect([ first.page.previous, first.page.next ]).to eq([ nil, { after: media.id } ])
    second = described_class.new(sort: "name", after: media.id.to_s)
    expect(second.rows.map { |r| r.host.name }).to eq([ "Old findings", "Web A" ])
    expect([ second.page.previous, second.page.next ]).to eq([ { before: old.id }, nil ])
    back = described_class.new(sort: "name", before: old.id.to_s)
    expect(back.rows.map { |r| r.host.name }).to eq(first.rows.map { |r| r.host.name })
    expect(back.page.previous).to be_nil
    expect([ first.total, described_class.new(q: "no such host").total ]).to eq([ 6, 0 ])
    expect(described_class.new(after: media.id.to_s)).to be_cursor
    expect(described_class.new(after: "0")).not_to be_cursor
  end

  it "keeps one count column for each severity a rule version or an advisory can have" do
    allowed = CisRuleVersion.connection.select_value("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'cis_rule_versions_severity'")
    expect(FleetCompliance::CIS_SEVERITIES).to match_array(allowed.scan(/'(\w+)'/).flatten.uniq)
    counts = HostComplianceSummary.column_names.grep(/\A(cis|vuln)_(critical|high|medium|low|unknown)\z/)
    expect(counts).to match_array(FleetCompliance::CIS_SEVERITIES.map { |s| "cis_#{s}" } + Advisory::SEVERITIES.map { |s| "vuln_#{s}" })
    expect(FleetCompliance::COUNTS).to include(*counts)
  end

  it "builds a page in a fixed number of queries" do
    list = described_class.new(sort: "worst")
    queries = count_queries { list.rows && list.total && described_class.cis_totals && described_class.tags }
    expect(queries).to be <= 6 # rows, their status lamps, their last reports, count, totals, tags
  end
end
