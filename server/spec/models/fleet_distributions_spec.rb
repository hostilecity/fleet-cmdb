require "rails_helper"

# The fleet views' distribution (UB-DASH #392): the summary's copy, kept by the database from the inventory, and the
# filter's values and conditions over it.
RSpec.describe FleetDistributions do
  def distribution(id, version_id) = ApplicationRecord.connection.select_value(
    "SELECT host_distribution(#{ApplicationRecord.connection.quote(id)}, #{ApplicationRecord.connection.quote(version_id)})"
  )

  def summary(host) = HostComplianceSummary.find(host.id).attributes.values_at("distribution", "os_id", "os_version_id")

  it "has the SQL function host_distribution agree with Ecosystems::TABLE row by row, and with Ecosystems.for_os" do
    Ecosystems::TABLE.each do |(id, version_id), profile|
      expect([ distribution(id, version_id), distribution(id.upcase, version_id) ]).to eq([ profile, profile ])
    end
    [ %w[debian 12], %w[debian 13.1], %w[ubuntu 26.10], %w[ubuntu 24.04], [ "ubuntu", nil ], %w[alpine 3.20], [ "", "13" ] ].each do |id, version_id|
      expect(Ecosystems.for_os("id" => id, "version_id" => version_id)).to be_nil
      expect(distribution(id, version_id)).to eq(Ecosystems::DISTRIBUTION_OTHER), [ id, version_id ].inspect
    end
    expect(distribution(nil, "13")).to be_nil
    # The function says the table again: one CASE row per release, so a release added to the table without a new version of
    # the function fails here.
    sql = Rails.root.glob("db/functions/host_distribution_v*.sql").max.read
    expect(sql.scan(/^\s+WHEN lower\(os_id\) = /).size).to eq(Ecosystems::TABLE.size)
  end

  def display_name(id, version_id) = ApplicationRecord.connection.select_value(
    "SELECT host_distribution_name(#{ApplicationRecord.connection.quote(id)}, #{ApplicationRecord.connection.quote(version_id)})"
  )

  it "has the SQL function host_distribution_name name each release as the fleet views do, for the Distribution sort" do
    Ecosystems::TABLE.each { |(id, version_id), profile| expect(display_name(id, version_id)).to eq(Ecosystems.distribution_name(profile)) }
    [ %w[ubuntu 26.10], %w[debian 14], [ "opensuse-leap", "15.6" ], [ "ubuntu", nil ], [ "", "13" ], [ "x" * 50, "1" * 30 ], [ "ALPINE", "" ] ].each do |id, version_id|
      expect(display_name(id, version_id)).to eq("#{described_class.release_name(id, version_id)}: not in the fleet profile"), [ id, version_id ].inspect
    end
    expect(display_name(nil, "13")).to eq("Not reported")
    expect(described_class.release_name("x" * 50, "1" * 30)).to eq("X#{'x' * 31} #{'1' * 16}")
  end

  it "copies the inventory's distribution into the summary, and follows an upgrade in place that keeps the pretty name" do
    host = enrolled_host.first
    expect(summary(host)).to eq([ nil, nil, nil ])
    record_inventory(host)
    expect(summary(host)).to eq([ "Debian:13", "debian", "13" ])
    record_inventory(host, os: { "id" => "Ubuntu", "version_id" => "26.04", "pretty_name" => "Same name" })
    expect(summary(host)).to eq([ "Ubuntu:26.04:LTS", "ubuntu", "26.04" ])
    record_inventory(host, os: { "id" => "Ubuntu", "version_id" => "26.10", "pretty_name" => "Same name" }) # only the version moved
    expect(summary(host)).to eq([ "other", "ubuntu", "26.10" ])
    HostInventory.where(host_id: host.id).delete_all
    expect(summary(host)).to eq([ nil, nil, nil ])
    expect(HostComplianceSummary.drift).to be_empty
  end

  # Review of #437 (blocking): a host whose release leaves the fleet profile is not evaluated from the inventory's commit
  # on, not from the next match: the real inventory path, with nothing set by hand after it.
  it "makes a host not evaluated and unscored as soon as its inventory leaves the fleet profile, and scored again when it comes back" do
    host = enrolled_host.first
    record_inventory(host)
    package_set!(host)
    vulns_evaluated!(host)
    findings!(host, "high", rule: "F1")
    scored = %w[distribution vuln_evaluated exposure_tier exposure_points work_items vuln_open]
    expect(HostComplianceSummary.find(host.id).attributes.values_at(*scored)).to eq([ "Debian:13", true, 2, 10, 1, 1 ])
    record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" })
    expect(HostComplianceSummary.find(host.id).attributes.values_at(*scored)).to eq([ "other", false, nil, nil, nil, 1 ])
    expect(HostVulnerabilityEvaluation.find_by!(host:).state).to eq("evaluated") # matching has not run: the summary alone says so
    expect(FleetRisk.new.by_distribution.fetch("other")).to have_attributes(hosts: 1, evaluated: 0, scored: 0, tier2: 0)
    expect(HostComplianceSummary.drift).to be_empty
    record_inventory(host)
    expect(HostComplianceSummary.find(host.id).attributes.values_at(*scored)).to eq([ "Debian:13", true, 2, 10, 1, 1 ])
  end

  # Review of #437 (should-fix 3): the operator API's rule, when the rebuilt machine reports the same release.
  it "has no distribution from a re-enrollment until the rebuilt machine reports, even with the same release" do
    host = enrolled_host.first
    record_inventory(host)
    expect(summary(host)).to eq([ "Debian:13", "debian", "13" ])
    Host.transaction { host.lock!.supersede_enrollment_paths!(actor: Audit::SYSTEM) }
    expect(summary(host)).to eq([ nil, nil, nil ])
    token = Enrollment::IssueToken.call(host: host.reload, actor: Audit::SYSTEM)
    travel 1.second
    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    expect(summary(host)).to eq([ nil, nil, nil ]) # the inventory is the previous machine's
    expect(HostDistribution.of(HostDistribution.scope(Host.where(id: host.id)).first)).to be_nil
    travel 1.second
    record_inventory(host.reload) # the same release: only received_at changes
    expect(summary(host)).to eq([ "Debian:13", "debian", "13" ])
    expect(HostComplianceSummary.drift).to be_empty
  end

  # Verification review of #437 (should-fix 1): a re-enrollment sets the summary's distribution to NULL until the rebuilt
  # machine reports, but the host's last match is still the one from before it left the profile, so any recount in
  # between (here a new finding; an advisory import's or a decision's in production) must not score it again from that
  # match. The reviewer's repro, through the real paths: [distribution, vuln_evaluated, exposure_tier, exposure_points].
  it "keeps a host that left the fleet profile unscored through a pending and a redeemed re-enrollment, whatever recounts it" do
    host = enrolled_host.first
    record_inventory(host)
    package_set!(host)
    vulns_evaluated!(host)
    findings!(host, "high", rule: "F1")
    state = -> { HostComplianceSummary.find(host.id).attributes.values_at("distribution", "vuln_evaluated", "exposure_tier", "exposure_points") }
    expect(state.()).to eq([ "Debian:13", true, 2, 10 ])
    record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" })
    expect(state.()).to eq([ "other", false, nil, nil ])
    Host.transaction { host.lock!.supersede_enrollment_paths!(actor: Audit::SYSTEM) }
    expect(state.()).to eq([ nil, false, nil, nil ])
    # Since #430 the re-enrollment itself marks the evaluation; put back as one started before that upgrade left it.
    expect(HostVulnerabilityEvaluation.find_by!(host:)).to have_attributes(state: "not_evaluated", reason: "reenrolled")
    HostVulnerabilityEvaluation.where(host:).update_all(state: "evaluated", reason: nil, detail: nil)
    findings!(host, "critical", rule: "F1") # a recount while pending
    expect(state.()).to eq([ nil, false, nil, nil ])
    token = Enrollment::IssueToken.call(host: host.reload, actor: Audit::SYSTEM)
    travel 1.second
    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
    findings!(host, "medium", rule: "F1") # a recount after redemption, before the rebuilt machine reports
    expect(state.()).to eq([ nil, false, nil, nil ])
    expect(HostComplianceSummary.find(host.id).vuln_open).to eq(3) # its findings are kept
    expect(HostVulnerabilityEvaluation.find_by!(host:).state).to eq("evaluated") # matching has not run: the counts alone say so
    travel 1.second
    record_inventory(host.reload, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" })
    expect(state.()).to eq([ "other", false, nil, nil ])
    expect(HostComplianceSummary.drift).to be_empty
  end

  # The same nit of that review: a row the backfill has not copied yet keeps no tier from before its host left the profile.
  it "recounts a row not copied yet from the inventory, not from its 'unsynced' copy" do
    host = enrolled_host.first
    record_inventory(host)
    package_set!(host)
    vulns_evaluated!(host)
    findings!(host, "high", rule: "F1")
    HostInventory.where(host_id: host.id).update_all("stable = jsonb_set(stable, '{os}', '{\"id\": \"ubuntu\", \"version_id\": \"26.10\"}')")
    HostComplianceSummary.where(host_id: host.id).update_all(distribution: SummaryDistributionBackfill::UNSYNCED, vuln_evaluated: true, exposure_tier: 2, exposure_points: 10)
    findings!(host, "low", rule: "F1")
    expect(HostComplianceSummary.find(host.id).attributes.values_at("distribution", "vuln_evaluated", "exposure_tier")).to eq([ "unsynced", false, nil ])
  end

  it "offers the profile's distributions by name, then the hosts outside it and those not reported" do
    expect(described_class.options).to eq("Debian 13" => "debian-13", "Ubuntu 26.04 LTS" => "ubuntu-26.04", "Not in the fleet profile" => "not_in_profile", "Not reported" => "not_reported")
    expect(described_class.values.keys.map { |value| described_class.parse(value) }).to eq(described_class.values.keys)
    expect([ "Debian:13", "", nil, "debian-12" ].map { |value| described_class.parse(value) }).to all(be_nil)
    expect(described_class.values.keys.map { |value| described_class.condition(value) })
      .to eq([ "summaries.distribution = 'Debian:13'", "summaries.distribution = 'Ubuntu:26.04:LTS'", "summaries.distribution = 'other'", "summaries.distribution IS NULL" ])
    expect([ "Debian:13", "Ubuntu:26.04:LTS", "other", nil ].map { |d| described_class.slug_for(d) }).to eq(%w[debian-13 ubuntu-26.04 not_in_profile not_reported])
    expect([ described_class.release_name("ubuntu", "26.10"), described_class.release_name("", "1"), described_class.release_name("debian", nil) ]).to eq([ "Ubuntu 26.10", "Unknown 1", "Debian" ])
  end

  it "has the Risk table's source words for every advisory feed, and every profile names one of them" do
    expect(DistributionsHelper::ADVISORY_SOURCES.keys).to match_array(Advisories::Feeds::KEYS)
    expect(Ecosystems.supported.map { |profile| Ecosystems.feed(profile) }).to all(be_in(DistributionsHelper::ADVISORY_SOURCES.keys))
  end

  it "counts the active hosts per distribution from the summaries, for Data sources" do
    2.times { record_inventory(enrolled_host.first) }
    record_inventory(enrolled_host.first, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" })
    record_inventory(enrolled_host.first, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" })
    enrolled_host.first.tap { |host| record_inventory(host) }.then { |host| Host.where(id: host.id).update_all(enrollment_state: "retired") }
    enrolled_host # no inventory: in neither count
    expect(Ecosystems.host_counts).to eq("Debian:13" => 2, "Ubuntu:26.04:LTS" => 1, "unsynced" => 0)
    expect(TriageDataSources.active_os_counts).to eq([ "debian", "13" ] => 2, [ "ubuntu", "26.04" ] => 1, [ "ubuntu", "26.10" ] => 1)
  end
end
