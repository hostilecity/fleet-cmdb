require "rails_helper"
require Rails.root.join("script/benchmark/fleet_benchmark").to_s

# bin/benchmark seed with a Ubuntu share (UB-SEED, ADR 0036 section 12): each distribution's hosts are copied from a
# template of their own, built through the API, and a seed with no share is exactly what it was before. script/ is
# development tooling outside the coverage gate (spec_helper.rb); this spec runs the real seed at a small size.
RSpec.describe FleetBenchmark::Seed do
  SMALL = { hosts: 10, package_hosts: 6, task_hosts: 4, queued_tasks: 2 }.freeze

  # Rows in every table (a partitioned table with its partitions), as the seed leaves them. The per-rule fleet counts'
  # deltas and folded counts (UB-CIS-COUNTS, #415) are left out: how many rows they hold depends on how the writes were
  # batched and whether a fold ran, not on what the seed wrote; that they are right is checked against a recount.
  def row_counts
    tables = ApplicationRecord.connection.select_values(<<~SQL)
      SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition
        AND c.relname NOT IN ('schema_migrations', 'ar_internal_metadata', 'cis_rule_count_deltas', 'cis_rule_fleet_counts')
    SQL
    tables.to_h { |table| [ table, ApplicationRecord.connection.select_value("SELECT count(*) FROM #{ApplicationRecord.connection.quote_table_name(table)}") ] }
          .reject { |_, count| count.zero? }
  end

  def seed(**options) = expect { described_class.new(**SMALL, **options).call }.to output(/\[seed\] database:/).to_stdout

  def os_of(host_id) = HostInventory.find_by!(host_id:).stable.dig("os", "id")

  it "seeds exactly as before UB-SEED without a share" do
    seed
    # Every table's rows as the seed left them on ub-profile, before UB-SEED, with the same options.
    expect(row_counts).to eq(
      "advisories" => 150, "advisory_imports" => 1, "advisory_packages" => 150, "agent_credentials" => 11, "audit_entries" => 157, "chunk_evaluations" => 64,
      "chunk_matches" => 450, "cis_result_changes" => 104, "cis_results" => 781, "cis_rule_count_hosts" => 11, "cis_rule_versions" => 71, "cis_rules" => 71,
      "config_report_receipts" => 133,
      "config_snapshots" => 34, "evaluation_runs" => 2, "host_compliance_summaries" => 11, "host_configs" => 11, "host_inventories" => 11, "host_liveness" => 11,
      "host_package_sets" => 11, "host_status_events" => 133, "host_vulnerability_evaluations" => 11, "hosts" => 11, "inventory_report_receipts" => 133,
      "inventory_snapshots" => 67, "operators" => 1, "package_chunk_entries" => 800, "package_chunks" => 64, "package_report_receipts" => 133, "package_sets" => 2,
      "package_snapshots" => 25, "pending_refreshes" => 3, "task_batches" => 1, "tasks" => 10, "vulnerability_findings" => 3150
    )
    expect(CisRuleCounts.differences).to eq({}) # the seed writes with triggers on, so the kept counts are exact
    expect(Host.pluck(:tags).flatten.grep(/share/)).to eq([])
    expect(HostInventory.all.map { |i| i.stable.dig("os", "id") }.uniq).to eq([ "debian" ])
    expect(FleetBenchmark.shares).to eq(ubuntu_share: 0, pro_share: 0)
  end

  it "keeps each host's package set and findings as before without a share (content digest, with variants)" do
    seed(package_variants: 3)
    # md5 over every host's name, package set hash and findings (advisory, package), as ub-profile's seed gave them.
    digest = ApplicationRecord.connection.select_value(<<~SQL)
      SELECT md5(string_agg(h.name || ':' || encode(ps.content_hash, 'hex') || ':' ||
                 coalesce((SELECT string_agg(a.advisory_id || '/' || f.package, ',' ORDER BY a.advisory_id, f.package)
                           FROM vulnerability_findings f JOIN advisories a ON a.id = f.advisory_id WHERE f.host_id = h.id), ''), ';' ORDER BY h.name))
      FROM hosts h JOIN host_package_sets hps ON hps.host_id = h.id JOIN package_sets ps ON ps.id = hps.package_set_id
    SQL
    expect(digest).to eq("06202c9d08a30e6498160846a3b07b4c")
  end

  # With the Pro facts in the manifest (as UB-AGENT-EVIDENCE will add them), the stored facts tell a Pro host from a
  # plain Ubuntu one, so a host copied from the wrong template fails here (review of #422).
  it "copies every Pro host from the Pro template and every plain Ubuntu host from the Ubuntu one" do
    data = YAML.safe_load_file(ConfigManifest::PATH)
    data["facts"] += [ { "key" => "pro.attached", "type" => "boolean", "since" => 1, "description" => "Pro attached.", "example" => false },
                       { "key" => "pro.services", "type" => "string_list", "since" => 1, "description" => "Pro services.", "max_items" => 8, "example" => [] } ]
    file = Rails.root.join("tmp/ub-seed-manifest-#{SecureRandom.hex(4)}.yml")
    file.write(YAML.dump(data))
    allow(ConfigManifest).to receive(:current).and_return(ConfigManifest.load(file))
    seed(hosts: 20, package_hosts: 4, ubuntu_share: 50, pro_share: 40)
    seen = Host.where("name LIKE 'bench-%'").map do |host|
      distribution = FleetSimulator::Phase2.distribution(host.name.delete_prefix("bench-").to_i, ubuntu_share: 50, pro_share: 40)
      facts = HostConfig.find_by!(host_id: host.id).facts
      stored = facts.dig("pro.attached", "value")
      expect([ host.name, stored ]).to eq([ host.name, { debian: nil, ubuntu: false, ubuntu_pro: true }.fetch(distribution) ])
      expect(facts.dig("pro.services", "value")).to eq(%w[esm-apps esm-infra]) if distribution == :ubuntu_pro
      snapshots = ConfigSnapshot.where(host_id: host.id).map { |s| s.facts.dig("pro.attached", "value") }.uniq
      expect([ host.name, snapshots ]).to eq([ host.name, [ stored ] ])
      distribution
    end
    expect(seen.tally).to eq(debian: 11, ubuntu: 6, ubuntu_pro: 4)
  ensure
    FileUtils.rm_f(file) if file
  end

  it "upgrades a Ubuntu variant's packages as Ubuntu rebuilds, a Debian one's as before" do
    expect(described_class.upgraded("3.5.5-1ubuntu3.8", :ubuntu)).to eq("3.5.5-1ubuntu3.9")
    expect(described_class.upgraded("1.4-1ubuntu0.1", :ubuntu)).to eq("1.4-1ubuntu0.2")
    expect(described_class.upgraded("7.0.0-44.44", :ubuntu)).to eq("7.0.0-44.44build1")
    expect(described_class.upgraded("2.0-1", :debian)).to eq("2.0-1+b1")
  end

  it "seeds half the hosts as Ubuntu 26.04 from their own template, with their own advisories, packages and CIS results" do
    seed(ubuntu_share: 50, pro_share: 50, package_variants: 3)
    hosts = Host.where("name LIKE 'bench-%'").order(:name).to_a
    expect(hosts.size).to eq(11) # host 0, the Debian template, then 10
    expect(FleetBenchmark.shares).to eq(ubuntu_share: 50, pro_share: 50)
    expected = hosts.to_h { |h| [ h.name, h.name.delete_prefix("bench-").to_i.then { |i| FleetSimulator::Phase2.distribution(i, ubuntu_share: 50, pro_share: 50) } ] }
    expect(expected.values.tally).to eq(debian: 6, ubuntu: 3, ubuntu_pro: 2)
    hosts.each do |host|
      ubuntu = expected.fetch(host.name) != :debian
      expect(os_of(host.id)).to eq(ubuntu ? "ubuntu" : "debian")
      expect(HostVulnerabilityEvaluation.find_by!(host_id: host.id).ecosystem).to eq(ubuntu ? "Ubuntu:26.04:LTS" : "Debian:13")
      expect(InventorySnapshot.where(host_id: host.id).map { |s| s.stable.dig("os", "id") }.uniq).to eq([ ubuntu ? "ubuntu" : "debian" ])
      # Each host's findings come from its own ecosystem's advisories only.
      ecosystems = AdvisoryPackage.where(advisory_id: VulnerabilityFinding.where(host_id: host.id).select(:advisory_id)).distinct.pluck(:ecosystem)
      expect(ecosystems - [ FleetSimulator::Phase2::UBUNTU_PRO ]).to eq(ubuntu ? [ "Ubuntu:26.04:LTS" ] : [ "Debian:13" ]) if host.name <= "bench-0000006"
      # Each host's own rules are evaluated (UB-CIS); the other distribution's never apply to it.
      own, other = CisResult.where(host_id: host.id).includes(:cis_rule_version)
                            .partition { |r| r.cis_rule_version.applies_to.any? { |p| p["distribution"] == (ubuntu ? "ubuntu" : "debian") } }
      expect(own.map(&:result)).to include("pass")
      expect(other.map(&:result).uniq - [ "not_applicable" ]).to eq([])
      # The Pro facts are reported; the server ignores them until UB-AGENT-EVIDENCE adds them to the manifest.
      expect(HostConfig.find_by!(host_id: host.id).ignored_keys).to include("pro.attached", "pro.services") if ubuntu
    end
    ubuntu_set = HostPackageSet.find_by!(host_id: hosts.find { |h| expected[h.name] == :ubuntu }.id).package_set_id
    names = PackageStore.packages(ubuntu_set).map(&:name)
    expect(names).to include("linux-image-7.0.0-44-generic", "linux-modules-7.0.0-44-generic", "base-files", "simpkg-0000")
    expect(PackageStore.packages(ubuntu_set).find { |p| p.name == "simpkg-0000" }.version).to eq("1.4-1ubuntu0.1")
    expect(Host.where(name: "bench-0000000").pick(:tags)).to eq(%w[benchmark ubuntu-share-50 pro-share-50])
    ubuntu_sets = HostPackageSet.where(host_id: hosts.select { |h| expected[h.name] != :debian }.map(&:id)).distinct.pluck(:package_set_id)
    expect(ubuntu_sets.size).to be > 1
    expect(ubuntu_sets.flat_map { |id| PackageStore.packages(id).map(&:version) }.grep(/\+b1\z/)).to eq([])
  end

  it "adds Ubuntu benchmark advisories under the same CVE ids, and refuses shares out of range" do
    seed(hosts: 4, package_hosts: 2, ubuntu_share: 100, advisories_per_source: 1)
    expect(Advisory.where("advisory_id LIKE 'BENCH-U-%'").count).to eq(300)
    expect(Advisory.find_by!(advisory_id: "BENCH-U-001-00").aliases).to eq(Advisory.find_by!(advisory_id: "BENCH-001-00").aliases)
    expect(Host.where("name LIKE 'bench-%'").map { |h| os_of(h.id) }.tally).to eq("debian" => 1, "ubuntu" => 4) # the Debian template, then all Ubuntu
    expect { described_class.new(ubuntu_share: 101) }.to raise_error(ArgumentError, /from 0 to 100/)
    expect { described_class.new(pro_share: 10) }.to raise_error(ArgumentError, /needs --ubuntu-share/)
  end

  it "sends each seeded host its own distribution's reports" do
    payloads = FleetBenchmark::Payloads.new(ubuntu_share: 50, pro_share: 100)
    expect([ payloads.distribution(1), payloads.distribution(2) ]).to eq(%i[debian ubuntu_pro])
    expect(payloads.inventory(2).fetch("os")).to include("id" => "ubuntu", "version_id" => "26.04")
    expect(payloads.inventory(2, kernel: 3).fetch("kernel_version")).to eq("7.0.0-47-generic")
    expect(payloads.config(2).dig("facts", "pro.services", "value")).to eq(%w[esm-apps esm-infra])
    expect(payloads.config(1)["facts"]).not_to have_key("pro.attached")
    expect(payloads.config(2, distribution: :ubuntu).dig("facts", "pro.attached", "value")).to be(false)
    expect(payloads.packages(1)["packages"].size).to eq(800)
  end
end
