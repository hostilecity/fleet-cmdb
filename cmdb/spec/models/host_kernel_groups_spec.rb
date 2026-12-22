require "rails_helper"

# The merged kernel rows (#464): one per kernel release and architecture, its images and companions together. Counts are
# of distinct advisories beside the findings, whatever is loaded, and pages are HostFindingGroups' keyset pages on the
# release. The findings are put in the kernel section by hand, so that several releases have a row at once.
RSpec.describe HostKernelGroups do
  before { allow(VulnerabilityMatchJob).to receive(:perform_later) }

  let(:abis) { [ 22, 28, 31 ] }
  let(:host) do
    enrolled_host.first.tap do |host|
      record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }, kernel_version: "7.0.0-22-generic")
      report_packages(host, abis.flat_map { |abi| [ [ image(abi), "7.0.0-#{abi}.#{abi}", "linux-signed" ], [ modules(abi), "7.0.0-#{abi}.#{abi}", "linux" ] ] })
    end
  end
  let(:table) { VulnerabilityTriage::Applicability.for("Ubuntu:26.04:LTS") }

  def image(abi) = "linux-image-7.0.0-#{abi}-generic"
  def modules(abi) = "linux-modules-7.0.0-#{abi}-generic"
  def high = [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" } ]
  def scope = VulnerabilityFinding.active.where(host_id: host.id).joins(:advisory)
  def of(package, number) = scope.find_by!(package:, advisories: { advisory_id: "UBUNTU-CVE-2026-8400#{number}" })
  def rule(name) = VulnerabilityTriage::RULE_IDS.fetch(name)
  def groups(**) = described_class.new(scope, table:, host_id: host.id, **)

  # Four advisories, the last one high, fixed after every installed kernel.
  def import
    import_advisories(*(1..4).map { |i| osv_record(id: "UBUNTU-CVE-2026-8400#{i}", ecosystem: "Ubuntu:26.04:LTS", package: "linux", fixed: "7.0.0-40.40", severity: (high if i == 4)) })
    VulnerabilityMatcher.match!([ host.id ])
    scope.update_all(bucket: 1, bucket_rule: rule("K2"))
  end

  it "counts a release's distinct advisories and its findings, and loads every package's finding of the advisories it draws" do
    import
    of(modules(22), 3).destroy!
    of(image(22), 1).update_columns(bucket_rule: rule("K1")) # past the drawn ones: only a witness tells of it
    of(image(22), 2).update_columns(first_seen_at: 1.day.ago)
    all = groups(drawn_max: 2)
    row = all.groups.find { |group| group.release == "7.0.0-22-generic" }
    expect([ row.total, row.finding_total, row.counts.select { |_, n| n.positive? }, row.more, row.worst ]).to eq([ 4, 7, { "high" => 1, "unknown" => 3 }, 2, "high" ])
    expect(row.shown).to eq([ of(image(22), 4), of(modules(22), 4), of(image(22), 2), of(modules(22), 2) ]) # worst, then first seen on either
    expect(row.witnesses).to include(of(image(22), 1))
    expect(row.witnesses.size).to be <= 3 # at most one a package and rule
    expect([ row.packages, row.companions, row.merged?, row.installed_version(modules(22)) ]).to eq([ [ image(22), modules(22) ], [ modules(22) ], true, "7.0.0-22.22" ])
    expect([ all.package_count, all.finding_count, all.severity_counts ]).to eq([ 3, scope.count, { "high" => 3, "unknown" => 9 } ])
  end

  it "still names a package none of whose findings are drawn" do
    import
    scope.where(package: modules(22)).where.not(id: of(modules(22), 3).id).destroy_all
    row = groups(drawn_max: 1).groups.find { |group| group.release == "7.0.0-22-generic" }
    expect([ row.shown.map(&:package), row.packages ]).to eq([ [ image(22) ], [ image(22), modules(22) ] ])
  end

  it "pages the releases forwards and back by keyset, each once, with the totals of every page" do
    import
    of(modules(28), 1).destroy! # its image still has the advisory, so the rank does not move
    scope.where(package: [ image(31), modules(31) ], advisories: { advisory_id: "UBUNTU-CVE-2026-84001" }).destroy_all # one advisory fewer: last
    cursor = ->(value) { HostFindingGroups.cursor(value, :offenders) }
    first = groups(per_page: 1)
    second = groups(per_page: 1, after: cursor.call(first.next))
    third = groups(per_page: 1, after: cursor.call(second.next))
    expect([ first, second, third ].map { |page| page.groups.sole.release }).to eq(%w[7.0.0-22-generic 7.0.0-28-generic 7.0.0-31-generic])
    expect([ first, second, third ].map(&:finding_count).uniq).to eq([ scope.count ])
    expect([ first.previous, third.next ]).to eq([ nil, nil ])
    expect(groups(per_page: 1, before: cursor.call(third.previous)).groups.sole.release).to eq("7.0.0-28-generic")
    moved = groups(per_page: 1, after: cursor.call("0,0,0,0,0,0,zzz,amd64"))
    expect([ moved.notice, moved.groups.sole.release, moved.finding_count ]).to eq([ :moved, "7.0.0-22-generic", scope.count ])
  end

  it "keeps an architecture's packages apart, sends two statements, and has no row for no findings" do
    import
    of(modules(22), 1).update_columns(architecture: "arm64")
    sql = []
    ActiveSupport::Notifications.subscribed(->(*, payload) { sql << payload[:sql] unless payload[:name] == "SCHEMA" }, "sql.active_record") do
      expect(groups.groups.map { |group| [ group.release, group.architecture, group.finding_total ] }).to include([ "7.0.0-22-generic", "amd64", 7 ], [ "7.0.0-22-generic", "arm64", 1 ])
    end
    sql = sql.grep_v(/FROM "advisories"/)
    expect(sql.size).to eq(2)
    expect(sql).to all(include('"k" AS MATERIALIZED')) # the releases once, not once a finding (review of #507)
    none = described_class.new(scope.none, table:, host_id: host.id)
    expect([ none.groups, none.finding_count, none.package_count ]).to eq([ [], 0, 0 ])
  end

  it "leaves off a release whose findings went between its two statements" do
    import
    allow_any_instance_of(described_class).to receive(:read).and_wrap_original do |original, *arguments| # rubocop:disable RSpec/AnyInstance
      original.call(*arguments).tap { VulnerabilityFinding.where(package: [ image(28), modules(28) ]).delete_all }
    end
    expect(groups.groups.map(&:release)).to eq(%w[7.0.0-22-generic 7.0.0-31-generic])
  end
end
