require "rails_helper"

# Which VEX rows a host reads (ADR 0036 section 5, Amendment 1; UB-TRIAGE-SOURCE): each profile its own pockets, and the
# precedence rule when two pockets have a row, in Ruby (the views) and SQL (the chip), which must agree.
RSpec.describe UbuntuTriage::Pockets do
  def row(release, status) = TriageEntry.new(tracker: "ubuntu", release:, package: "acme", cve_id: "CVE-2026-7000", status:)

  it "reads only each profile's pockets" do
    expect(described_class.for_profile("Ubuntu:26.04:LTS", "resolute")).to eq(%w[resolute])
    expect(described_class.for_profile("Ubuntu:26.04:LTS+pro", "resolute")).to eq(%w[resolute esm-infra/resolute esm-apps/resolute])
    expect(described_class.for_profile("Ubuntu:26.04:LTS+pro-infra", "resolute")).to eq(%w[resolute esm-infra/resolute])
    expect(described_class.for_profile("Ubuntu:26.04:LTS+pro-apps", "resolute")).to eq(%w[resolute esm-apps/resolute])
    expect(described_class.for_profile(nil, "resolute")).to eq(%w[resolute])
    expect(UbuntuTriage.pro_pocket("esm-apps/resolute")).to eq("esm-apps")
    expect([ UbuntuTriage.pro_pocket("resolute"), UbuntuTriage.pro_pocket("fips/resolute") ]).to eq([ nil, nil ])
    expect(UbuntuTriage.release_of("esm-infra/resolute")).to eq("resolute")
  end

  it "lets the installed version's pocket decide, then the release's own row, then the less Ignorable" do
    resolute = row("resolute", "not_affected")
    apps = row("esm-apps/resolute", "released")
    infra = row("esm-infra/resolute", "needed")
    expect(described_class.pick([ apps, resolute ], "1.0-1")).to be(resolute)
    expect(described_class.pick([ resolute, apps ], "1.0-1ubuntu0.1~esm1")).to be(apps)
    expect(described_class.pick([ resolute, apps ], "1.0-1+esm2")).to be(apps)
    expect(described_class.pick([ apps, infra ], "1.0-1~esm1")).to be(infra) # two ESM pockets: the less Ignorable
    expect(described_class.pick([ apps, infra ], "1.0-1")).to be(infra)
    expect(described_class.pick([ apps ], "1.0-1")).to be(apps)
    expect(described_class.pick([], "1.0-1")).to be_nil
  end

  it "picks the same row in SQL as in Ruby" do
    cases = [ [ %w[resolute not_affected], %w[esm-apps/resolute released] ], [ %w[esm-apps/resolute released], %w[esm-infra/resolute needed] ],
              [ %w[esm-apps/resolute dne], %w[esm-infra/resolute deferred], %w[resolute ignored] ] ]
    versions = [ "1.0-1", "1.0-1~esm1", "1.0-1+esm3" ]
    cases.each_with_index do |rows, index|
      cve = "CVE-2026-#{7100 + index}"
      rows.each { |release, status| TriageEntry.create!(tracker: "ubuntu", release:, package: "acme", cve_id: cve, status:) }
      versions.each do |version|
        sql = "SELECT t.release FROM triage_entries t CROSS JOIN (SELECT #{TriageEntry.connection.quote(version)}::varchar AS installed_version) vulnerability_findings " \
              "WHERE t.cve_id = #{TriageEntry.connection.quote(cve)} ORDER BY #{described_class::PICK_SQL} LIMIT 1"
        in_sql = TriageEntry.connection.select_value(sql)
        in_ruby = described_class.pick(TriageEntry.where(cve_id: cve).to_a, version).release
        expect(in_sql).to eq(in_ruby), "#{cve} at #{version}"
      end
    end
    expect(UbuntuTriage::Import::CAUTION.sort).to eq(TriageEntry::UBUNTU_STATUSES.sort)
  end
end
