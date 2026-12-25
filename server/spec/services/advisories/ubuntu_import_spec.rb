require "rails_helper"

# Canonical's OSV archive as the second advisory feed (UB-OSV, ADR 0036 section 4), over UB-SPIKE's real records
# (spec/fixtures/ubuntu/osv, CC BY-SA 4.0): only Ubuntu:26.04:LTS and Ubuntu:Pro:26.04:LTS are kept, LSN records are
# skipped and counted, severity and CVE ids follow ADR 0011 and UB-CVE-IDS, refused records are counted per ecosystem,
# and a Ubuntu import never changes a Debian advisory, nor the reverse.
RSpec.describe "Advisories::Import of the Ubuntu feed" do
  let(:fixture_ids) do
    %w[USN-8477-1 UBUNTU-CVE-2016-9843 UBUNTU-CVE-2011-2896 USN-9386-1 UBUNTU-CVE-2015-7837 UBUNTU-CVE-2022-50999 LSN-0122-1
       UBUNTU-CVE-2014-1686]
  end

  def archive(ids = fixture_ids, extra = {})
    ubuntu_archive(ids.to_h { |id| [ "osv/#{id.start_with?('USN') ? 'usn' : id.start_with?('LSN') ? 'lsn' : 'cve'}/#{id}.json", ubuntu_fixture(id) ] }.merge(extra))
  end

  def import_ubuntu(path, full: true, origin: "feed", **)
    feed = Advisories::Feeds.for("ubuntu")
    Advisories::Import.new(origin:, source: "security-metadata.example.lan/osv/osv-all.tar.xz", full:, feed: "ubuntu", **)
                      .call(Advisories::Feeds.reader(feed, path), time_limit: feed.time_limit)
  end

  before do
    allow(VulnerabilityMatchJob).to receive(:after_import)
    allow(ComplianceSummaryRecountJob).to receive(:after_import)
  end

  it "keeps only 26.04's records, skips and counts the Livepatch notice, and attributes the import to the Ubuntu feed" do
    import = import_ubuntu(archive).import
    expect(import).to have_attributes(feed: "ubuntu", state: "succeeded", ecosystems: %w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS])
    expect(import.counts).to include("records" => 8, "created" => 7, "skipped_lsn" => 1, "malformed" => 0, "oversized" => 0,
                                     "by_ecosystem" => { "Ubuntu:26.04:LTS" => 6, "Ubuntu:Pro:26.04:LTS" => 1 })
    expect(Advisory.pluck(:advisory_id)).to match_array(fixture_ids - %w[LSN-0122-1])
    expect(AdvisoryPackage.distinct.pluck(:ecosystem)).to match_array(%w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS]) # no 24.04 or 20.04 entry
    expect(AdvisoryPackage.where(ecosystem: "Ubuntu:26.04:LTS", package: "tar").sole.fixed_version).to eq("1.35+dfsg-4ubuntu0.1")
    expect(AdvisoryPackage.where(advisory_id: Advisory.find_by(advisory_id: "USN-9386-1")).pluck(:ecosystem, :package, :fixed_version))
      .to eq([ [ "Ubuntu:Pro:26.04:LTS", "node-postcss", "8.5.8+~cs9.3.30-1ubuntu0.1~esm1" ] ])
    expect(AdvisoryPackage.where(advisory_id: Advisory.find_by(advisory_id: "UBUNTU-CVE-2015-7837")).count).to eq(15) # every 26.04 kernel source
    expect(Advisory.find_by(advisory_id: "UBUNTU-CVE-2022-50999").withdrawn_reason).to eq("withdrawn")
    entry = AuditEntry.where(action: "advisory.imported").sole
    expect(entry.changeset).to include("feed" => "ubuntu")
  end

  it "takes the CVSS v3 vector first, else Ubuntu's priority with negligible as low, keeping the raw value" do
    import_ubuntu(archive)
    expect(Advisory.find_by(advisory_id: "UBUNTU-CVE-2016-9843")).to have_attributes(severity: "critical", severity_raw: start_with("CVSS:3.1/"))
    expect(Advisory.find_by(advisory_id: "UBUNTU-CVE-2011-2896")).to have_attributes(severity: "medium", severity_raw: "Ubuntu: medium")
    expect(Advisory.find_by(advisory_id: "USN-8477-1")).to have_attributes(severity: "unknown", severity_raw: nil) # USN records carry none
    negligible = ubuntu_fixture("UBUNTU-CVE-2014-1686").merge("severity" => [ { "type" => "Ubuntu", "score" => "negligible" } ])
    import_ubuntu(archive([], "osv/cve/UBUNTU-CVE-2014-1686.json" => negligible.merge("modified" => "2026-12-07T00:00:00Z")), full: false)
    expect(Advisory.find_by(advisory_id: "UBUNTU-CVE-2014-1686")).to have_attributes(severity: "low", severity_raw: "Ubuntu: negligible")
  end

  # UB-CVE-IDS's rule over UB-SPIKE's real USN: its upstream names UBUNTU-CVE-2026-5704, which joins CVE-2026-5704.
  it "gives a USN the CVE ids its upstream names, as every site reads them" do
    import_ubuntu(archive)
    usn = Advisory.find_by(advisory_id: "USN-8477-1")
    expect(usn.aliases).to eq([ "UBUNTU-CVE-2026-5704" ])
    expect(AdvisoryCves.of(usn.advisory_id, usn.aliases)).to eq([ "CVE-2026-5704" ])
    expect(ActiveRecord::Base.connection.select_value(
      ActiveRecord::Base.sanitize_sql_array([ "SELECT advisory_cve_ids(?, ARRAY[?]::varchar[])", usn.advisory_id, usn.aliases ])
    )).to eq("{CVE-2026-5704}")
  end

  it "never changes, sweeps or withdraws a Debian advisory, and a Debian import leaves Ubuntu's alone", withdrawal_guard: { share: 1.0, min_records: 0 } do
    debian = import_advisories(osv_record(id: "DSA-7-1"), full: true, origin: "feed").import
    stored = Advisory.find_by(advisory_id: "DSA-7-1").attributes
    # A Ubuntu archive that carries a record with a Debian advisory's id and Debian's ecosystem changes nothing of it.
    hostile = ubuntu_fixture("USN-8477-1").merge("id" => "DSA-7-1", "modified" => "2026-12-07T00:00:00Z")
    hostile["affected"] += [ { "package" => { "ecosystem" => "Debian:13", "name" => "openssl" }, "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" } ] } ] } ]
    result = import_ubuntu(archive(fixture_ids, "osv/usn/DSA-7-1.json" => hostile))
    expect(result.import.counts["other_feed"]).to eq(1)
    expect(Advisory.find_by(advisory_id: "DSA-7-1").attributes).to eq(stored)
    expect(AdvisoryPackage.where(ecosystem: "Debian:13").count).to eq(1)
    expect(result.changed_packages.keys).to all(start_with("Ubuntu:"))

    ubuntu_rows = Advisory.where.not(advisory_id: "DSA-7-1").order(:id).pluck(:advisory_id, :updated_at, :withdrawn_at)
    ubuntu_fresh = Advisories::Freshness.statuses.find { |s| s.ecosystem == "Ubuntu:26.04:LTS" }.updated_at
    later = import_advisories(osv_record(id: "DSA-8-1"), full: true, origin: "feed")
    expect(later.import.feed).to eq("debian")
    expect(later.changed_packages.keys).to eq([ "Debian:13" ])
    expect(Advisory.where.not(advisory_id: %w[DSA-7-1 DSA-8-1]).order(:id).pluck(:advisory_id, :updated_at, :withdrawn_at)).to eq(ubuntu_rows)
    expect(Advisories::Freshness.statuses.find { |s| s.ecosystem == "Ubuntu:26.04:LTS" }.updated_at).to eq(ubuntu_fresh)
    expect(debian.feed).to eq("debian")
  end

  it "keeps a new record's Ubuntu entries and drops its Debian ones, and counts a Debian-only record as another ecosystem's" do
    both = ubuntu_fixture("USN-8477-1").merge("id" => "USN-9-1")
    both["affected"] += [ { "package" => { "ecosystem" => "Debian:13", "name" => "tar" }, "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" } ] } ] } ]
    result = import_ubuntu(archive([], "osv/usn/USN-9-1.json" => both, "osv/x/DSA-9-1.json" => osv_record(id: "DSA-9-1")), full: false)
    expect(result.import.counts).to include("created" => 1, "skipped" => 1)
    expect(result.import.counts).not_to have_key("other_feed")
    expect(AdvisoryPackage.pluck(:ecosystem, :package)).to eq([ [ "Ubuntu:26.04:LTS", "tar" ] ])
  end

  # Data from before the feeds were split could hold an advisory with packages of both feeds' ecosystems: a Ubuntu full
  # import never sweeps it, since that would resolve Debian findings.
  it "never sweeps an advisory that also has another feed's packages", withdrawal_guard: { share: 1.0, min_records: 0 } do
    shared = Advisory.create!(advisory_id: "UBUNTU-CVE-2020-1", source: "old.zip", severity: "low", modified_at: Time.utc(2026, 1, 1))
    events = [ { "introduced" => "0" } ]
    AdvisoryPackage.create!(advisory: shared, ecosystem: "Ubuntu:26.04:LTS", package: "tar", ranges: [ events ])
    AdvisoryPackage.create!(advisory: shared, ecosystem: "Debian:13", package: "tar", ranges: [ events ])
    alone = Advisory.create!(advisory_id: "UBUNTU-CVE-2020-2", source: "old.zip", severity: "low", modified_at: Time.utc(2026, 1, 1))
    AdvisoryPackage.create!(advisory: alone, ecosystem: "Ubuntu:26.04:LTS", package: "tar", ranges: [ events ])
    result = import_ubuntu(archive(%w[USN-8477-1]))
    expect(result.import.counts["absent"]).to eq(1)
    expect(alone.reload.withdrawn_reason).to eq("absent")
    expect(shared.reload.withdrawn_at).to be_nil
  end

  it "withdraws absent advisories per ecosystem, and refuses an archive with few records for Ubuntu:26.04:LTS (the guard)" do
    import_ubuntu(archive)
    newer = ubuntu_fixture("USN-8477-1").merge("modified" => "2026-12-08T00:00:00Z") # newer than every stored record
    few = -> { archive([], "osv/usn/USN-8477-1.json" => newer) }
    expect { import_ubuntu(few.()) }.to raise_error(Advisories::Import::WithdrawalsRefused, /4 of 5 current Ubuntu:26.04:LTS advisories/) do |e|
      expect(e.withdrawals).to eq("Ubuntu:26.04:LTS" => { "withdraw" => 4, "current" => 5, "records" => 1 })
    end
    expect(Advisory.current.count).to eq(6) # unchanged: nothing written
    result = import_ubuntu(few.(), allowed_withdrawals: { "Ubuntu:26.04:LTS" => 4 })
    expect(result.import.counts["absent"]).to eq(4)
    expect(Advisory.find_by(advisory_id: "USN-9386-1").withdrawn_at).to be_nil # Ubuntu:Pro:26.04:LTS had no record here: not swept
  end

  it "counts a refused record per kept ecosystem it names, and skips the absent sweep" do
    small = Advisories::TarXzReader::UBUNTU_OSV.with(record_bytes: 16.kilobytes)
    stub_const("Advisories::TarXzReader::UBUNTU_OSV", small)
    import_ubuntu(archive(%w[USN-8477-1 UBUNTU-CVE-2016-9843]))
    path = archive(%w[USN-8477-1], "osv/cve/UBUNTU-CVE-2015-7837.json" => ubuntu_fixture("UBUNTU-CVE-2015-7837"), "osv/cve/broken.json" => "{\"id\": \"UBUNTU-CVE-1\", \"affected\": [{\"package\": {\"ecosystem\": \"Ubuntu:Pro:26.04:LTS\"")
    result = import_ubuntu(path)
    expect(result.import.counts).to include("malformed" => 2, "oversized" => 1, "absent" => 0,
                                            "malformed_by_ecosystem" => { "Ubuntu:26.04:LTS" => 2, "Ubuntu:Pro:26.04:LTS" => 1 }) # broken.json is cut off after Pro, and may name 26.04 too (#485)
    expect(Advisory.find_by(advisory_id: "UBUNTU-CVE-2016-9843").withdrawn_at).to be_nil # not swept while a record was refused
    statuses = Advisories::Freshness.statuses
    expect(statuses.find { |s| s.ecosystem == "Ubuntu:26.04:LTS" }.refused).to eq(2)
    expect(statuses.find { |s| s.ecosystem == "Debian:13" }.refused).to eq(0)
    expect(Advisories::Freshness.refused_counts).to eq("ubuntu" => { "Ubuntu:26.04:LTS" => 2, "Ubuntu:Pro:26.04:LTS" => 1 })
  end

  it "stores nothing for a decompression bomb or past the time limit, and never yields a ../ entry" do
    import_ubuntu(archive(%w[USN-8477-1]))
    stub_const("Advisories::TarXzReader::UBUNTU_OSV", Advisories::TarXzReader::UBUNTU_OSV.with(total_bytes: 1.megabyte))
    bomb = tar_xz_file(tar_member("osv/cve/UBUNTU-CVE-2016-9843.json", JSON.generate(ubuntu_fixture("UBUNTU-CVE-2016-9843"))), tar_member("osv/zeros.bin", "\0" * 2.megabytes))
    expect { import_ubuntu(bomb) }.to raise_error(Advisories::Unreadable, /decompresses to more than/)
    expect(Advisory.pluck(:advisory_id)).to eq([ "USN-8477-1" ])

    escape = tar_xz_file(tar_member("../osv/cve/UBUNTU-CVE-2016-9843.json", JSON.generate(ubuntu_fixture("UBUNTU-CVE-2016-9843"))))
    result = import_ubuntu(escape, full: false)
    expect(result.import.counts).to include("records" => 0, "skipped_unsafe_paths" => 1)
    expect(Advisory.pluck(:advisory_id)).to eq([ "USN-8477-1" ])

    feed = Advisories::Feeds.for("ubuntu")
    expect do
      Advisories::Import.new(origin: "feed", source: "x", full: true, feed: "ubuntu").call(Advisories::Feeds.reader(feed, archive), time_limit: 0)
    end.to raise_error(Advisories::Unreadable, /took longer than 0 minutes/)
    expect(Advisory.count).to eq(1)
  end

  it "attributes an upload to its records' feed, and refuses one with records of both feeds" do
    upload = ->(*records) { Advisories::Import.new(origin: "file", source: "up.zip").call(Advisories::Reader.new(osv_directory(*records))) }
    expect(upload.(ubuntu_fixture("USN-8477-1")).import.feed).to eq("ubuntu")
    expect(upload.(osv_record(id: "DSA-1-1")).import.feed).to eq("debian")
    expect(upload.(osv_record(id: "DSA-2-1", ecosystem: "Debian:11")).import.feed).to be_nil # nothing for either feed
    expect { upload.(osv_record(id: "DSA-3-1"), ubuntu_fixture("USN-9386-1")) }
      .to raise_error(Advisories::Unreadable, "up.zip has records for both Debian and Ubuntu; split it into one file per distribution, so nothing was imported")
    mixed = osv_record(id: "DSA-4-1").tap { |r| r["affected"] << { "package" => { "ecosystem" => "Ubuntu:26.04:LTS", "name" => "tar" } } }
    expect { upload.(mixed) }.to raise_error(Advisories::Unreadable, /has records for both/)
    # A record with no package of either feed's ecosystems that rewrites a stored advisory takes the stored one's feed.
    stored_again = ubuntu_fixture("USN-8477-1").merge("modified" => "2027-01-01T00:00:00Z", "affected" => [])
    expect(upload.(stored_again).import.feed).to eq("ubuntu")
    expect(Advisory.where(advisory_id: %w[DSA-3-1 DSA-4-1])).to be_empty
    expect { Advisories::Import.new(feed: "suse") }.to raise_error(ArgumentError, /unknown advisory feed/)
  end

  # Blocking finding 2 of the review of #423: a batch is stored once its records hold BATCH_EVENTS range events, so a few
  # heavy records never pile up 500 at a time.
  it "stores a batch by the range events its records hold as well as by count" do
    stub_const("Advisories::Import::BATCH_EVENTS", 100)
    heavy = ->(i) { { "id" => "USN-#{i}-1", "modified" => "2026-12-01T00:00:00Z",
                      "affected" => Array.new(60) { |n| { "package" => { "ecosystem" => "Ubuntu:26.04:LTS", "name" => "pkg#{n}" }, "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" } ] } ] } } } }
    light = ->(i) { ubuntu_fixture("USN-8477-1").merge("id" => "USN-9#{i}-1") }
    sizes = []
    allow_any_instance_of(Advisories::Import).to receive(:store).and_wrap_original { |original, batch| sizes << batch.size; original.call(batch) }
    entries = { "osv/a.json" => light.(1), "osv/b.json" => light.(2), "osv/c.json" => heavy.(3), "osv/d.json" => heavy.(4), "osv/e.json" => light.(3) }
    result = import_ubuntu(archive([], entries), full: false)
    expect(sizes).to eq([ 3, 1, 1 ]) # two light ones and the first heavy one reach 120 events; then each heavy one; the rest at the end
    expect(result.import.counts["created"]).to eq(5)
    expect(AdvisoryPackage.count).to eq(123)
  end

  # Owner item 5 of #423: the largest values estimate is recorded, and logged past VALUES_WATCH.
  it "records the largest record's values estimate, and warns when it nears the cap" do
    stub_const("Advisories::Import::VALUES_WATCH", 10)
    allow(Rails.logger).to receive(:warn).and_call_original
    result = import_ubuntu(archive(%w[USN-8477-1]), full: false)
    expect(result.import.counts["largest_values"]).to be > 10
    expect(Rails.logger).to have_received(:warn).with(/its largest record has about \d+ JSON values, near the reader's cap/)
  end

  # Review of #423: the changed-source set is what grew with the archive. Past Changed::LIMIT names in an ecosystem it
  # lists the ecosystem as all changed, an explicit state and no package name (third review), which re-matching reads as
  # every chunk on the profiles reading it.
  describe "the changed-source set" do
    let(:many) { ->(n) { { "id" => "USN-1-1", "modified" => "2026-12-01T00:00:00Z", "affected" => Array.new(n) { |k| { "package" => { "ecosystem" => "Ubuntu:26.04:LTS", "name" => "pkg#{k}" } } } } } }

    it "keeps the names up to the limit" do
      stub_const("Advisories::Import::Changed::LIMIT", 3)
      result = import_ubuntu(archive([], "osv/a.json" => many.(3)), full: false)
      expect(result.changed_packages).to eq("Ubuntu:26.04:LTS" => %w[pkg0 pkg1 pkg2])
      expect(result.all_changed).to eq([])
      expect(result.import.counts).not_to have_key("all_changed")
      expect(VulnerabilityMatchJob).to have_received(:after_import).with({ "Ubuntu:26.04:LTS" => %w[pkg0 pkg1 pkg2] }, [])
    end

    it "marks the ecosystem all changed past the limit, and re-matching then reads every chunk on it" do
      stub_const("Advisories::Import::Changed::LIMIT", 3)
      result = import_ubuntu(archive([], "osv/a.json" => many.(4), "osv/b.json" => many.(1).merge("id" => "USN-2-1", "affected" => [ { "package" => { "ecosystem" => "Ubuntu:Pro:26.04:LTS", "name" => "tar" } } ])), full: false)
      expect(result.changed_packages).to eq("Ubuntu:Pro:26.04:LTS" => [ "tar" ])
      expect(result.all_changed).to eq([ "Ubuntu:26.04:LTS" ])
      expect(result.import.counts["all_changed"]).to eq([ "Ubuntu:26.04:LTS" ])
      expect(result.import.changed_packages).to eq("Ubuntu:Pro:26.04:LTS" => [ "tar" ])
      expect(VulnerabilityMatchJob).to have_received(:after_import).with({ "Ubuntu:Pro:26.04:LTS" => [ "tar" ] }, [ "Ubuntu:26.04:LTS" ])
      expect(VulnerabilityMatcher::Chunks.entries_of(VulnerabilityMatcher::Chunks::ALL, "Ubuntu:26.04:LTS", false).to_sql).not_to include("COALESCE")
      expect(VulnerabilityMatcher::Chunks.entries_of([ "*" ], "Ubuntu:26.04:LTS", false).to_sql).to include("COALESCE") # a name, never every entry
    end
  end

  it "counts an LSN record that names no kept ecosystem as another release's" do
    lsn = ubuntu_fixture("LSN-0122-1")
    lsn["affected"].each { |a| a["package"]["ecosystem"] = "Ubuntu:Pro:24.04:LTS" }
    result = import_ubuntu(archive([], "osv/lsn/LSN-0122-1.json" => lsn), full: false)
    expect(result.import.counts).to include("skipped" => 1, "skipped_lsn" => 0, "malformed" => 0)
  end
end
