require "rails_helper"

# Ubuntu's VEX import (UB-TRIAGE-SOURCE #385, UB-S12, UB-S13; ADR 0036 sections 4 and 5): per pocket, source package and CVE,
# over UB-SPIKE's fixtures; the truncation guard per pocket; decompression capped by the bounded reader; Debian's tracker
# rows and its import never touched.
RSpec.describe UbuntuTriage::Import do
  let(:fixtures) { vex_archive(vex_fixture_entries) }

  def ubuntu_rows = TriageEntry.where(tracker: "ubuntu").order(:release, :package, :cve_id).pluck(:release, :package, :cve_id, :status)

  def doc(cve, status, package: "acme", version: "1.0-1", distro: "resolute", **)
    vex_document(vex_statement(cve, status, [ vex_purl(package, version, distro:) ], **))
  end

  it "stores each pocket's rows from the CVE documents, skips USN documents, and audits the import" do
    import = import_ubuntu_triage(fixtures)
    expect(import).to have_attributes(tracker: "ubuntu", state: "succeeded", releases: %w[esm-apps/resolute esm-infra/resolute resolute], origin: "file")
    expect(import.counts).to include("documents" => 14, "skipped_usn" => 2, "binary_only" => 1, "malformed" => 0, "repeated" => 0, "conflicting" => 0)
    expect(import.counts["releases"]["resolute"]).to include("stored" => 0, "in_file" => 78, "added" => 78, "outcome" => "replaced")
    expect(import.counts["releases"]["esm-infra/resolute"]).to include("in_file" => 0, "outcome" => "replaced") # none yet: main is in standard maintenance
    expect(TriageEntry.where(tracker: "ubuntu").group(:release).count).to eq("resolute" => 78, "esm-apps/resolute" => 3)
    expect(TriageEntry.find_by(tracker: "ubuntu", package: "node-postcss")).to have_attributes(release: "esm-apps/resolute", status: "not_affected", pro_pocket: "esm-apps",
                                                                                              urgency: nil, no_dsa: false)
    expect(TriageEntry.find_by(tracker: "ubuntu", package: "tar", cve_id: "CVE-2026-5704")).to have_attributes(status: "released", pro_pocket: nil)
    audit = AuditEntry.where(action: Audit::Actions::ADVISORY_TRIAGE_IMPORTED).sole
    expect(audit.changeset).to include("tracker" => "ubuntu", "origin" => "file", "source" => "vex-all.tar.xz")
    # Every CVE added is handed to the daily re-triage, as Ubuntu's.
    changes = TriageSignalChange.where(kind: "tracker")
    expect(changes.distinct.pluck(:tracker)).to eq([ "ubuntu" ])
    expect(changes.pluck(:cve_id)).to include("CVE-2011-3727", "CVE-2023-44270")
  end

  it "never touches Debian's rows or pending changes, and a Debian import never touches Ubuntu's" do
    TriageEntry.create!(tracker: "debian", release: "trixie", package: "tar", cve_id: "CVE-2026-5704", status: "open")
    TriageSignalChange.record!(:kev, cve_ids: [ "CVE-2026-5704" ])
    TriageSignalChange.connection.execute("INSERT INTO triage_signal_changes (id, kind, tracker, cve_id, created_at) VALUES " \
                                          "(#{TriageSignalChange::NEXT_ID}, 'tracker', 'debian', 'CVE-2026-5704', now())")
    import_ubuntu_triage(fixtures)
    expect(TriageEntry.where(tracker: "debian").pluck(:release, :package, :status)).to eq([ %w[trixie tar open] ])
    # One row per kind and tracker: Debian's and Ubuntu's change of the same CVE both wait, and KEV's still coalesces.
    expect(TriageSignalChange.where(cve_id: "CVE-2026-5704").pluck(:kind, :tracker).sort_by(&:to_s)).to eq([ [ "kev", nil ], %w[tracker debian], %w[tracker ubuntu] ])
    TriageSignalChange.record!(:kev, cve_ids: [ "CVE-2026-5704" ])
    expect(TriageSignalChange.where(kind: "kev").count).to eq(1)

    stored = ubuntu_rows
    import_triage(tracker_document("tar" => { "CVE-2026-5704" => { "trixie" => tracker_release(status: "resolved", fixed_version: "1.35+dfsg-4") } }), releases: %w[trixie])
    expect(ubuntu_rows).to eq(stored)
    expect(TriageEntry.where(tracker: "debian").pluck(:status)).to eq([ "resolved" ])
  end

  it "holds back a pocket the archive would truncate, against its own count, and takes an exact allowance" do
    stub_const("#{described_class}::CHANGE_FLOOR", 0)
    many = (1..20).to_h { |i| [ "vex/cve/2026/CVE-2026-#{1000 + i}.json", doc("CVE-2026-#{1000 + i}", "affected") ] }
    pro = { "vex/cve/2026/CVE-2026-2000.json" => doc("CVE-2026-2000", "fixed", distro: "esm-apps/resolute", version: "1.0-1~esm1") }
    import_ubuntu_triage(vex_archive(many.merge(pro)))
    import = import_ubuntu_triage(vex_archive(many.first(5).to_h)) # 15 of 20 resolute rows and the one esm-apps row gone
    expect(import.state).to eq("held_back")
    expect(import.releases).to eq(%w[esm-infra/resolute])
    expect(import.reason).to eq("the archive would drop 1 of 1 stored esm-apps/resolute entries and drop 15 of 20 stored resolute entries, so those pockets keep their previous data")
    expect(TriageEntry.where(tracker: "ubuntu").count).to eq(21)
    expect(AuditEntry.where(action: Audit::Actions::ADVISORY_TRIAGE_IMPORT_HELD_BACK).sole.changeset["tracker"]).to eq("ubuntu")
    expect(DebianTriage::Freshness.statuses.find { |s| s.tracker == "ubuntu" }.updated_at).to be_within(1.second).of(TriageImport.where(state: "succeeded").sole.finished_at)

    partial = import_ubuntu_triage(vex_archive(many.first(5).to_h), allowed_drops: { "resolute" => 15 }) # a ceiling: esm-apps may drop none
    expect(partial).to have_attributes(state: "held_back", releases: %w[esm-infra/resolute resolute])
    expect(import_ubuntu_triage(vex_archive(many.first(5).to_h), allowed_drops: { "esm-apps/resolute" => 1 })).to have_attributes(state: "succeeded")
    expect(TriageEntry.where(tracker: "ubuntu").count).to eq(5)
    expect(TriageSignalChange.where(kind: "tracker", cve_id: "CVE-2026-2000").pluck(:tracker)).to eq([ "ubuntu" ]) # a dropped row is a change
  end

  it "stores a row given twice once, keeping the less Ignorable copy, and counts it" do
    archive = vex_archive("vex/cve/2026/CVE-2026-3000.json" => vex_document(vex_statement("CVE-2026-3000", "not_affected", [ vex_purl("acme", "1.0") ]),
                                                                            vex_statement("CVE-2026-3000", "affected", [ vex_purl("acme", "1.0") ])),
                          "vex/cve/2026/CVE-2026-3001.json" => vex_document(vex_statement("CVE-2026-3001", "fixed", [ vex_purl("acme", "1.0") ]),
                                                                            vex_statement("CVE-2026-3001", "fixed", [ vex_purl("acme", "1.0") ])))
    import = import_ubuntu_triage(archive)
    expect(import.counts).to include("repeated" => 2, "conflicting" => 1)
    expect(ubuntu_rows).to eq([ %w[resolute acme CVE-2026-3000 needed], %w[resolute acme CVE-2026-3001 released] ])
  end

  it "skips a document that names no kept release before parsing it, and reports unreadable documents as malformed" do
    archive = vex_archive("vex/cve/2026/CVE-2026-4000.json" => doc("CVE-2026-4000", "affected", distro: "noble"),
                          "vex/cve/2026/CVE-2026-4001.json" => "{not json resolute",
                          "vex/cve/2026/CVE-2026-4002.json" => vex_document(vex_statement("CVE-2026-4002", "fixed", [ vex_purl("acme", "bad version") ])),
                          "vex/other/README.json" => "{}", "LICENSE" => "text")
    import = import_ubuntu_triage(archive)
    expect(import.counts).to include("documents" => 3, "skipped_other_releases" => 1, "skipped_other_documents" => 1, "malformed" => 2, "rows" => 0)
    expect(import.counts).to include("skipped_other_files" => 1) # LICENSE is not a .json member: the reader skips it
    expect(import.problems).to eq([ { "location" => "vex/cve/2026/CVE-2026-4001.json", "problem" => "is not valid JSON" },
                                    { "location" => "vex/cve/2026/CVE-2026-4002.json", "id" => "CVE-2026-4002", "problem" => "names acme at a version that is not valid (resolute)" } ])
  end

  # The decompression caps (UB-S13): a bomb, small compressed and over the decompressed cap, stores nothing; an entry over
  # its own cap is refused as malformed; no member is written to a path taken from the archive.
  it "refuses a decompression bomb with nothing stored, refuses an oversized entry, and writes nothing to the archive's paths" do
    import_ubuntu_triage(fixtures)
    before = ubuntu_rows
    bomb = vex_archive("vex/cve/2026/CVE-2026-5000.json" => %({"statements": [], "pad": "#{' ' * 4.megabytes}"}))
    expect(bomb.size).to be < 64.kilobytes
    stub_const("UbuntuTriage::VEX_LIMITS", UbuntuTriage::VEX_LIMITS.with(total_bytes: 2.megabytes))
    expect { import_ubuntu_triage(bomb) }.to raise_error(Advisories::Unreadable, /decompresses to more than /)
    expect(ubuntu_rows).to eq(before)
    expect(TriageImport.where(tracker: "ubuntu").count).to eq(1)

    stub_const("UbuntuTriage::VEX_LIMITS", UbuntuTriage::VEX_LIMITS.with(total_bytes: 96.gigabytes, record_bytes: 1.megabyte))
    target = Pathname(Dir.mktmpdir("vex-escape-")).join("escaped.json")
    escape = "../../../../../../../../../..#{target}"
    import = import_ubuntu_triage(vex_archive(vex_fixture_entries.merge("vex/cve/2026/CVE-2026-5001.json" => %({"statements": [], "pad": "#{' ' * 2.megabytes}"}),
                                                                        escape => doc("CVE-2026-5002", "affected"))), allowed_drops: { "resolute" => 0 })
    expect(import.problems).to include({ "location" => "vex/cve/2026/CVE-2026-5001.json", "problem" => "is larger than 1 MiB" })
    expect(import.counts).to include("skipped_unsafe_paths" => 1)
    expect(target).not_to exist
  ensure
    FileUtils.rm_rf(target.dirname) if target
  end

  it "fails past its time limit with nothing stored, and records a failure on its own" do
    expect { import_ubuntu_triage(fixtures, time_limit: 0) }.to raise_error(Advisories::Unreadable, /took longer than 0 minutes to read/)
    expect(TriageEntry.where(tracker: "ubuntu")).to be_empty
    failed = described_class.record_failure(reason: "the archive answered HTTP 500", origin: "feed", source: "security-metadata.example.lan/vex/vex-all.tar.xz")
    expect(failed).to have_attributes(tracker: "ubuntu", state: "failed")
    expect(AuditEntry.where(action: Audit::Actions::ADVISORY_TRIAGE_IMPORT_FAILED).sole.changeset).to include("tracker" => "ubuntu")
  end

  it "keeps only the releases active Ubuntu hosts report, and drops a release's pockets when none does" do
    TriageEntry.create!(tracker: "ubuntu", release: "esm-apps/resolute", package: "acme", cve_id: "CVE-2026-6000", status: "needed")
    reader = instance_double(Advisories::TarXzReader)
    import = described_class.new(origin: "feed", source: "security-metadata.example.lan/vex/vex-all.tar.xz").call(reader) # reader never read
    expect(import).to have_attributes(state: "succeeded", releases: [], reason: described_class::NO_HOSTS,
                                      removed_releases: %w[esm-apps/resolute esm-infra/resolute resolute])
    expect(import.counts["removed_releases"]).to eq("esm-apps/resolute" => 1)
    expect(AuditEntry.last.changeset["removed"]).to eq("dropped esm-apps/resolute (1 entries: no active host reports its release); dropping a release the fleet does not use is expected, " \
                                                       "so the truncation guard does not apply")
    debian_host(os: { "id" => "ubuntu", "version_id" => "26.04" }, packages: nil)
    expect(DebianTriage::Releases.in_use("ubuntu")).to eq([ "resolute" ])
    expect(DebianTriage::Releases.in_use).to eq([]) # Debian's table names no Ubuntu release
    expect(described_class.new(origin: "file", source: "x").call(UbuntuTriage.reader(fixtures)).releases).to eq(%w[esm-apps/resolute esm-infra/resolute resolute])
    TriageEntry.create!(tracker: "ubuntu", release: "esm-apps/noble", package: "acme", cve_id: "CVE-2026-6000", status: "needed")
    import_ubuntu_triage(fixtures)
    expect(AuditEntry.last.changeset["removed"]).to start_with("dropped esm-apps/noble (1 entries: the release table no longer lists its release)")
  end

  # Review of #460: the read runs outside any transaction; only the store step holds one, with its own time limit.
  it "reads outside the transaction, records the read's time, and stores within its own limit" do
    reader = UbuntuTriage.reader(fixtures)
    base = TriageEntry.connection.open_transactions
    depths = []
    allow(reader).to receive(:each).and_wrap_original { |each, &block| each.call { |entry| depths << TriageEntry.connection.open_transactions; block.call(entry) } }
    import = described_class.new(origin: "file", source: "vex-all.tar.xz", releases: [ "resolute" ]).call(reader)
    expect(depths.uniq).to eq([ base ])
    expect(import.counts).to include("read_seconds" => an_instance_of(Integer), "store_seconds" => a_kind_of(Numeric))
    # A statement past the time left (statement_timeout) refuses the import the same way; stubbed, so the example's own
    # transaction is not aborted.
    allow(TriageEntry.connection).to receive(:select_rows).and_call_original
    allow(TriageEntry.connection).to receive(:select_rows).with(described_class::TALLY).and_raise(ActiveRecord::QueryCanceled)
    expect { import_ubuntu_triage(fixtures) }.to raise_error(Advisories::Unreadable, "vex-all.tar.xz took longer than 5 minutes to store, so nothing was imported")
    stub_const("#{described_class}::STORE_SECONDS", 0)
    expect { import_ubuntu_triage(fixtures) }.to raise_error(Advisories::Unreadable, "vex-all.tar.xz took longer than 0 minutes to store, so nothing was imported")
    expect(TriageImport.where(tracker: "ubuntu").count).to eq(1)
  end

  # Review of #460: only the differences are written, so an unchanged archive writes nothing.
  it "writes only what changed" do
    first = import_ubuntu_triage(fixtures)
    expect(first.counts.dig("releases", "resolute", "written")).to eq(78)
    ids = TriageEntry.where(tracker: "ubuntu").order(:id).pluck(:id)
    again = import_ubuntu_triage(fixtures)
    expect(again.counts["releases"].values.map { |o| o["written"] }).to all(eq(0))
    expect(TriageEntry.where(tracker: "ubuntu").order(:id).pluck(:id)).to eq(ids) # the same rows, untouched
    TriageEntry.find_by(tracker: "ubuntu", package: "dokuwiki").update!(reason: "older text")
    expect(import_ubuntu_triage(fixtures).counts.dig("releases", "resolute")).to include("written" => 2, "changed" => 0) # a reason is rewritten, not handed over
    expect(TriageEntry.find_by(tracker: "ubuntu", package: "dokuwiki").reason).to start_with("Minimal diff")
  end

  # Review of #460: rows are capped, and a pocket's abnormal growth is held back as its truncation is.
  it "refuses an archive past the row cap, and holds back a pocket that grows too much" do
    many = (1..20).to_h { |i| [ "vex/cve/2026/CVE-2026-#{1000 + i}.json", doc("CVE-2026-#{1000 + i}", "affected") ] }
    stub_const("#{described_class}::MAX_ROWS", 10)
    expect { import_ubuntu_triage(vex_archive(many)) }.to raise_error(Advisories::Unreadable, /has more than 10 rows for the kept releases/)
    stub_const("#{described_class}::BATCH_ROWS", 1) # refused mid-read too, not taken for a malformed document
    expect { import_ubuntu_triage(vex_archive(many)) }.to raise_error(Advisories::Unreadable, /has more than 10 rows for the kept releases/)
    expect(TriageEntry.where(tracker: "ubuntu")).to be_empty
    stub_const("#{described_class}::MAX_ROWS", 1_000_000)
    stub_const("#{described_class}::CHANGE_FLOOR", 2)
    import_ubuntu_triage(vex_archive(many.first(5).to_h))
    held = import_ubuntu_triage(vex_archive(many))
    expect(held).to have_attributes(state: "held_back", reason: "the archive would grow resolute from 5 to 20 entries, so that pocket keeps its previous data")
    expect(TriageEntry.where(tracker: "ubuntu").count).to eq(5)
    expect(import_ubuntu_triage(vex_archive(many), allowed_growth: { "resolute" => 14 })).to have_attributes(state: "held_back") # a ceiling
    expect(import_ubuntu_triage(vex_archive(many), allowed_growth: { "resolute" => 15 })).to have_attributes(state: "succeeded")
    expect(TriageEntry.where(tracker: "ubuntu").count).to eq(20)
  end

  # Review of #460: a document the mapping cannot handle, for any reason, is malformed and the import carries on.
  it "counts a document that fails in any way as malformed, and stores the rest" do
    allow(UbuntuTriage::Document).to receive(:parse).and_wrap_original do |parse, bytes, **options|
      raise NoMethodError, "boom" if bytes.include?("CVE-2011-3727")

      parse.call(bytes, **options)
    end
    import = import_ubuntu_triage(fixtures)
    expect(import.state).to eq("succeeded")
    expect(import.problems).to include({ "location" => "vex/cve/2011/CVE-2011-3727.json", "problem" => "could not be read (NoMethodError)" })
    expect(TriageEntry.where(tracker: "ubuntu").count).to eq(80)
  end

  # Second review of #460: bytes are capped like rows, and so is every field of a row; a refused or held-back import
  # builds no staging table.
  it "refuses an archive past the byte cap before staging anything, and bounds a row's reason in bytes" do
    many = (1..20).to_h { |i| [ "vex/cve/2026/CVE-2026-#{1000 + i}.json", doc("CVE-2026-#{1000 + i}", "affected", action: "x. CVE Notes / justification: #{'𝄞' * 600}") ] }
    import = import_ubuntu_triage(vex_archive(many.first(1).to_h))
    expect(TriageEntry.where(tracker: "ubuntu").sole.reason.bytesize).to be <= described_class::REASON_BYTES
    expect(import.counts["row_bytes"]).to be_between(1_024, 1_200)
    stub_const("#{described_class}::MAX_BYTES", 10.kilobytes)
    expect_any_instance_of(described_class).not_to receive(:create_staging) # rubocop:disable RSpec/AnyInstance
    expect { import_ubuntu_triage(vex_archive(many)) }.to raise_error(Advisories::Unreadable, /has more than 0 MiB of rows for the kept releases/)
    expect(TriageImport.where(tracker: "ubuntu").count).to eq(1)
  end

  it "guards an empty pocket's growth after a first import, and lets rows a growth let in leave at the next import" do
    stub_const("#{described_class}::CHANGE_FLOOR", 3)
    base = (1..30).to_h { |i| [ "vex/cve/2026/CVE-2026-#{1000 + i}.json", doc("CVE-2026-#{1000 + i}", "affected") ] }
    infra = ->(n) { (1..n).to_h { |i| [ "vex/cve/2027/CVE-2027-#{1000 + i}.json", doc("CVE-2027-#{1000 + i}", "affected", distro: "esm-infra/resolute") ] } }
    expect(import_ubuntu_triage(vex_archive(base.merge(infra.call(40))))).to have_attributes(state: "succeeded") # a first import fills any pocket
    TriageEntry.where(tracker: "ubuntu", release: "esm-infra/resolute").delete_all
    expect_any_instance_of(described_class).not_to receive(:create_staging) # rubocop:disable RSpec/AnyInstance
    held = import_ubuntu_triage(vex_archive(base.merge(infra.call(40)).except(*base.keys.first(20))))
    expect(held).to have_attributes(state: "held_back", releases: %w[esm-apps/resolute])
    expect(held.counts["releases"].transform_values { |o| o["cause"] }).to eq("esm-apps/resolute" => nil, "esm-infra/resolute" => "growth", "resolute" => "dropped")
    expect(held.counts.dig("releases", "esm-apps/resolute")).to include("outcome" => "replaced", "written" => 0) # nothing stored or read: nothing to stage
    expect(held.reason).to eq("the archive would grow esm-infra/resolute from 0 to 40 entries and drop 20 of 30 stored resolute entries, so those pockets keep their previous data")
  end

  it "lets rows a growth let in leave at the next genuine import, without an operator" do
    stub_const("#{described_class}::CHANGE_FLOOR", 3)
    base = (1..30).to_h { |i| [ "vex/cve/2026/CVE-2026-#{1000 + i}.json", doc("CVE-2026-#{1000 + i}", "affected") ] }
    planted = (1..3).to_h { |i| [ "vex/cve/2027/CVE-2027-#{1000 + i}.json", doc("CVE-2027-#{1000 + i}", "affected", distro: "esm-infra/resolute") ] }
    import_ubuntu_triage(vex_archive(base))
    expect(import_ubuntu_triage(vex_archive(base.merge(planted)))).to have_attributes(state: "succeeded")
    expect(import_ubuntu_triage(vex_archive(base))).to have_attributes(state: "succeeded")
    expect(TriageEntry.where(tracker: "ubuntu", release: "esm-infra/resolute")).to be_empty
  end

  # Second review of #460: only parsing is forgiven; a write error fails the import, with nothing stored.
  it "fails on a write error rather than counting it as a malformed document" do
    stub_const("#{described_class}::BATCH_ROWS", 1) # so the rows are written while a document is read
    full = true # the disk is full once, as for the reviewer's 15th write; a forgiven error would import the rest
    allow_any_instance_of(File).to receive(:write).and_wrap_original do |write, *args| # rubocop:disable RSpec/AnyInstance
      raise Errno::ENOSPC if full && !(full = false)

      write.call(*args)
    end
    expect { import_ubuntu_triage(fixtures) }.to raise_error(Errno::ENOSPC)
    expect(TriageImport.where(tracker: "ubuntu")).to be_empty
  end

  # Second review of #460: reads may run at once; an archive read before one stored meanwhile stores nothing.
  it "stores nothing when an import that started later has stored meanwhile, and records with no statement limit" do
    later = TriageImport.create!(tracker: "ubuntu", origin: "feed", source: "x", state: "succeeded", releases: [], started_at: 1.minute.from_now, finished_at: 2.minutes.from_now)
    expect(import_ubuntu_triage(fixtures)).to eq(later)
    expect(TriageEntry.where(tracker: "ubuntu")).to be_empty
    later.destroy!
    import_ubuntu_triage(fixtures)
    expect(TriageEntry.connection.select_value("SHOW statement_timeout")).to eq("0") # lifted for the record and audit
  end

  it "removes files an import left behind, once older than the read's limit" do
    dir = Pathname(Dir.mktmpdir("sweep-"))
    old = dir.join("#{described_class::FILE_PREFIX}old.copy").tap { |path| path.write("x") }
    File.utime((Time.current - UbuntuTriage::TIME_LIMIT - 60).to_time, (Time.current - UbuntuTriage::TIME_LIMIT - 60).to_time, old.to_s)
    fresh = dir.join("#{described_class::FILE_PREFIX}fresh.copy").tap { |path| path.write("x") }
    other = dir.join("other.copy").tap { |path| path.write("x") }
    described_class.sweep(dir: dir.to_s)
    expect([ old, fresh, other ].map(&:exist?)).to eq([ false, true, true ])
    allow(File).to receive(:mtime).and_call_original
    allow(File).to receive(:mtime).with(fresh.to_s).and_raise(Errno::ENOENT) # another import removed it first
    expect { described_class.sweep(dir: dir.to_s, now: 1.day.from_now) }.not_to raise_error
  ensure
    FileUtils.rm_rf(dir)
  end
end
