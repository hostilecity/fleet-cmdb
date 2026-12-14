require "rails_helper"

# Validating and cleaning one OSV record (P2-S10, DEC-11, NFR-1).
RSpec.describe Advisories::Record do
  def parse(data) = described_class.parse(data.is_a?(String) ? data : JSON.generate(data))

  def fixture(name) = described_class.parse(AdvisoryHelpers::OSV_FIXTURES.join(name).binread)

  it "keeps the fleet's ecosystem from a Debian advisory, with its ranges, first fixed version, and aliases" do
    record = fixture("DSA-9001-1.json")
    expect(record).to have_attributes(advisory_id: "DSA-9001-1", summary: "openssl - security update", aliases: [ "CVE-2026-90001" ],
                                      severity: "critical", modified_at: Time.utc(2026, 10, 20, 8), published_at: Time.utc(2026, 10, 19, 12),
                                      withdrawn_at: nil, reference_url: "https://security-tracker.example.org/tracker/DSA-9001-1", rejected_urls: 0)
    expect(record.packages).to eq([ described_class::Package.new(ecosystem: "Debian:13", package: "openssl",
                                                                 ranges: [ [ { "introduced" => "0" }, { "fixed" => "3.5.1-1+deb13u1" } ] ],
                                                                 fixed_version: "3.5.1-1+deb13u1") ])
  end

  it "rejects reference URLs with other schemes and keeps the best http or https one" do
    record = fixture("DEBIAN-CVE-2026-90002.json")
    expect(record.reference_url).to eq("https://security-tracker.example.org/tracker/CVE-2026-90002")
    expect(record.rejected_urls).to eq(2) # javascript: and ftp:
    only_bad = parse(osv_record(references: [ { "type" => "ADVISORY", "url" => "javascript:alert(1)" }, { "type" => "WEB", "url" => "data:text/html,x" },
                                              { "type" => "WEB", "url" => "https://exa mple.org/" }, { "type" => "WEB", "url" => "http:///no-host" },
                                              { "type" => "WEB", "url" => "https://example.org/#{'a' * 2048}" }, { "type" => "WEB", "url" => 42 }, { "type" => "WEB", "url" => "https://[bad" } ]))
    expect(only_bad).to have_attributes(reference_url: nil, rejected_urls: 7)
    expect(parse(osv_record(references: [ { "type" => "WEB", "url" => "HTTP://example.org/a" } ])).reference_url).to eq("HTTP://example.org/a")
    expect(parse(osv_record(references: "nope"))).to have_attributes(reference_url: nil, rejected_urls: 0)
  end

  it "sanitises text: control characters removed, white space squashed, length capped; markup kept for escaping" do
    record = fixture("DEBIAN-CVE-2026-90002.json")
    expect(record.summary).to eq("In curl before 8.15.0, a crafted URL can cause <script>alert(1)</script> a crash.")
    expect(record).to have_attributes(severity: "medium", severity_raw: "urgency: medium", aliases: [ "CVE-2026-90002" ])
    long = parse(osv_record(summary: "x" * 600, aliases: [ "CVE-1", "bad alias", 7, "CVE-1" ]))
    expect(long.summary.length).to eq(512)
    expect(long.aliases).to eq([ "CVE-1" ])
    expect(parse(osv_record).summary).to be_nil
  end

  it "merges the ranges of affected entries naming the same package and ignores SEMVER and GIT ranges" do
    record = parse(osv_record.merge("affected" => [
      { "package" => { "ecosystem" => "Debian:13", "name" => "linux" }, "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "6.12.1-1" }, { "fixed" => "6.12.9-1" } ] } ] },
      { "package" => { "ecosystem" => "Debian:13", "name" => "linux" }, "ranges" => [ { "type" => "GIT", "repo" => "https://example.org/linux.git", "events" => [ { "introduced" => "abc" } ] },
                                                                                       { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "6.16.1-1" } ] } ] },
      { "package" => { "ecosystem" => "PyPI", "name" => "Not A Debian Name" } },
      { "package" => "not an object" }
    ]))
    expect(record.packages.sole).to have_attributes(package: "linux", fixed_version: "6.12.9-1",
                                                    ranges: [ [ { "introduced" => "6.12.1-1" }, { "fixed" => "6.12.9-1" } ], [ { "introduced" => "6.16.1-1" } ] ])
  end

  it "has no packages when nothing is for the fleet's ecosystems" do
    expect(fixture("DEBIAN-CVE-2026-90003.json").packages).to eq([])
    expect(parse(osv_record.except("affected")).packages).to eq([])
  end

  it "keeps a withdrawn advisory with its time" do
    expect(parse(osv_record(withdrawn: "2026-10-25T00:00:00Z"))).to be_withdrawn
  end

  {
    "is not valid JSON" => "{\"id\": ",
    "is not a JSON object" => "[1, 2]",
    "is not valid UTF-8" => "{\"id\": \"\xFF\"}",
    "has no valid id" => { "modified" => "2026-10-20T08:00:00Z" },
    "has no modified time" => { "id" => "DSA-1-1" },
    "has a modified time that is not RFC 3339" => { "id" => "DSA-1-1", "modified" => "yesterday" },
    "has a published time that is not RFC 3339" => { "id" => "DSA-1-1", "modified" => "2026-10-20T08:00:00Z", "published" => "2026-13-45T99:00:00Z" },
    "has an affected list that is not an array" => { "id" => "DSA-1-1", "modified" => "2026-10-20T08:00:00Z", "affected" => {} },
    "has affected[0] that is not an object" => { "id" => "DSA-1-1", "modified" => "2026-10-20T08:00:00Z", "affected" => [ 1 ] }
  }.each do |problem, data|
    it("refuses a record that #{problem}") { expect { parse(data) }.to raise_error(described_class::Malformed, problem) }
  end

  it "refuses invalid package names, ranges, and events in the fleet's ecosystems only" do
    bad = ->(entry) { osv_record.merge("affected" => [ { "package" => { "ecosystem" => "Debian:13", "name" => "openssl" } }.merge(entry) ]) }
    expect { parse(osv_record(package: "Bad Name")) }.to raise_error(described_class::Malformed, "has affected[0] with an invalid package name")
    expect { parse(bad.("ranges" => {})) }.to raise_error(described_class::Malformed, "has affected[0].ranges that is not an array")
    expect { parse(bad.("ranges" => [ 1 ])) }.to raise_error(described_class::Malformed, "has affected[0].ranges[0] that is not an object")
    expect { parse(bad.("ranges" => [ { "type" => "ECOSYSTEM", "events" => [] } ])) }.to raise_error(described_class::Malformed, "has affected[0].ranges[0] without events")
    [ [ { "introduced" => "0", "fixed" => "1" } ], [ { "introduced" => "has space" } ], [ { "bogus" => "1" } ], [ { "introduced" => 1 } ], [ "0" ] ].each do |events|
      expect { parse(bad.("ranges" => [ { "type" => "ECOSYSTEM", "events" => events } ])) }.to raise_error(described_class::Malformed, "has affected[0].ranges[0] with an invalid event")
    end
    expect { parse(bad.("ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "fixed" => "1.0" } ] } ])) }
      .to raise_error(described_class::Malformed, "has affected[0].ranges[0] without an introduced event")
    expect(parse(osv_record(ecosystem: "Debian:12", package: "Bad Name")).packages).to eq([])
  end

  it "keeps a version dpkg cannot parse: matching decides it is not evaluated (P2-S11)" do
    expect(parse(osv_record(fixed: "1:bad:")).packages.sole.fixed_version).to eq("1:bad:")
  end

  it "finds the id of a malformed document for the report, when it has one" do
    expect(described_class.id_of({ "id" => "DSA-1-1" })).to eq("DSA-1-1")
    expect(described_class.id_of({ "id" => "../../etc" })).to be_nil
    expect(described_class.id_of([])).to be_nil
  end

  # Review of #423: one entry under every cap must not cost far more memory or time than its bytes.
  describe "long fields" do
    def rss = File.read("/proc/self/status")[/VmRSS:\s+(\d+)/, 1].to_i / 1024

    it "takes a summary from details' first line without splitting the rest, however long" do
      details = "\n" * 8.megabytes # the review's 48 MiB took 1.6 GiB through lines.first; 8 MiB shows the same at a safe size
      json = JSON.generate("id" => "USN-9-1", "modified" => "2026-12-01T00:00:00Z", "details" => details)
      details = nil
      GC.start
      before = rss
      record = parse(json)
      expect(record.summary).to be_nil
      expect(rss - before).to be < 100 # MiB: lines.first made 8 million strings here, about 300 MiB
      expect(parse(osv_record(id: "DSA-1-1", details: "First line\nsecond line")).summary).to eq("First line")
      expect(parse(osv_record(id: "DSA-1-1", details: "x" * 5000)).summary).to eq("#{'x' * 511}…") # one word: cut where it must be
      expect(described_class.details_summary(nil)).to be_nil
    end

    # Third review of #423: white space is squashed on the prefix read first, and a summary cut anywhere ends with "…" on
    # a word boundary, so it never reads as complete.
    it "squashes the white space of details' first line before cutting it on a word boundary with an ellipsis" do
      summary = ->(details) { described_class.details_summary(details) }
      text = "remote code execution lets an attacker run code"
      expect(summary.("Heap overflow in#{' ' * 2000}#{text}")).to eq("Heap overflow in remote code execution lets an…") # read to "at|tacker"
      expect(summary.("Heap overflow in#{' ' * 1994}#{text}")).to eq("Heap overflow in remote code execution lets an attacker…") # read to "attacker| ": whole
      expect(summary.("Title#{"\t" * 1800}#{'x' * 600}")).to eq("Title…") # the word read only in part is dropped
      expect(summary.("#{'word ' * 200}end")).to eq("#{('word ' * 102).rstrip}…") # 1,003 characters: cut before the word at 511
      expect(summary.("#{'w' * 510} next")).to eq("#{'w' * 510}…")
      expect(summary.("a" * 512)).to eq("a" * 512) # fits: no ellipsis
      expect(summary.("#{'a' * 510} b")).to eq("#{'a' * 510} b") # 512: fits
      expect(summary.("#{'a' * 510} bc")).to eq("#{'a' * 510}…") # 513: "bc" is cut, so dropped
      expect(summary.("  First   line\u0007here \nsecond")).to eq("First line here")
      expect(summary.("#{' ' * 3000}abc")).to be_nil # nothing but blanks in the part read: no summary, never a made-up one
      expect(summary.("\nsecond line")).to be_nil
      expect(summary.("é" * 3000)).to eq("#{'é' * 511}…")
    end

    # Third review of #423: a long value is read a piece at a time, with the same result as cleaning it whole.
    it "cleans a long value piece by piece exactly as it would whole" do
      whole = ->(value, limit) { value.gsub(described_class::CONTROL_CHARACTERS, " ").squish.truncate(limit, omission: "…").presence }
      stub_const("#{described_class}::CLEAN_CHUNK", 3)
      stub_const("#{described_class}::CLEAN_PIECE", /.{1,3}/m)
      alphabet = [ "a", "b", "é", "語", " ", " ", "\t", "\n", "\r", "\u0000", "\u0007", "\u0085", "\u00a0", "\u3000" ]
      random = Random.new(423)
      2_000.times do
        value = Array.new(random.rand(4..40)) { alphabet.sample(random:) }.join
        limit = random.rand(1..12)
        expect(described_class.clean_text(value, limit)).to eq(whole.(value, limit)), "#{value.inspect} at #{limit}"
      end
      expect { described_class.clean_text("abcd\xff".dup.force_encoding("UTF-8"), 3) }.to raise_error(ArgumentError) # as before
    end

    it "cleans a 47 MiB field of white space in bounded time and memory, never passing Regexp.timeout" do
      value = "Heap overflow in#{"\t" * 47.megabytes} rest"
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      expect(described_class.clean_text(value, 512)).to eq("Heap overflow in rest")
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 10
      expect(described_class.clean_text("#{'word ' * 30_000}end", 512)).to eq("#{('word ' * 103).strip[0, 511]}…")
    end

    # Third review of #423: every other caller (KEV vendor and product, severity's raw text, Debian triage text, import
    # source names) reads its whole value, as before.
    it "cleans other text whole, inner white space included" do
      expect(described_class.clean_text("#{' ' * 3000}abc", 512)).to eq("abc")
      expect(described_class.clean_text("Summary#{' ' * 2100}rest", 512)).to eq("Summary rest")
      expect(described_class.clean_text("Title#{"\t" * 1800}#{'x' * 600}", 512)).to eq("Title #{'x' * 505}…")
      expect(described_class.clean_text("Heap overflow in#{' ' * 2000}remote code execution", 512)).to eq("Heap overflow in remote code execution")
      expect(described_class.clean_text("a\u0000b\r\nc", 10)).to eq("a b c")
      expect(described_class.clean_text(" \t ", 10)).to be_nil
      expect(parse(osv_record(id: "DSA-1-1", summary: "Summary#{' ' * 2100}rest", details: "ignored")).summary).to eq("Summary rest")
    end

    it "reads only the start of a long summary, and refuses a time or ignores a CVSS vector that is far too long" do
      expect(parse(osv_record(id: "DSA-1-1", summary: "s" * 10.megabytes)).summary).to eq("#{'s' * 511}…")
      expect { parse(osv_record(id: "DSA-1-1", modified: "2026-12-01T00:00:00.#{'1' * 100}Z")) }.to raise_error(described_class::Malformed, /modified time/)
      long = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H#{'/X:X' * 100}"
      record = parse(osv_record(id: "DSA-1-1", severity: [ { "type" => "CVSS_V3", "score" => long } ]))
      expect([ record.severity, record.cvss ]).to eq([ "unknown", nil ])
    end
  end
end
