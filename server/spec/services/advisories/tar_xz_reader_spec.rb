require "rails_helper"

# The bounded tar.xz reader (UB-OSV, UB-S06a, ADR 0036 section 4): Canonical's osv-all.tar.xz streamed entry by entry,
# nothing written to disk, with caps on compressed bytes, every decompressed byte, entries, bytes and JSON values per entry.
RSpec.describe Advisories::TarXzReader do
  let(:limits) { described_class::UBUNTU_OSV }

  def reader(path, limits: self.limits, max: 256.megabytes) = described_class.new(path, max_archive_bytes: max, limits:)

  def read(path, **) = reader(path, **).to_a

  let(:record) { { "id" => "USN-1-1", "modified" => "2026-12-01T00:00:00Z" } }

  it "has the caps UB-SPIKE sized: 48 GiB decompressed, 300,000 entries, 48 MiB and 1,000,000 values an entry" do
    expect(limits).to have_attributes(total_bytes: 48.gigabytes, entries: 300_000, record_bytes: 48.megabytes, values: 1_000_000)
  end

  it "yields every .json regular file with its bytes, in archive order, ustar prefixes and pax paths included" do
    path = tar_xz_file(tar_member("osv", type: "5"), tar_member("osv/usn/USN-1-1.json", JSON.generate(record)),
                       tar_member("UBUNTU-CVE-2026-1.json", "{}", prefix: "osv/cve/2026"),
                       pax_path("osv/cve/2026/#{'x' * 120}.json"), tar_member("ignored-name", "[]"))
    r = reader(path)
    entries = r.to_a
    expect(entries.map(&:location)).to eq([ "osv/usn/USN-1-1.json", "osv/cve/2026/UBUNTU-CVE-2026-1.json", "osv/cve/2026/#{'x' * 120}.json" ])
    expect(r.stats.except("largest_values").values).to all(eq(0)) # the directory is neither yielded nor counted
    expect(entries.map(&:bytes)).to eq([ JSON.generate(record), "{}", "[]" ])
    expect(entries.map(&:problem)).to all(be_nil)
  end

  it "takes a GNU long name for the next member" do
    long = "osv/lsn/#{'y' * 150}.json"
    entries = read(tar_xz_file(tar_member("././@LongLink", "#{long}\0", type: "L"), tar_member("short.json", "{}")))
    expect(entries.map(&:location)).to eq([ long ])
  end

  it "skips and counts links, devices, unsafe paths and other files, never yielding them" do
    path = tar_xz_file(tar_member("osv/link.json", type: "2"), tar_member("osv/hard.json", type: "1"), tar_member("osv/dev.json", type: "3"),
                       tar_member("../escape.json", "{}"), tar_member("/etc/abs.json", "{}"), tar_member("osv/../../up.json", "{}"),
                       pax_path("../../pax.json"), tar_member("innocent.json", "{}"), tar_member("osv/README", "text"),
                       tar_member("osv/ok.json", "{}"))
    r = reader(path)
    expect(r.to_a.map(&:location)).to eq([ "osv/ok.json" ])
    expect(r.stats).to eq("skipped_links" => 2, "skipped_special" => 1, "skipped_unsafe_paths" => 4, "skipped_other_files" => 1, "largest_values" => 1)
  end

  it "refuses an entry over the bytes cap without holding it, naming the kept ecosystems it mentions, and goes on" do
    small = limits.with(record_bytes: 1.kilobyte)
    big = JSON.generate(record.merge("affected" => [ { "package" => { "ecosystem" => "Ubuntu:26.04:LTS", "name" => "linux" } } ], "details" => "z" * 300_000))
    entries = read(tar_xz_file(tar_member("osv/usn/USN-9-1.json", big), tar_member("osv/ok.json", "{}")), limits: small)
    expect(entries.first).to have_attributes(bytes: nil, problem: "is larger than 0 MiB", oversized: true, named: [ "Ubuntu:26.04:LTS" ])
    expect(entries.last).to have_attributes(location: "osv/ok.json", bytes: "{}")
  end

  it "accepts an entry of exactly the bytes cap, and refuses one byte more" do
    small = limits.with(record_bytes: 100)
    entries = read(tar_xz_file(tar_member("osv/a.json", "x" * 100), tar_member("osv/b.json", "x" * 101)), limits: small)
    expect(entries.map(&:problem)).to eq([ nil, "is larger than 0 MiB" ])
    expect(entries.first.bytes.bytesize).to eq(100)
  end

  it "finds an ecosystem's name across the chunks an oversized entry is read in" do
    small = limits.with(record_bytes: 1.kilobyte)
    chunk = Advisories::Xz::CHUNK * 16
    padded = ("z" * (chunk - 10)) + "\"Ubuntu:Pro:26.04:LTS\"" + ("z" * 100)
    expect(read(tar_xz_file(tar_member("osv/a.json", padded)), limits: small).sole.named).to eq([ "Ubuntu:Pro:26.04:LTS" ])
  end

  it "counts an object member's key as a value, so objects are not undercounted" do
    few = limits.with(values: 5)
    entries = read(tar_xz_file(tar_member("osv/a.json", '{"a":1,"b":2}'), tar_member("osv/b.json", '{"a":1,"b":2,"c":3}'),
                               tar_member("osv/c.json", '["x:y","https://example.lan/a"]')), limits: few)
    expect(entries.map(&:problem)).to eq([ nil, "has more than 5 JSON values", nil ]) # 5 values, 8, and a colon in a string is no key
  end

  it "refuses an entry over 1 MiB with a number longer than 1,000 digits before parsing it" do
    path = tar_xz_file(tar_member("osv/a.json", "{\"x\":#{'7' * 1000}}"), tar_member("osv/b.json", "{\"x\":#{'7' * 1001},\"e\":\"Ubuntu:26.04:LTS\"}"))
    expect(read(path).map(&:problem)).to eq([ nil, nil ]) # a small entry parses quickly whatever its numbers
    stub_const("Advisories::TarXzReader::DIGITS_FROM", 10)
    entries = read(path)
    expect(entries.map(&:problem)).to eq([ nil, "has a number longer than 1,000 digits" ])
    path = tar_xz_file(tar_member("osv/a.json", "{\"x\":#{'7' * 1000}}"), tar_member("osv/b.json", "{\"x\":#{'7' * 1001},\"e\":\"Ubuntu:26.04:LTS\"}"))
    entries = read(path)
    expect(entries.map(&:problem)).to eq([ nil, "has a number longer than 1,000 digits" ])
    expect(entries.last).to have_attributes(oversized: true, named: [ "Ubuntu:26.04:LTS" ])
  end

  # Review of #423: the old /[0-9]{1001}/ backtracked about 1,000 times the entry's size on runs of 1,000 digits, and
  # Rails' Regexp.timeout firing there aborted Ruby 3.3. The check now uses no regex, so no timeout can fire.
  it "checks an entry of many 1,000-digit runs in well under a second, with no regex" do
    runs = ("[" + ([ "1" * 1000 ] * 1100).join(",") + "]").b
    expect(runs.bytesize).to be > described_class::DIGITS_FROM
    saved = Regexp.timeout
    Regexp.timeout = 0.001
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    entry = read(tar_xz_file(tar_member("osv/a.json", runs))).sole
    expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 1
    expect(entry.problem).to be_nil
    expect(entry.bytes).to eq(runs)
  ensure
    Regexp.timeout = saved
  end

  it "records the largest values estimate it saw, keys counted for that entry" do
    r = reader(tar_xz_file(tar_member("osv/a.json", '{"a":1,"b":[1,2]}'), tar_member("osv/b.json", "[1]")))
    r.to_a
    expect(r.stats["largest_values"]).to eq(6) # 2 for "{" and the "," between members, 2 for "[" and its ",", 2 keys
  end

  # Third review of #423: an entry with more of those bytes but fewer keys never hides a larger estimate before it.
  it "keeps the largest full estimate, not that of the entry with the most brackets and commas" do
    keyed = JSON.generate((1..500).to_h { |i| [ "k#{i}", i ] }) # 500 "{" and ",", 500 keys: 1,000
    plain = JSON.generate(Array.new(600, 1)) # 600 "[" and ",", no key: 600
    r = reader(tar_xz_file(tar_member("osv/a.json", keyed), tar_member("osv/b.json", plain), tar_member("osv/c.json", "[1]")))
    r.to_a
    expect(r.stats["largest_values"]).to eq(1000)
    r = reader(tar_xz_file(tar_member("osv/b.json", plain), tar_member("osv/a.json", keyed)))
    r.to_a
    expect(r.stats["largest_values"]).to eq(1000) # counted for the later entry too: 500 * 2 > 600
  end

  it "refuses an entry with more JSON values than the cap, estimated before parsing, like an oversized one" do
    few = limits.with(values: 3)
    entries = read(tar_xz_file(tar_member("osv/a.json", "[{},1]"), tar_member("osv/b.json", "[{},{},{}]"), tar_member("osv/c.json", "[[\"Ubuntu:26.04:LTS\"],{},{}]")), limits: few)
    expect(entries.map(&:problem)).to eq([ nil, "has more than 3 JSON values", "has more than 3 JSON values" ]) # a.json has exactly 3
    expect(entries.last).to have_attributes(oversized: true, named: [ "Ubuntu:26.04:LTS" ])
  end

  it "refuses an archive larger than the download limit before decompressing anything" do
    path = tar_xz_file(tar_member("osv/a.json", "{}"))
    expect { read(path, max: path.size - 1) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is larger than 0 MiB")
  end

  # A decompression bomb: a few KiB of xz that decompress to more than the cap. Every byte xz writes counts, headers,
  # padding and skipped members included, so neither one huge member nor many skipped ones get past it.
  it "refuses a decompression bomb, counting every byte xz writes, skipped members' too" do
    bomb = tar_xz_file(tar_member("osv/zeros.bin", "\0" * 3.megabytes))
    expect(bomb.size).to be < 4.kilobytes
    cap = limits.with(total_bytes: 2.megabytes)
    expect { read(bomb, limits: cap) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz decompresses to more than 0 GiB")
    many = tar_xz_file(*Array.new(5000) { |i| tar_member("osv/link#{i}.json", type: "2") })
    expect { read(many, limits: cap) }.to raise_error(Advisories::Unreadable, /decompresses to more than/)
    expect(read(many, limits: limits)).to be_empty # the same archive under the real cap
  end

  it "counts every member, skipped ones included, against the entries cap" do
    path = tar_xz_file(tar_member("osv", type: "5"), tar_member("osv/l.json", type: "2"), tar_member("osv/a.json", "{}"))
    expect { read(path, limits: limits.with(entries: 2)) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz has more than 2 entries")
    expect(read(path, limits: limits.with(entries: 3)).size).to eq(1)
  end

  it "refuses what is not a readable xz stream or tar archive" do
    expect { read(tar_xz_file(compressed: "\xFD7zXZ\x00garbage".b)) }.to raise_error(Advisories::Unreadable, /osv-all.tar.xz (is corrupt|is not in the xz format|uses unsupported|is truncated)/)
    expect { read(tar_xz_file(compressed: "not xz at all".b)) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is not in the xz format")
    truncated = xz(tar_member("osv/a.json", "{}" * 2000) + tar_end)
    expect { read(tar_xz_file(compressed: truncated[0, truncated.bytesize / 2])) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is truncated")
    expect { read(tar_xz_file(tar_member("osv/a.json", "{}", checksum: 1))) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is not a readable tar archive")
    bad_size = tar_member("osv/a.json", "{}").tap { |h| h[124, 12] = "zzzzzzzzzzz\0" }
    expect { read(tar_xz_file(compressed: xz(bad_size))) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is not a readable tar archive")
    expect { read(tar_xz_file(compressed: xz(tar_member("osv/a.json", "{}" * 600)[0, 700]))) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz ends inside a tar member")
    expect { read(tar_xz_file(compressed: xz("x" * 100))) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz ends inside a tar header")
    expect { reader(Pathname("/nonexistent/osv-all.tar.xz")).to_a }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is not a file")
  end

  it "refuses oversized or repeated tar metadata headers" do
    huge = tar_member("PaxHeader", "x" * (65.kilobytes), type: "x")
    expect { read(tar_xz_file(huge, tar_member("a.json", "{}"))) }.to raise_error(Advisories::Unreadable, /metadata header that is too large or repeated/)
    run = Array.new(3) { pax_path("osv/a.json") }
    expect { read(tar_xz_file(*run, tar_member("a.json", "{}"))) }.to raise_error(Advisories::Unreadable, /metadata header that is too large or repeated/)
  end

  it "reads a size in base-256, as GNU tar writes one past 8 GiB" do
    member = tar_member("osv/a.json", "{}")
    member[124, 12] = [ 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 ].pack("C*")
    member[148, 8] = format("%06o\0 ", (member[0, 148] + (" " * 8) + member[156, 356]).sum(0))
    expect(read(tar_xz_file(member)).sole.bytes).to eq("{}")
  end

  it "reads to the end of xz's output after the end marker: zero padding is fine, anything else is refused" do
    expect(read(tar_xz_file(compressed: xz(tar_member("a.json", "{}") + tar_end + ("\0" * 9000)))).size).to eq(1)
    expect { read(tar_xz_file(compressed: xz(tar_member("a.json", "{}")))) } # no end marker (review of #423)
      .to raise_error(Advisories::Unreadable, "osv-all.tar.xz ends without the tar end-of-archive marker")
    expect { read(tar_xz_file(compressed: xz(tar_member("a.json", "{}") + ("\0" * 100)))) }
      .to raise_error(Advisories::Unreadable, "osv-all.tar.xz ends without the tar end-of-archive marker")
    expect { read(tar_xz_file(compressed: xz(tar_member("a.json", "{}") + tar_end + ("GARBAGE" * 100)))) }
      .to raise_error(Advisories::Unreadable, "osv-all.tar.xz has data after the end of its tar archive")
  end

  # Blocking finding 1 of the review of #423: the stream's check, index and footer, which xz verifies at the end of its
  # output, are now always reached, in a stream larger than the pipe's buffer too.
  describe "the xz stream's integrity" do
    let(:tar) { tar_member("osv/a.json", JSON.generate(record.merge("details" => Random.new(7).bytes(300_000).unpack1("H*")))) + tar_end }
    let(:stream) { xz(tar) }

    it "accepts the whole stream, larger than one pipe buffer, byte for byte" do
      expect(stream.bytesize).to be > 200.kilobytes
      expect(read(tar_xz_file(compressed: stream)).sole.bytes).to eq(tar[512, tar.index("}", 512) - 511])
    end

    it "refuses a stream with its last byte, or its last 40 bytes (the check included), cut off" do
      [ 1, 12, 40 ].each do |cut|
        expect { read(tar_xz_file(compressed: stream[0...-cut])) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is truncated"), "cut #{cut}"
      end
    end

    it "refuses a stream whose check does not match its data" do
      bad = stream.dup
      footer = 12 + 8 # the stream footer and a small index, at least
      bad.setbyte(bad.bytesize - footer - 8, bad.getbyte(bad.bytesize - footer - 8) ^ 0x01)
      expect { read(tar_xz_file(compressed: bad)) }.to raise_error(Advisories::Unreadable, /osv-all.tar.xz (is corrupt|is truncated|is not in the xz format)/)
      data = stream.dup
      data.setbyte(data.bytesize / 2, data.getbyte(data.bytesize / 2) ^ 0xFF) # in the compressed data
      expect { read(tar_xz_file(compressed: data)) }.to raise_error(Advisories::Unreadable, /osv-all.tar.xz (is corrupt|has data after|is not a readable tar|ends inside)/)
    end

    it "refuses garbage after the stream, and a truncated second stream, and accepts stream padding and a whole second stream" do
      expect { read(tar_xz_file(compressed: stream + "GARBAGE")) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is truncated")
      second = xz("\0" * 1024)
      expect { read(tar_xz_file(compressed: stream + second[0, 30])) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz is truncated")
      expect(read(tar_xz_file(compressed: stream + ("\0" * 8))).size).to eq(1)
      expect(read(tar_xz_file(compressed: stream + second)).size).to eq(1)
    end

    it "refuses a stream needing more memory than the decoder limit" do
      stub_const("Advisories::Xz::MEMORY_LIMIT", 1.megabyte)
      expect { read(tar_xz_file(compressed: xz(tar, "-6"))) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz needs more memory than the 1 MiB decoder limit")
    end
  end

  describe "the xz child process" do
    def spawned
      pids = []
      allow(Process).to receive(:spawn).and_wrap_original { |original, *args, **options| original.call(*args, **options).tap { |pid| pids << pid } }
      pids
    end

    def gone?(pid)
      Process.kill(0, pid)
      false
    rescue Errno::ESRCH
      true
    end

    it "runs xz without a shell or the server's environment, with the archive on stdin and its limits" do
      calls = []
      allow(Process).to receive(:spawn).and_wrap_original { |original, *args, **options| calls << [ args, options ]; original.call(*args, **options) }
      r = reader(tar_xz_file(tar_member("a.json", "{}")))
      r.time_limit = 600
      r.to_a
      args, options = calls.sole
      expect(args).to eq([ { "PATH" => "/usr/bin:/bin", "LC_ALL" => "C" }, "xz", "--decompress", "--stdout", "--threads=1", "--memlimit-decompress=256MiB" ])
      expect(options).to include(unsetenv_others: true, pgroup: true, close_others: true, rlimit_as: 768.megabytes, rlimit_cpu: 600)
      expect(options[:in]).to eq([ r.instance_variable_get(:@path).to_s, File::RDONLY ])
    end

    it "is killed and reaped when the reader stops early: a cap, the time limit, or a refusal" do
      pids = spawned
      big = tar_xz_file(*Array.new(40) { |i| tar_member("osv/#{i}.json", JSON.generate(record.merge("details" => "z" * 200_000))) })
      expect { reader(big, limits: limits.with(entries: 3)).to_a }.to raise_error(Advisories::Unreadable, /more than 3 entries/)
      r = reader(big)
      r.time_limit = 0
      expect { r.to_a }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz took longer than 0 minutes to read, so nothing was imported")
      expect { reader(big).each { raise Advisories::Unreadable, "refused by the import" } }.to raise_error(Advisories::Unreadable, "refused by the import")
      expect(pids.size).to eq(3)
      expect(pids).to all(satisfy { |pid| gone?(pid) })
    end

    it "still reaps a child that had exited when it is closed" do
      decoder = Advisories::Xz::Decoder.new(tar_xz_file(tar_member("a.json", "{}")))
      pid = decoder.instance_variable_get(:@pid)
      allow(Process).to receive(:kill).and_call_original
      allow(Process).to receive(:kill).with("KILL", -pid).and_raise(Errno::ESRCH)
      decoder.close
      expect(gone?(pid)).to be(true)
    end

    it "stops waiting for a stalled xz at the time limit, and kills it" do
      dir = Pathname(Dir.mktmpdir("fake-xz-"))
      @osv_dirs = [ *@osv_dirs, dir ]
      fake = dir.join("xz")
      fake.write("#!/bin/sh\nexec sleep 60\n")
      fake.chmod(0o755)
      stub_const("Advisories::Xz::COMMAND", fake.to_s)
      pids = spawned
      r = reader(tar_xz_file(tar_member("a.json", "{}")))
      r.time_limit = 1
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      expect { r.to_a }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz took longer than 0 minutes to read, so nothing was imported")
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 10
      expect(gone?(pids.sole)).to be(true) # killed, not left sleeping, and reaped
    end

    it "refuses a non-zero exit, a death by signal, or anything on stderr, with a clear reason" do
      dir = Pathname(Dir.mktmpdir("fake-xz-"))
      @osv_dirs = [ *@osv_dirs, dir ]
      path = tar_xz_file(tar_member("a.json", "{}"))
      { "exit 3" => "osv-all.tar.xz could not be decompressed (xz exited with status 3)",
        "kill -TERM $$" => "osv-all.tar.xz could not be decompressed (xz was stopped by signal TERM)",
        "cat; echo 'xz: (stdin): something odd' >&2" => "osv-all.tar.xz could not be decompressed (xz: something odd)",
        "echo 'xz: (stdin): broken' >&2; exit 1" => "osv-all.tar.xz could not be decompressed (xz: broken)" }.each_with_index do |(script, reason), i|
        fake = dir.join("xz#{i}")
        fake.write("#!/bin/sh\n#{script}\n")
        fake.chmod(0o755)
        stub_const("Advisories::Xz::COMMAND", fake.to_s)
        expect { read(path) }.to raise_error(Advisories::Unreadable, reason), script
      end
      stub_const("Advisories::Xz::COMMAND", dir.join("missing").to_s)
      expect { read(path) }.to raise_error(Advisories::Unreadable, "osv-all.tar.xz could not be decompressed: xz could not be started (ENOENT)")
    end
  end

  it "enumerates only with a block, so its xz child is always reaped, and tells an xz file by its magic bytes" do
    path = tar_xz_file(tar_member("a.json", "{}"))
    expect { reader(path).each }.to raise_error(ArgumentError, /with a block/)
    expect(reader(path).first.location).to eq("a.json") # Enumerable#first breaks out of the block: the child is reaped
    expect(described_class.xz?(path)).to be(true)
    expect(described_class.xz?(AdvisoryHelpers::OSV_FIXTURES.join("DSA-9001-1.json"))).to be(false)
  end
end
