module Advisories
  # The JSON documents of a tar.xz archive (UB-S06a, ADR 0036 section 4), Canonical's osv-all.tar.xz first: shared by
  # both Ubuntu feeds (UB-TRIAGE-SOURCE reuses it with limits of its own). Entries are streamed from the decompressor
  # straight into memory, one at a time, and yielded as Reader::Entry; nothing is written to disk, so no path taken from
  # the archive is ever opened.
  #
  # Decompression is `xz -dc` in a child process (Advisories::Xz). After the tar end marker the reader keeps reading to
  # the end of xz's output, counted against the decompressed cap, refuses any byte there that is not zero padding, and
  # refuses the archive unless xz then exits cleanly: so the stream's integrity check, index and footer are verified, and
  # a truncated archive, a bad check, trailing garbage and a truncated second stream are refused (review of #423).
  # The child is killed on any cap, the time limit (time_limit=, which the import sets) or a refusal, and always reaped.
  #
  # Limits (Limits; the Ubuntu OSV feed's are UBUNTU_OSV), each breaking it raising Unreadable, so the import stores
  # nothing and fails with the limit's name:
  # - compressed bytes: the file may be at most max_archive_bytes (the feed's download limit);
  # - decompressed bytes: every byte xz outputs counts, tar headers, padding and skipped members included, so a stream of
  #   skipped or empty members cannot get past the cap;
  # - entries: every member counts, skipped ones included;
  # - time: past the import's deadline, checked on every read, so one large member cannot run past it.
  # Per entry, which refuses that entry (a problem the import reports as a malformed record) and goes on:
  # - bytes: an entry larger than record_bytes is read through, counted and refused, never held;
  # - values: an entry with more than values JSON values, estimated before parsing as about one value per "{", "[" or
  #   ",", and two for an object member (its key, found as `":`), is refused the same way: the bytes cap alone does not
  #   bound JSON.parse's memory (48 MiB of empty objects peaked at 3.0 GiB in UB-SPIKE; a million values peak at about
  #   420 MiB). Counted this way, the real archive's largest is 581,088 (USN-8961-1, 2026-12-08);
  # - numbers: an entry over DIGITS_FROM with a run of more than MAX_DIGITS ASCII digits is refused the same way, since
  #   Ruby parses a huge integer literal in superlinear time (10 million digits took 15.6 s), and the deadline is checked
  #   only between entries. The real archive's longest run is 64 digits.
  #
  # Only regular files whose name ends in .json are yielded. Links, devices and other special members, and members whose
  # path is absolute or has a ".." part, are skipped and counted in stats; so are other regular files. A refused entry's
  # Entry names the kept ecosystems whose names appear in the bytes read (named), so the import can count it per
  # ecosystem without parsing it.
  class TarXzReader
    include Enumerable

    Limits = Data.define(:record_bytes, :entries, :total_bytes, :values) do
      def record_words = "#{record_bytes / 1.megabyte} MiB"

      def total_words = "#{total_bytes / 1.gigabyte} GiB"
    end

    # Sized from UB-SPIKE (2026-12-08) with at least 3x headroom: 13.5 GiB decompressed, 78,914 members, largest record
    # 13.1 MiB, most values in one record 338,266 (USN-8961-1).
    UBUNTU_OSV = Limits.new(record_bytes: 48.megabytes, entries: 300_000, total_bytes: 48.gigabytes, values: 1_000_000)
    XZ_MAGIC = "\xFD7zXZ\x00".b
    MAX_DIGITS = 1_000
    # Only an entry this large is searched for a long number: a smaller one cannot hold a number that takes Ruby more
    # than about half a second to parse (1 million digits took 0.43 s), and the deadline is checked between entries.
    DIGITS_FROM = 1.megabyte
    LONG_RUN = ("0" * (MAX_DIGITS + 1)).b
    KEY = "\":".b
    BLOCK = 512
    # A pax extended header or GNU long name is metadata for the next member: small, and at most two in a row.
    MAX_METADATA_BYTES = 64.kilobytes
    MAX_METADATA_RUN = 2
    REGULAR = [ "0", "\0", "7" ].freeze
    LINKS = %w[1 2].freeze
    DIRECTORY = "5".freeze
    STATS = %w[skipped_links skipped_special skipped_unsafe_paths skipped_other_files largest_values].freeze

    attr_reader :stats

    # The import's time limit, in seconds from now: the read's deadline and the xz child's CPU-time limit.
    def time_limit=(seconds)
      @time_limit = seconds
      @deadline = seconds && Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    end

    # ecosystems: the ecosystem names to look for in a refused entry.
    def self.xz?(path) = File.binread(path, XZ_MAGIC.bytesize) == XZ_MAGIC

    def initialize(path, name: nil, max_archive_bytes:, limits: UBUNTU_OSV, ecosystems: Ecosystems.imported)
      @path = Pathname(path)
      @name = name || @path.basename.to_s
      @max_archive_bytes = max_archive_bytes
      @limits = limits
      @needles = ecosystems.to_h { |ecosystem| [ ecosystem, "\"#{ecosystem}\"".b ] }
      @stats = STATS.index_with(0)
    end

    # Enumerate with a block only (review of #423): an external enumerator that was dropped part-way would leave the xz
    # child running, since nothing would reach the ensure that reaps it.
    def each(&block)
      raise ArgumentError, "enumerate #{self.class.name} with a block, so its xz child is always reaped" unless block

      raise Unreadable, "#{@name} is not a file" unless @path.file?
      raise Unreadable, "#{@name} is larger than #{@max_archive_bytes / 1.megabyte} MiB" if @path.size > @max_archive_bytes

      @stats = STATS.index_with(0)
      @total = 0
      @entries = 0
      decoder = Xz::Decoder.new(@path, cpu_seconds: @time_limit, deadline: @deadline)
      begin
        @decoder = decoder
        members(&block)
        @decoder.finish!
      ensure
        decoder.close
      end
    rescue Xz::Corrupt => e
      raise Unreadable, "#{@name} #{e.message}"
    rescue Xz::TimedOut
      raise Unreadable, too_slow
    end

    private

    def members
      meta = {}
      run = 0
      loop do
        header = take(BLOCK, exact: false)
        # A tar archive ends with a marker (review of #423): one cut at a member boundary would otherwise pass.
        raise Unreadable, "#{@name} ends without the tar end-of-archive marker" if header.nil? || (header.bytesize < BLOCK && header.count("\0") == header.bytesize)
        raise Unreadable, "#{@name} ends inside a tar header" if header.bytesize < BLOCK
        if header.count("\0") == BLOCK # the end-of-archive marker
          drain!
          break
        end

        type, size, path = parse_header(header)
        if %w[x L K].include?(type)
          run += 1
          raise Unreadable, "#{@name} has a tar metadata header that is too large or repeated" if size > MAX_METADATA_BYTES || run > MAX_METADATA_RUN

          data = take(size)
          skip_padding(size)
          meta.merge!(type == "x" ? pax(data) : { type => data.delete("\0") })
          next
        end

        count_entry!
        path = meta["path"] || meta["L"] || path
        link = meta.key?("K") || LINKS.include?(type)
        meta = {}
        run = 0
        entry = member(type, size, path, link)
        skip_padding(size)
        yield entry if entry
      end
    end

    # Reads (or skips) one member's data; the Entry to yield, or nil for a member that is skipped.
    def member(type, size, path, link)
      kind = if link then "skipped_links"
      elsif type == DIRECTORY then nil
      elsif !REGULAR.include?(type) then "skipped_special"
      elsif unsafe?(path) then "skipped_unsafe_paths"
      elsif !path.end_with?(".json") then "skipped_other_files"
      end
      if kind || type == DIRECTORY
        @stats[kind] += 1 if kind
        discard(size)
        return nil
      end

      location = Record.clean_text(path, 256) || "?"
      if size > @limits.record_bytes
        return Reader::Entry.new(location:, bytes: nil, problem: "is larger than #{@limits.record_words}", named: discard(size, scan: true), oversized: true)
      end

      bytes = take(size)
      problem = if @limits.values && values(bytes) > @limits.values then "has more than #{@limits.values.to_fs(:delimited)} JSON values"
      elsif bytes.bytesize > DIGITS_FROM && long_number?(bytes) then "has a number longer than #{MAX_DIGITS.to_fs(:delimited)} digits"
      end
      return Reader::Entry.new(location:, bytes: nil, problem:, named: named(bytes), oversized: true) if problem

      Reader::Entry.new(location:, bytes:, problem: nil)
    end

    # Whether the bytes hold a run of more than MAX_DIGITS ASCII digits, with no regex (review of #423: /[0-9]{1001}/
    # backtracked at every offset inside a run, about 1,000 times the entry's size, and Rails' Regexp.timeout firing
    # there aborted Ruby 3.3). Every digit becomes "0" (tr, which maps the range in one pass), then a substring search
    # for 1,001 zeros: both linear, in C.
    def long_number?(bytes) = bytes.tr("0-9", "0").include?(LONG_RUN)

    # About one value per "{", "[" or ",", and two for an object member (its key ends with `":`); stops counting keys once
    # past the cap. Keys are counted only when they could matter: every member but an object's first follows a ",", and
    # the first follows its "{", so there are at most as many keys as those bytes, and the estimate is at most twice their
    # count. Below half the cap no key needs counting (the real archive's largest count is 338,266), which spares a scan.
    #
    # largest_values (owner item 5 of #423) records the largest full estimate so far, so growth toward the cap shows on
    # Data sources before it bites. An entry's keys are counted when its estimate could pass that too (twice its count
    # above it; third review of #423: following the entry with the most of those bytes missed one with more keys).
    def values(bytes)
      count = bytes.count("{[,")
      largest = @stats["largest_values"]
      return count if count * 2 <= @limits.values && count * 2 <= largest

      at = 0
      while count <= @limits.values && (at = bytes.index(KEY, at))
        count += 1
        at += KEY.bytesize
      end
      @stats["largest_values"] = count if count > largest
      count
    end

    # Everything after the end marker, to the end of xz's output: counted, and only zero padding (tar pads to a record of
    # 10 KiB). Reaching the end makes the decoder check xz's exit.
    def drain!
      while (chunk = take(Xz::CHUNK * 16, exact: false))
        raise Unreadable, "#{@name} has data after the end of its tar archive" unless chunk.count("\0") == chunk.bytesize
      end
    end

    def count_entry!
      @entries += 1
      raise Unreadable, "#{@name} has more than #{@limits.entries.to_fs(:delimited)} entries" if @entries > @limits.entries
    end

    # [type, size, path] from a ustar (or GNU, or v7) header, checksum verified.
    def parse_header(header)
      stored = octal(header[148, 8])
      raise Unreadable, "#{@name} is not a readable tar archive" unless stored == header.sum(0) - header[148, 8].sum(0) + 8 * 32

      name = cstring(header[0, 100])
      prefix = header[257, 5] == "ustar" ? cstring(header[345, 155]) : ""
      [ header[156], size(header[124, 12]), prefix.empty? ? name : "#{prefix}/#{name}" ]
    end

    def size(field)
      return field.bytes.drop(1).reduce(field.getbyte(0) & 0x7f) { |n, b| (n << 8) | b } if field.getbyte(0) & 0x80 != 0 # base-256

      octal(field)
    end

    def octal(field)
      text = cstring(field).strip
      raise Unreadable, "#{@name} is not a readable tar archive" unless text.match?(/\A[0-7]+\z/)

      text.to_i(8)
    end

    def cstring(field) = field.split("\0", 2).first.to_s.dup.force_encoding(Encoding::UTF_8).scrub("?")

    # A pax extended header's records ("<length> <key>=<value>\n"): only path is used.
    def pax(data)
      data.dup.force_encoding(Encoding::UTF_8).scrub("?").each_line("\n").each_with_object({}) do |line, all|
        key, value = line.chomp.split(" ", 2).last.to_s.split("=", 2)
        all["path"] = value.delete("\0") if key == "path" && value
      end
    end

    def unsafe?(path) = path.empty? || path.start_with?("/") || path.split("/").include?("..")

    def skip_padding(size)
      pad = (BLOCK - size % BLOCK) % BLOCK
      take(pad) if pad.positive?
    end

    # Reads and drops size bytes, in chunks; with scan, the kept ecosystems named in them (across chunk boundaries).
    def discard(size, scan: false)
      found = Set.new
      tail = "".b
      remaining = size
      while remaining.positive?
        chunk = take([ remaining, Xz::CHUNK * 16 ].min)
        remaining -= chunk.bytesize
        next unless scan

        window = tail + chunk
        @needles.each { |ecosystem, needle| found << ecosystem if window.include?(needle) }
        tail = window.byteslice([ window.bytesize - longest_needle, 0 ].max, longest_needle)
      end
      scan ? found.to_a.sort : nil
    end

    def longest_needle = @longest_needle ||= @needles.values.map(&:bytesize).max.to_i

    def named(bytes) = @needles.filter_map { |ecosystem, needle| ecosystem if bytes.include?(needle) }.sort

    def too_slow = "#{@name} took longer than #{@time_limit / 60} minutes to read, so nothing was imported"

    # Exactly n decompressed bytes (fewer only at the end of the stream with exact: false), counted against the cap.
    def take(n, exact: true)
      raise Unreadable, too_slow if @deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) > @deadline

      data = "".b
      while data.bytesize < n
        chunk = @decoder.read(n - data.bytesize) or break
        data << chunk
      end
      @total += data.bytesize
      raise Unreadable, "#{@name} decompresses to more than #{@limits.total_words}" if @total > @limits.total_bytes
      raise Unreadable, "#{@name} ends inside a tar member" if exact && data.bytesize < n
      return nil if data.empty? && !exact

      data
    end
  end
end
