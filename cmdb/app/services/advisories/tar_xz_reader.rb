module Advisories
  # The JSON documents of a tar.xz archive (UB-S06a, ADR 0036 section 4), Canonical's osv-all.tar.xz first: shared by
  # both Ubuntu feeds (UB-TRIAGE-SOURCE reuses it with limits of its own). Entries are streamed from the decompressor
  # straight into memory, one at a time, and yielded as Reader::Entry; nothing is written to disk, so no path taken from
  # the archive is ever opened.
  #
  # Limits (Limits; the Ubuntu OSV feed's are UBUNTU_OSV), each breaking it raising Unreadable, so the import stores
  # nothing and fails with the limit's name:
  # - compressed bytes: the file may be at most max_archive_bytes (the feed's download limit);
  # - decompressed bytes: every byte xz outputs counts, tar headers, padding and skipped members included, so a stream of
  #   skipped or empty members cannot get past the cap;
  # - entries: every member counts, skipped ones included.
  # Per entry, which refuses that entry (a problem the import reports as a malformed record) and goes on:
  # - bytes: an entry larger than record_bytes is read through, counted and refused, never held;
  # - values: an entry with more than values JSON values, estimated before parsing as its "{", "[" and "," bytes
  #   (an overestimate, since those in strings count too), is refused the same way: the bytes cap alone does not bound
  #   JSON.parse's memory (48 MiB of empty objects peaked at 3.0 GiB in UB-SPIKE, a million values at about 300 MiB).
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
    BLOCK = 512
    # A pax extended header or GNU long name is metadata for the next member: small, and at most two in a row.
    MAX_METADATA_BYTES = 64.kilobytes
    MAX_METADATA_RUN = 2
    REGULAR = [ "0", "\0", "7" ].freeze
    LINKS = %w[1 2].freeze
    DIRECTORY = "5".freeze
    STATS = %w[skipped_links skipped_special skipped_unsafe_paths skipped_other_files].freeze

    attr_reader :stats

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

    def each(&block)
      return enum_for(:each) unless block

      raise Unreadable, "#{@name} is not a file" unless @path.file?
      raise Unreadable, "#{@name} is larger than #{@max_archive_bytes / 1.megabyte} MiB" if @path.size > @max_archive_bytes

      @stats = STATS.index_with(0)
      @total = 0
      @entries = 0
      File.open(@path, "rb") do |file|
        decoder = Xz::Decoder.new(file)
        begin
          @decoder = decoder
          members(&block)
        ensure
          decoder.close
        end
      end
    rescue Xz::Corrupt => e
      raise Unreadable, "#{@name} #{e.message}"
    end

    private

    def members
      meta = {}
      run = 0
      loop do
        header = take(BLOCK, exact: false)
        break if header.nil? || header.bytesize < BLOCK && header.count("\0") == header.bytesize
        raise Unreadable, "#{@name} ends inside a tar header" if header.bytesize < BLOCK
        break if header.count("\0") == BLOCK # the end-of-archive marker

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
      values = bytes.count("{[,")
      if @limits.values && values > @limits.values
        return Reader::Entry.new(location:, bytes: nil, problem: "has more than #{@limits.values.to_fs(:delimited)} JSON values", named: named(bytes), oversized: true)
      end

      Reader::Entry.new(location:, bytes:, problem: nil)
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

    # Exactly n decompressed bytes (fewer only at the end of the stream with exact: false), counted against the cap.
    def take(n, exact: true)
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
