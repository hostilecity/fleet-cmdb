require "fiddle"
require "fiddle/import"

# Builds tar.xz archives for the Ubuntu advisory reader's specs (UB-OSV), in memory, without the xz command: the tar
# members are written by hand (so specs can make links, devices, "../" paths, pax and GNU long names) and compressed
# with liblzma's one-call encoder, through Fiddle as the reader's decoder is.
module TarXzHelpers
  module Encoder
    extend Fiddle::Importer

    dlload "liblzma.so.5"
    extern "int lzma_easy_buffer_encode(uint32_t, int, void*, void*, size_t, void*, void*, size_t)"
  end

  CHECK_CRC64 = 4

  # xz bytes of data (preset 6, CRC64, one stream).
  def xz(data)
    size = data.bytesize + (data.bytesize / 2) + 1024
    out = Fiddle::Pointer.malloc(size, Fiddle::RUBY_FREE)
    pos = Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T, Fiddle::RUBY_FREE)
    pos[0, Fiddle::SIZEOF_SIZE_T] = [ 0 ].pack("Q")
    input = Fiddle::Pointer[data]
    result = Encoder.lzma_easy_buffer_encode(6, CHECK_CRC64, nil, input, data.bytesize, out, pos, size)
    raise "lzma_easy_buffer_encode failed (#{result})" unless result.zero?

    out[0, pos[0, Fiddle::SIZEOF_SIZE_T].unpack1("Q")]
  end

  # One tar member: name (at most 100 bytes), data, typeflag ("0" file, "2" symlink, "3" device, "5" directory, "x" pax
  # header, "L" GNU long name), and prefix (ustar's, joined to the name with "/").
  def tar_member(name, data = "", type: "0", prefix: "", size: nil, checksum: nil)
    data = data.b
    header = [ name, "0000644", "0000000", "0000000", format("%011o", size || data.bytesize), format("%011o", 0), " " * 8, type, "",
               "ustar", "00", "", "", "0000000", "0000000", prefix ].pack("a100a8a8a8a12a12a8aa100a6a2a32a32a8a8a155").ljust(512, "\0")
    sum = checksum || header.sum(0)
    header[148, 8] = format("%06o\0 ", sum)
    header + data + ("\0" * ((512 - (data.bytesize % 512)) % 512))
  end

  # A pax extended header naming the next member's path.
  def pax_path(path)
    record = " path=#{path}\n"
    length = record.bytesize + 1
    length += 1 while "#{length}#{record}".bytesize != length
    tar_member("PaxHeader", "#{length}#{record}", type: "x")
  end

  def tar_end = "\0" * 1024

  # Writes xz(tar) to a temporary file and returns its path.
  def tar_xz_file(*members, compressed: nil)
    path = Pathname(Dir.mktmpdir("osv-txz-")).join("osv-all.tar.xz")
    @osv_dirs = [ *@osv_dirs, path.dirname ]
    path.binwrite(compressed || xz(members.join + tar_end))
    path
  end

  # A tar.xz of OSV records like Canonical's: { "osv/cve/2026/UBUNTU-CVE-2026-1.json" => record Hash or String }.
  def ubuntu_archive(entries) = tar_xz_file(*entries.map { |name, record| tar_member(name, record.is_a?(Hash) ? JSON.generate(record) : record) })

  # Canonical's OSV fixtures from UB-SPIKE (spec/fixtures/ubuntu/osv), as parsed Hashes.
  def ubuntu_fixture(id) = JSON.parse(Rails.root.join("spec/fixtures/ubuntu/osv/#{id}.json").read)
end

RSpec.configure { |config| config.include TarXzHelpers }
