require "open3"

# Builds tar.xz archives for the Ubuntu advisory reader's specs (UB-OSV), without touching disk for the tar: the members
# are written by hand (so specs can make links, devices, "../" paths, pax and GNU long names) and compressed with the
# xz command, as the reader decompresses with it.
module TarXzHelpers
  # xz bytes of data. options: xz's own, such as "-0" or "--check=crc32".
  def xz(data, *options)
    out, err, status = Open3.capture3("xz", "--compress", "--stdout", "-T1", *options, stdin_data: data, binmode: true)
    raise "xz failed: #{err}" unless status.success?

    out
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
