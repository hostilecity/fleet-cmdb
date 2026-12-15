# Helpers for Ubuntu's triage (UB-TRIAGE-SOURCE): Canonical's VEX documents from UB-SPIKE (spec/fixtures/ubuntu/vex, CC BY-SA
# 4.0, see its README), and small documents in their shape, packed into a tar.xz as Canonical's vex-all.tar.xz is
# (vex/cve/<year>/<CVE>.json, vex/usn/<USN>.json).
module UbuntuVexHelpers
  VEX_FIXTURES = Rails.root.join("spec/fixtures/ubuntu/vex")

  def vex_fixture(name) = VEX_FIXTURES.join("#{name}.json").binread

  # Every fixture, at the path Canonical's archive has it under.
  def vex_fixture_entries
    VEX_FIXTURES.glob("*.json").sort.to_h do |file|
      name = file.basename(".json").to_s
      [ name.start_with?("USN-") ? "vex/usn/#{name}.json" : "vex/cve/#{name[/\d{4}/]}/#{name}.json", file.binread ]
    end
  end

  # A tar.xz of { path => document Hash or String }.
  def vex_archive(entries) = tar_xz_file(*entries.map { |name, document| tar_member(name, document.is_a?(Hash) ? JSON.generate(document) : document) })

  # A purl as VEX writes it.
  def vex_purl(package, version, arch: "source", distro: "resolute") = "pkg:deb/ubuntu/#{package}@#{version}?arch=#{arch}&distro=#{distro}"

  # One statement: products are purls (Strings).
  def vex_statement(cve, status, products, justification: nil, action: nil, notes: nil)
    { "vulnerability" => { "name" => cve }, "products" => products.map { |id| { "@id" => id } }, "status" => status,
      "justification" => justification, "action_statement" => action, "status_notes" => notes }.compact
  end

  def vex_document(*statements) = { "@context" => "https://openvex.dev/ns/v0.2.0", "author" => "Canonical Ltd.", "statements" => statements }

  def import_ubuntu_triage(archive, releases: [ "resolute" ], origin: "file", source: "vex-all.tar.xz", **)
    UbuntuTriage::Import.new(origin:, source:, releases:, **).call(UbuntuTriage.reader(archive))
  end
end

RSpec.configure { |config| config.include UbuntuVexHelpers }
