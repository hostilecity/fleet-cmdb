require "rails_helper"

# The one CVE id rule (UB-CVE-IDS #399, ADR 0036 section 4): an advisory's id and every alias, distribution prefix
# removed, CVE-shaped only. The Ruby helper and the SQL function advisory_cve_ids must agree, prefixes included.
RSpec.describe AdvisoryCves do
  def sql_of(id, aliases)
    connection = ApplicationRecord.connection
    PG::TextDecoder::Array.new.decode(connection.select_value("SELECT advisory_cve_ids(#{connection.quote(id)}::varchar, " \
                                                              "#{connection.quote(PG::TextEncoder::Array.new.encode(aliases))}::varchar[])"))
  end

  # [advisory id, aliases, CVE ids]. A let, not a constant: a constant here would be top-level and clash with other specs'.
  let(:cases) do
    [
      [ "DEBIAN-CVE-2026-1234", [ "CVE-2026-1234" ], [ "CVE-2026-1234" ] ],                         # a Debian CVE record
      [ "DEBIAN-CVE-2026-1234", [], [ "CVE-2026-1234" ] ],                                          # ... without upstream
      [ "UBUNTU-CVE-2026-5704", [ "CVE-2026-5704" ], [ "CVE-2026-5704" ] ],                         # an Ubuntu CVE record
      [ "USN-8477-1", %w[UBUNTU-CVE-2026-5704 UBUNTU-CVE-2026-0002 UBUNTU-CVE-2026-5704], %w[CVE-2026-0002 CVE-2026-5704] ], # a USN
      [ "DSA-6001-1", %w[CVE-2026-0003 CVE-2026-0001 CVE-2026-0003], %w[CVE-2026-0001 CVE-2026-0003] ], # a DSA, plain aliases
      [ "DLA-4001-1", %w[DEBIAN-CVE-2026-0001 CVE-2026-0001], [ "CVE-2026-0001" ] ],                # prefixed and plain: once
      [ "LSN-0110-1", %w[UBUNTU-CVE-2026-0004], [ "CVE-2026-0004" ] ],                              # a Livepatch notice
      [ "LSN-0111-1", [], [] ],
      [ "CVE-2026-0005", [], [ "CVE-2026-0005" ] ],                                                 # a plain CVE id
      [ "USN-1-1", [ "TEMP-0000000-ABCDEF", "LP-2101234", "ALPINE-CVE-2026-0006", "debian-CVE-2026-0007", "UBUNTU-DEBIAN-CVE-2026-0008",
                     "DEBIAN-UBUNTU-CVE-2026-0009", "CVE-2026-123", "CVE-26-1234", "CVE-2026-12345678901234567890", "CVE-2026-1234\n",
                     " CVE-2026-1234", "CVE-2026-1234 ", "CVE-2026-١٢٣٤", "UBUNTU-", "DEBIAN-", "", "CVE-2026-1234X",
                     "cve-2026-1234", "UBUNTU-cve-2026-1234" ], [] ], # junk; the pattern is case-sensitive, as the prefixes are
      [ "GHSA-xxxx-yyyy-zzzz", [ "CVE-2026-1234567890123456789" ], [ "CVE-2026-1234567890123456789" ] ] # 19 digits, the longest
    ]
  end

  it "returns the sorted, distinct CVE ids of an advisory id and its aliases, each with a distribution prefix removed" do
    cases.each { |id, aliases, cves| expect(described_class.of(id, aliases)).to eq(cves), "#{id} #{aliases}" }
    expect(described_class.of("USN-8477-1", nil)).to eq([])
  end

  it "agrees with the SQL function advisory_cve_ids, case by case" do
    cases.each { |id, aliases, cves| expect(sql_of(id, aliases)).to eq(cves), "#{id} #{aliases}" }
    expect(sql_of("DEBIAN-CVE-2026-1234", [])).to eq([ "CVE-2026-1234" ])
  end

  it "strips exactly the table's prefixes, in Ruby and in the SQL function, which names no other" do
    expect(Ecosystems::ADVISORY_PREFIXES).to eq(%w[DEBIAN- UBUNTU-])
    Ecosystems::ADVISORY_PREFIXES.each do |prefix|
      expect(described_class.of("#{prefix}CVE-2026-0001", [ "#{prefix}CVE-2026-0002" ])).to eq(%w[CVE-2026-0001 CVE-2026-0002])
      expect(sql_of("#{prefix}CVE-2026-0001", [ "#{prefix}CVE-2026-0002" ])).to eq(%w[CVE-2026-0001 CVE-2026-0002])
    end
    definition = ApplicationRecord.connection.select_value("SELECT pg_get_functiondef('advisory_cve_ids(varchar, varchar[])'::regprocedure)")
    expect(definition.scan(/\^\(([A-Z|-]+)\)/).flatten.sole.split("|")).to eq(Ecosystems::ADVISORY_PREFIXES)
    expect(definition).to include("IMMUTABLE")
  end

  it "lists every form of a CVE id, and tells a distribution's own record of a CVE from one naming it" do
    expect(described_class.forms("CVE-2026-5704")).to eq(%w[CVE-2026-5704 DEBIAN-CVE-2026-5704 UBUNTU-CVE-2026-5704])
    expect(described_class.forms("CVE-2026-5704").map { |form| described_class.cve(form) }.uniq).to eq([ "CVE-2026-5704" ])
    expect(described_class.forms_sql("k.cve_id")).to eq("ARRAY[k.cve_id, 'DEBIAN-' || k.cve_id, 'UBUNTU-' || k.cve_id]::varchar[]")
    expect(described_class.sql).to eq("advisory_cve_ids(advisories.advisory_id, advisories.aliases)")
    expect(described_class.sql("a")).to eq("advisory_cve_ids(a.advisory_id, a.aliases)")
    expect([ described_class::ADVISORIES_SQL, described_class::A_SQL ]).to eq([ described_class.sql, described_class.sql("a") ])
    expect(described_class.own_record?("UBUNTU-CVE-2026-5704", "CVE-2026-5704")).to be(true)
    expect(described_class.own_record?("DEBIAN-CVE-2026-5704", "CVE-2026-5704")).to be(true)
    expect(described_class.own_record?("CVE-2026-5704", "CVE-2026-5704")).to be(false) # as before: not a distribution's record
    expect(described_class.own_record?("USN-8477-1", "CVE-2026-5704")).to be(false)
    expect(described_class.own_record?("UBUNTU-CVE-2026-5704", "CVE-2026-5705")).to be(false)
  end

  it "refuses a prefix that could not be written into SQL as a literal" do
    stub_const("Ecosystems::ADVISORY_PREFIXES", [ "DEBIAN-", "X'-" ])
    expect { described_class.forms_sql("k.cve_id") }.to raise_error(ArgumentError, /unsafe advisory prefix/)
  end

  # The spec's check (UB-CVE-IDS, UB-S31): no code outside the prefix table names a distribution prefix.
  it "leaves the prefix table the only code in app/ and lib/ that names a distribution prefix" do
    offenders = Dir[Rails.root.join("{app,lib}/**/*.{rb,erb,rake}")].flat_map do |path|
      File.readlines(path).each_with_index.filter_map do |line, i|
        code = line.sub(/(\A|\s)#(?!\{).*/, "") # comments out
        "#{Pathname(path).relative_path_from(Rails.root)}:#{i + 1}" if code.match?(/DEBIAN-|UBUNTU-/)
      end
    end
    expect(offenders).to eq([ "app/models/ecosystems.rb:#{File.readlines(Rails.root.join('app/models/ecosystems.rb')).index { |l| l.include?('ADVISORY_PREFIXES =') } + 1}" ])
  end
end
