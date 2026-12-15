require "rails_helper"

# The VEX-to-row mapping (UB-TRIAGE-SOURCE, UB-S12; UB-SPIKE's measurements of 2026-12-08), over Canonical's documents from
# UB-SPIKE and small ones in their shape.
RSpec.describe UbuntuTriage::Document do
  def parse(document, releases: [ "resolute" ]) = described_class.parse(document.is_a?(Hash) ? JSON.generate(document) : document, releases:)

  def rows(document, **) = parse(document, **).rows.map { |row| row.to_h.compact }

  it "stores each Ubuntu status as UB-SPIKE mapped it, from Canonical's documents" do
    expect(rows(vex_fixture("CVE-2011-3727"))).to eq([ { release: "resolute", package: "dokuwiki", cve_id: "CVE-2011-3727", status: "needed", priority: "low", priority_raw: "Low",
                                                         reason: "Minimal diff between lib/tpl/index.php in 0.0.20091225c-3 and 0.0.20110525a-2, so I'm marking oneiric as needed." } ])
    expect(rows(vex_fixture("CVE-2011-3699")).sole).to include(package: "libphp-adodb", status: "deferred") # "currently deferred"
    expect(rows(vex_fixture("CVE-2011-3699")).sole).not_to have_key(:priority) # none on a deferred statement: never guessed
    expect(rows(vex_fixture("CVE-2014-125087")).sole).to include(package: "java-xmlbuilder", status: "needs_triage", priority: "medium")
    expect(rows(vex_fixture("CVE-2014-4722")).sole).to include(package: "ocsinventory-server", status: "dne") # component_not_present
    ignored = rows(vex_fixture("CVE-2015-1283")).find { |row| row[:status] == "ignored" }
    expect(ignored).to include(package: "matanza", reason: a_string_starting_with("cmake 3.20.5 and forward uses"))
    expect(rows(vex_fixture("CVE-2026-90174")).map { |row| row[:status] }.tally).to include("pending", "not_affected") # "being actively worked on"
    expect(rows(vex_fixture("CVE-2026-5704")).sole).to include(package: "tar", status: "released", fixed_version: "1.35+dfsg-4ubuntu0.4")
    # Needs Pro is the pocket's, never a note's: the esm-apps row is in its pocket.
    expect(rows(vex_fixture("CVE-2023-44270")).sole).to include(release: "esm-apps/resolute", package: "node-postcss", status: "not_affected")
  end

  it "skips and counts statements about single binaries, products with no distro and other pockets, and reads no other release" do
    result = parse(vex_fixture("CVE-2015-1350")) # linux's own statement, then linux-libc-dev's, a single binary
    expect(result.rows.map(&:package)).to include("linux", "linux-aws")
    expect(result.rows.map(&:package)).not_to include("linux-libc-dev")
    expect(result.counts).to include("binary_only" => 1, "statements" => 2)
    document = vex_document(vex_statement("CVE-2026-0001", "affected", [ vex_purl("acme", "1.0-1", distro: "fips/resolute"), "pkg:deb/ubuntu/acme@1.0-1?arch=source",
                                                                       vex_purl("acme", "1.0-1", distro: "noble"), "pkg:npm/acme@1.0.0", 42 ]))
    expect(parse(document).counts).to include("other_pockets" => 1, "no_distro" => 1, "statements" => 1)
    expect(parse(document).rows).to be_empty
    expect(parse(vex_fixture("CVE-2011-3727"), releases: [ "noble" ]).rows.map(&:release)).to eq([ "noble" ]) # a release is kept only when asked for
  end

  it "stores an under_investigation or affected statement whose note it cannot read as the more cautious status" do
    product = [ vex_purl("acme", "1.0-1") ]
    statuses = [ [ "under_investigation", nil, nil ], [ "under_investigation", "deferred, maybe", nil ], [ "affected", nil, nil ],
                 # A phrase in Canonical's free text never picks a status: only the words before "CVE Notes / justification:".
                 [ "under_investigation", nil, "Ubuntu Security Team classified this CVE as of Low priority. CVE Notes / justification: it is currently deferred upstream" ],
                 [ "affected", "This package is vulnerable. CVE Notes / justification: someone decided to not fix it elsewhere", nil ] ]
    mapped = statuses.map { |status, action, notes| rows(vex_document(vex_statement("CVE-2026-0002", status, product, action:, notes:))).sole[:status] }
    expect(mapped).to eq(%w[needs_triage needs_triage needed needs_triage needed])
    odd = rows(vex_document(vex_statement("CVE-2026-0002", "affected", product, notes: "classified this CVE as of Untriaged priority."))).sole
    expect(odd).to include(priority_raw: "Untriaged")
    expect(odd).not_to have_key(:priority) # not one of Ubuntu's priorities: kept as written only
  end

  it "decodes purls, and refuses bad names, versions and statements as problems while reading the rest" do
    document = vex_document(vex_statement("CVE-2026-0003", "fixed", [ "pkg:deb/ubuntu/lib%2Bplus@1.0%2Bdfsg-1%7Eesm1?arch=source&distro=esm-apps%2Fresolute" ]),
                            vex_statement("CVE-2026-0004", "fixed", [ vex_purl("Bad_Name", "1.0") ]),
                            vex_statement("CVE-2026-0005", "fixed", [ vex_purl("acme", "1.0 1") ]),
                            vex_statement("CVE-2026-0006", "fixed", [ vex_purl("acme", "%FF") ]),
                            vex_statement("not-a-cve", "fixed", [ vex_purl("acme", "1.0") ]),
                            vex_statement("CVE-2026-0007", "maybe", [ vex_purl("acme", "1.0") ]),
                            "a string", { "products" => "none" })
    result = parse(document)
    expect(result.rows.map(&:to_h)).to eq([ { release: "esm-apps/resolute", package: "lib+plus", cve_id: "CVE-2026-0003", status: "released", priority: nil, priority_raw: nil,
                                              fixed_version: "1.0+dfsg-1~esm1", reason: nil } ])
    expect(result.problems).to eq([ [ "CVE-2026-0004", "names a source package that is not a valid name (resolute)" ],
                                    [ "CVE-2026-0005", "names acme at a version that is not valid (resolute)" ],
                                    [ "CVE-2026-0006", "names acme at a version that is not valid (resolute)" ],
                                    [ nil, "has a statement with no CVE id" ], [ "CVE-2026-0007", "has a statement with no OpenVEX status" ],
                                    [ nil, "has a statement that is not an object" ], [ nil, "has a statement with no list of products" ] ])
    expect(parse("{not json").problems).to eq([ [ nil, "is not valid JSON" ] ])
    expect(parse("[]").problems).to eq([ [ nil, "has no list of statements" ] ])
    expect(parse("\xFF".b).problems).to eq([ [ nil, "is not valid JSON" ] ])
    deep = "#{'[' * 20}#{']' * 20}"
    expect(parse(%({"statements": #{deep}})).problems).to eq([ [ nil, "is not valid JSON" ] ]) # nesting is capped
  end

  it "caps and cleans the reason, and keeps one row per source purl" do
    reason = "line one\u0000\nline two #{'x' * 600}"
    statement = vex_statement("CVE-2026-0008", "affected", [ vex_purl("acme", "1.0"), vex_purl("acme", "1.0"), vex_purl("other", "2.0") ],
                              action: "This package ... decided to not fix it. CVE Notes / justification: #{reason}")
    found = parse(vex_document(statement)).rows
    expect(found.map(&:package)).to eq(%w[acme other])
    expect(found.first.reason.length).to eq(512)
    expect(found.first.reason).to start_with("line one line two xxx")
  end

  # Review of #460: an empty, blank or justification-only note never raises; it reads as no note.
  it "reads empty, blank and justification-only notes as no note" do
    product = [ vex_purl("acme", "1.0-1") ]
    notes = [ "", "   ", "CVE Notes / justification: only free text", "CVE Notes / justification:" ]
    mapped = notes.flat_map do |text|
      [ { action: text }, { notes: text }, { action: text, notes: text } ].map do |fields|
        rows(vex_document(vex_statement("CVE-2026-0009", "under_investigation", product, **fields))).sole.values_at(:status, :reason)
      end
    end
    expect(mapped.map(&:first).uniq).to eq([ "needs_triage" ])
    expect(mapped.map(&:last).compact.uniq).to eq([ "only free text" ])
  end

  # Review of #460: a percent-encoded purl is decoded, and one found only that way is counted.
  it "decodes a percent-encoded release, and counts the products found only that way" do
    document = vex_document(vex_statement("CVE-2026-0010", "affected", [ "pkg:deb/ubuntu/acme@1.0-1?arch=source&distro=%72esolute",
                                                                         "pkg:deb/ubuntu/other@1.0-1?arch=source&distro=noble%2F" ]))
    result = parse(document)
    expect(result.rows.map { |row| [ row.release, row.package ] }).to eq([ %w[resolute acme] ])
    expect(result.counts["encoded_products"]).to eq(1)
  end
end
