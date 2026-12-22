require "rails_helper"

# The op-works baseline's evidence on the Configuration tab (UB-AGENT-EVIDENCE, UB-A04b, FR-S.7; approved mockup
# docs/mockups/ubuntu/app-config.html): areas of their own, and the facts of other systems hidden behind a link.
RSpec.describe "Baseline evidence on the Configuration tab", :signed_in, type: :request do
  let!(:host) { enrolled_host(name: "App server").first }
  let(:unsupported) { { "state" => "unsupported", "value" => nil, "reason" => "this agent version has no reader for this fact" } }
  let(:ubuntu_keys) { %w[kernel.metapackage livepatch.state needrestart.mode pro.attached pro.contract_expires pro.services snaps.count] }
  let(:evidence) do
    { "apt.sources" => [ "mirror.example.lan resolute main universe", "download.docker.com resolute stable" ],
      "apt.vendor_packages" => [ "containerd.io amd64 2.2.2-1 download.docker.com", "docker-ce amd64 5:29.1.3-1 download.docker.com" ],
      "pro.attached" => true, "pro.services" => %w[esm-apps esm-infra], "pro.contract_expires" => "2027-01-31", "livepatch.state" => "absent",
      "snaps.count" => 0, "needrestart.mode" => "l", "kernel.metapackage" => %w[linux-generic] }.transform_values { |value| ok_fact(value) }
  end

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  def on(id, version) = record_inventory(host, os: { "id" => id, "version_id" => version, "pretty_name" => "x" })

  def words(node) = node.xpath(".//text()").map(&:text).join(" ").squish

  def tab(**params)
    get "/hosts/#{host.id}/config", params: params
    expect(response).to have_http_status(:ok)
  end

  # { area => { fact => [state, value, reason] } }
  def areas
    page.css("#facts_section .group-head").to_h do |head|
      rows = head.next_element.css("tbody tr").to_h { |row| [ row.at_css(".mono").text, row.css("td")[1..].map { |td| words(td) } ] }
      [ head.text.squish, rows ]
    end
  end

  def other_facts = page.at_css("#other_facts")&.then { |line| words(line) }

  it "groups the evidence under Package sources and Ubuntu baseline, in the mockup's words" do
    on("ubuntu", "26.04")
    record_config(host, evidence)
    tab(facts: "all")
    expect(areas.keys.last(2)).to eq([ "Package sources", "Ubuntu baseline" ])
    expect(areas["Package sources"]).to eq(
      "apt.sources" => [ "OK", "download.docker.com resolute stable mirror.example.lan resolute main universe", "—" ],
      "apt.vendor_packages" => [ "OK", "2 packages: containerd.io, docker-ce", "—" ]
    )
    expect(areas["Ubuntu baseline"].transform_values(&:second)).to eq(
      "kernel.metapackage" => "linux-generic", "livepatch.state" => "absent", "needrestart.mode" => "l", "pro.attached" => "true",
      "pro.contract_expires" => "2027-01-31", "pro.services" => "esm-apps, esm-infra", "snaps.count" => "0"
    )
    expect(other_facts).to be_nil
  end

  it "says none, not nothing, for an empty list, and escapes what an agent sends" do
    on("ubuntu", "26.04")
    record_config(host, evidence.merge("apt.sources" => ok_fact([]), "apt.vendor_packages" => ok_fact([]), "pro.services" => ok_fact([]),
                                       "kernel.metapackage" => ok_fact([ "<script>x</script>" ])))
    tab(facts: "all")
    expect(areas["Package sources"].transform_values(&:second)).to eq("apt.sources" => "none", "apt.vendor_packages" => "0 packages")
    expect(areas["Ubuntu baseline"]["pro.services"].second).to eq("none")
    expect(response.body).to include("&lt;script&gt;x").and(satisfy { |body| !body.include?("<script>x") })
  end

  it "leaves another system's facts out on a Debian host, says how many, and lists them on request" do
    on("debian", "13")
    record_config(host, evidence.slice("apt.sources", "apt.vendor_packages").merge(ubuntu_keys.index_with(unsupported)))
    tab(facts: "all")
    expect(areas).not_to have_key("Ubuntu baseline")
    total = ConfigManifest.current.facts.size - 7
    expect(page.at_css("#facts_section > p.muted").text).to start_with("#{total} facts in the latest snapshot: ").and include(" 1 unsupported,")
    expect(words(page.at_css("#facts_pager"))).to start_with("Showing all #{total} facts.")
    expect(other_facts).to eq("7 facts for other systems are not listed here: they do not apply to this host's operating system. Show the 7 facts for other systems")

    get page.at_css("#other_facts a")["href"]
    expect(other_facts).to eq("Listed: 7 facts for other systems, which do not apply to this host's operating system. Hide the facts for other systems")
    expect(areas["Ubuntu baseline"]).to eq(ubuntu_keys.index_with([ "Not applicable", "No value", "Not applicable to Debian 13" ]))
    expect(page.at_css("#check_filters input[name=other_facts]")).to be_nil # no rules, so no form
    expect(Rack::Utils.parse_query(URI(page.at_css("#other_facts a")["href"]).query)).to eq("facts" => "all")
  end

  it "keeps the choice when the checks are filtered" do
    define_cis_rules(cis_rule_hash)
    on("debian", "13")
    record_config(host)
    tab(other_facts: "1")
    expect(page.at_css("#check_filters input[name=other_facts]")["value"]).to eq("1")
  end

  it "never hides what an older agent could not report on a host the fact is for, or on one whose system is not known" do
    record_config(host, ubuntu_keys.index_with(unsupported)) # no inventory yet
    tab
    expect(areas["Ubuntu baseline"].keys).to match_array(ubuntu_keys)
    expect(other_facts).to be_nil

    on("ubuntu", "26.04")
    tab
    expect(areas["Ubuntu baseline"]).to eq(ubuntu_keys.index_with([ "Unsupported", "No value", "this agent version has no reader for this fact" ]))
  end

  it "shows a value that was read whatever the host's system, and names a release outside the profile" do
    on("fedora", "44")
    record_config(host, ubuntu_keys.index_with(unsupported).merge("snaps.count" => ok_fact(3)))
    tab(facts: "all", other_facts: "1")
    expect(other_facts).to start_with("Listed: 8 facts") # both apt facts are missing, and are for Debian and Ubuntu
    expect(areas["Ubuntu baseline"]["pro.attached"].last).to eq("Not applicable to Fedora 44")
    expect(words(page.at_css("#facts_section"))).to include("snaps.count Installed snaps OK 3 —")
  end

  it "keeps the versions in the snapshot comparison, where a vendor upgrade is the change" do
    on("ubuntu", "26.04")
    travel_to(2.hours.ago) { record_config(host, evidence) }
    record_config(host, evidence.merge("apt.vendor_packages" => ok_fact([ "docker-ce amd64 5:29.1.4-1 download.docker.com" ])))
    get "/hosts/#{host.id}/config/compare"
    expect(words(page.at_css("#change_apt-vendor_packages"))).to include("docker-ce amd64 5:29.1.3-1", "docker-ce amd64 5:29.1.4-1")
  end
end
