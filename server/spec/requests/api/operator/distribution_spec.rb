require "rails_helper"

# The host's distribution in the operator API's host and compliance reads (UB-API #405, owner decision 9 of ADR 0036,
# 2026-12-07; FR-S.6, FR-S.7; docs/backlog/specs/ub-api.md). Every answer that carries a host, and the compliance read,
# gives the latest inventory's os id and version_id and whether they are exactly a row of the fleet profile, null before
# the first inventory, and never anything else from the inventory (pretty_name, the kernel, the matching profile, Pro).
module OperatorDistributionSpec
  # os-release as each kind of host reports it, and the field each must read as.
  KINDS = {
    "debian 13" => [ { "id" => "debian", "version_id" => "13", "pretty_name" => "Debian GNU/Linux 13 (trixie)" }, true ],
    "ubuntu 26.04" => [ { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }, true ],
    "ubuntu 26.10" => [ { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" }, false ],
    "ubuntu 24.04" => [ { "id" => "ubuntu", "version_id" => "24.04", "pretty_name" => "Ubuntu 24.04.3 LTS" }, false ],
    "debian 14" => [ { "id" => "debian", "version_id" => "14", "pretty_name" => "Debian GNU/Linux 14 (forky)" }, false ],
    "Debian 13 with an upper-case id (returned as reported, compared as matching compares it)" => [ { "id" => "Debian", "version_id" => "13", "pretty_name" => "Debian GNU/Linux 13 (trixie)" }, true ],
    "debian 13.0 (version_id compared exactly, never as a number)" => [ { "id" => "debian", "version_id" => "13.0", "pretty_name" => "Debian GNU/Linux 13 (trixie)" }, false ],
    "debian without version_id" => [ { "id" => "debian", "version_id" => nil, "pretty_name" => "Debian GNU/Linux forky/sid" }, false ]
  }.freeze
end

RSpec.describe "Operator API distribution", type: :request do
  let(:address) { "192.0.2.20" }
  let!(:console) { ServiceCredentials.create!(name: "VM console", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM) }
  let(:credential) { console.plaintext }

  def kinds = OperatorDistributionSpec::KINDS

  def expected(os) = { "id" => os["id"], "version_id" => os["version_id"], "in_fleet_profile" => kinds.values.find { |o, _| o == os }.last }

  def op_post(path, body = {}) = post_api("/api/operator/v1#{path}", body, credential, headers: { "REMOTE_ADDR" => address })

  def op_get(path, params = {})
    get "/api/operator/v1#{path}", params:, headers: api_headers(credential).merge("REMOTE_ADDR" => address)
  end

  def expect_contract(name)
    expect(response).to have_http_status(:success)
    expect(OperatorApi::Schema.errors(name, 1, json)).to eq([]), -> { json.inspect }
  end

  # A host this credential pre-registered and enrolled through the real flow, with an inventory reporting os (none: nil).
  def own_host(os, hostname: "vm-01.example.lan")
    op_post("/hosts", { "name" => hostname.split(".").first, "hostname" => hostname })
    host = Host.find(json.dig("host", "id"))
    post_api("/api/v1/enroll", { schema_version: 1, agent_version: "0.1.0", token: json.dig("enrollment_token", "token"), hostname:, machine_id: nil })
    host.reload.tap { |h| record_inventory(h, os:, hostname:) unless os == :none }
  end

  # An inventory row written directly, for factory hosts (the page of 50).
  def inventory!(host, os)
    HostInventory.create!(host:, stable: { "os" => os }, volatile: {}, stable_hash: SecureRandom.hex(32), report_id: SecureRandom.uuid, schema_version: 1,
                          collected_at: Time.current, received_at: Time.current)
  end

  OperatorDistributionSpec::KINDS.each do |label, (os, in_profile)|
    it "reads a #{label} host as in_fleet_profile #{in_profile} in every answer that carries it, each valid against its schema" do
      host = own_host(os)
      field = { "id" => os["id"], "version_id" => os["version_id"], "in_fleet_profile" => in_profile }

      op_get("/hosts/#{host.id}")
      expect_contract("host.response")
      expect(json.dig("host", "distribution")).to eq(field)
      op_get("/hosts", { hostname: "vm-01.example.lan" })
      expect_contract("hosts.response")
      expect(json["hosts"].map { |h| h["distribution"] }).to eq([ field ])
      op_get("/hosts/#{host.id}/compliance")
      expect_contract("compliance.response")
      expect(json["distribution"]).to eq(field)
      expect(json.keys.first(2)).to eq(%w[host_id distribution]) # top level, beside host_id
      expect(response.body).not_to include(os["pretty_name"])
      # Off the profile, both parts say so, so no gate passes the host on its counts (ADR 0036 once-over default 1).
      %w[cis vulnerabilities].each do |part|
        expect(json.dig(part, "caveats").include?({ "code" => "distribution_not_in_profile", "scope" => "host" })).to be(!in_profile)
      end

      op_post("/hosts/#{host.id}/retire", { "hostname" => "vm-01.example.lan" })
      expect_contract("host.response")
      expect(json.dig("host", "distribution")).to eq(field)
      op_get("/hosts/#{host.id}") # a retired host keeps what its last machine reported
      expect(json.dig("host", "distribution")).to eq(field)
    end
  end

  it "is null before the first inventory: a pre-registered host, a new token for it, and an enrolled host that never reported" do
    op_post("/hosts", { "name" => "vm-01", "hostname" => "vm-01.example.lan" })
    expect_contract("host-token.response")
    expect(json["host"]).to include("distribution" => nil)
    id = json.dig("host", "id")
    op_post("/hosts/#{id}/enrollment_token")
    expect_contract("host-token.response")
    expect(json["host"]).to include("distribution" => nil)
    op_get("/hosts/#{id}")
    expect(json["host"]).to include("distribution" => nil)

    silent = own_host(:none, hostname: "vm-02.example.lan")
    op_get("/hosts/#{silent.id}")
    expect_contract("host.response")
    expect(json["host"]).to include("enrollment_state" => "active", "distribution" => nil)
    op_get("/hosts/#{silent.id}/compliance")
    expect_contract("compliance.response")
    expect(json["distribution"]).to be_nil
    op_post("/hosts/#{silent.id}/retire", { "hostname" => "vm-02.example.lan" })
    expect(json["host"]).to include("distribution" => nil)
  end

  it "says only what is known when the inventory could not read os-release: id and version_id null, never in the profile" do
    host = own_host(nil)
    op_get("/hosts/#{host.id}")
    expect_contract("host.response")
    expect(json.dig("host", "distribution")).to eq("id" => nil, "version_id" => nil, "in_fleet_profile" => false)
    op_get("/hosts/#{host.id}/compliance")
    expect_contract("compliance.response")
    expect(json["distribution"]).to eq("id" => nil, "version_id" => nil, "in_fleet_profile" => false)
  end

  it "reads a Ubuntu 26.04 host matched on a Pro profile like any 26.04 host, with nothing about Pro (ADR 0036 Amendment 1)" do
    host = own_host(kinds["ubuntu 26.04"].first)
    package_set!(host)
    vulns_evaluated!(host, ecosystem: "Ubuntu:26.04:LTS+pro")
    op_get("/hosts/#{host.id}/compliance")
    expect_contract("compliance.response")
    expect(json["distribution"]).to eq("id" => "ubuntu", "version_id" => "26.04", "in_fleet_profile" => true)
    op_get("/hosts/#{host.id}")
    expect(json.dig("host", "distribution")).to eq("id" => "ubuntu", "version_id" => "26.04", "in_fleet_profile" => true)
    expect(response.body).not_to match(/\+pro|"pro|esm/i) # in_fleet_profile aside, no word of Pro
    op_get("/hosts/#{host.id}/compliance") # the read that knows the +pro profile key (review of #427, N2)
    expect(json.dig("vulnerabilities", "evaluated")).to be(true)
    expect(response.body).not_to match(/\+pro|"pro|esm/i)
  end

  # Review of #427, B1: a re-enrollment hands the host to a new machine, so the previous machine's inventory is not
  # presented as the host's, from the start of the re-enrollment until the rebuilt machine reports.
  it "is null from a re-enrollment until the rebuilt machine's first inventory, and the compliance read says so" do
    host = own_host(kinds["debian 13"].first)
    revoked = own_host(kinds["debian 13"].first, hostname: "vm-02.example.lan")
    revoked.revoke!(actor: Audit::SYSTEM)

    # The dashboard's copy (the summary, UB-DASH #392) follows the same rule at every step (review of #437).
    summary = -> { HostComplianceSummary.find(host.id).attributes.values_at("distribution", "distribution_name") }
    expect(summary.call).to eq([ "Debian:13", "Debian 13" ])
    op_post("/hosts/#{host.id}/reenroll")
    expect_contract("host-token.response")
    expect(json["host"]).to include("enrollment_state" => "pending", "distribution" => nil)
    expect(summary.call).to eq([ nil, "Not reported" ])
    token = json.dig("enrollment_token", "token")
    op_get("/hosts/#{host.id}")
    expect(json["host"]).to include("enrollment_state" => "pending", "distribution" => nil)

    post_api("/api/v1/enroll", { schema_version: 1, agent_version: "0.1.0", token:, hostname: "vm-01.example.lan", machine_id: nil })
    expect(response).to have_http_status(:created)
    op_get("/hosts/#{host.id}")
    expect(json["host"]).to include("enrollment_state" => "active", "distribution" => nil) # the inventory is the old machine's
    expect(summary.call).to eq([ nil, "Not reported" ])
    op_get("/hosts", { hostname: "vm-01.example.lan" })
    expect(json["hosts"].sole["distribution"]).to be_nil
    op_get("/hosts/#{host.id}/compliance")
    expect_contract("compliance.response")
    expect(json["distribution"]).to be_nil
    expect(json.dig("cis", "caveats")).to include({ "code" => "distribution_not_in_profile", "scope" => "host" })
    expect(json.dig("vulnerabilities", "caveats")).to include({ "code" => "distribution_not_in_profile", "scope" => "host" })

    travel 1.second
    record_inventory(host.reload, os: kinds["ubuntu 26.04"].first, hostname: "vm-01.example.lan")
    op_get("/hosts/#{host.id}")
    expect(json.dig("host", "distribution")).to eq(expected(kinds["ubuntu 26.04"].first))
    expect(summary.call).to eq([ "Ubuntu:26.04:LTS", "Ubuntu 26.04 LTS" ])
    op_get("/hosts/#{host.id}/compliance")
    expect(json["distribution"]).to eq(expected(kinds["ubuntu 26.04"].first))
    expect(json.dig("cis", "caveats")).not_to include({ "code" => "distribution_not_in_profile", "scope" => "host" })

    # A revoked host keeps what its last machine reported: it no longer reports, and its state says so.
    op_get("/hosts/#{revoked.id}")
    expect(json["host"]).to include("enrollment_state" => "revoked", "distribution" => expected(kinds["debian 13"].first))
  end

  it "follows the latest inventory when the host is upgraded in place off the profile" do
    host = own_host(kinds["debian 13"].first)
    record_inventory(host, os: kinds["debian 14"].first, hostname: "vm-01.example.lan")
    op_get("/hosts/#{host.id}")
    expect(json.dig("host", "distribution")).to eq(expected(kinds["debian 14"].first))
  end

  it "selects in the host reads exactly the columns the compliance read joins, each a fixed string" do
    host_reads = HostDistribution::SELECT_SQL.gsub(/ AS (#{HostDistribution::ALIASES.join('|')})\b/, "")
    expect(host_reads.gsub("host_inventories.", "i.")).to eq(HostDistribution::COMPLIANCE_SQL)
    expect(HostDistribution::SELECT_SQL.scan(/ AS (\w+)/).flatten).to eq(HostDistribution::ALIASES)
  end

  describe "cost" do
    def statements
      count = 0
      callback = ->(*, payload) { count += 1 unless payload[:name].in?(%w[SCHEMA TRANSACTION]) || payload[:sql].match?(/\A\s*(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)/i) }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { yield }
      count
    end

    it "lists 1 or 50 hosts in the same number of statements, the distribution read in the statement that loads the page" do
      first = create(:host, :active, hostname: "vm-01.example.lan").tap { |h| inventory!(h, kinds["debian 13"].first) }
      op_get("/hosts", { hostname: "vm-01.example.lan" }) # warm the credential's last use
      one = statements { op_get("/hosts", { hostname: "vm-01.example.lan" }) }
      expect(json["hosts"].map { |h| h["distribution"] }).to eq([ expected(kinds["debian 13"].first) ])
      49.times { |i| create(:host, :active, hostname: "vm-01.example.lan").tap { |h| inventory!(h, kinds.values[i % kinds.size].first) unless i.zero? } }
      fifty = statements { op_get("/hosts", { hostname: "vm-01.example.lan" }) }
      expect_contract("hosts.response")
      expect(json["hosts"].size).to eq(50)
      expect(json["hosts"].first["id"]).to eq(first.id)
      expect(json["hosts"].second["distribution"]).to be_nil # the one with no inventory
      expect(fifty).to eq(one)
    end

    it "reads one host in the same number of statements with or without an inventory, and never a statement of its own on host_inventories" do
      bare = create(:host, :active)
      op_get("/hosts/#{bare.id}")
      without = statements { op_get("/hosts/#{bare.id}") }
      inventory!(bare, kinds["ubuntu 26.04"].first)
      sql = []
      callback = ->(*, payload) { sql << payload[:sql] }
      with = statements { ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { op_get("/hosts/#{bare.id}") } }
      expect(json.dig("host", "distribution")).to eq(expected(kinds["ubuntu 26.04"].first))
      expect(with).to eq(without)
      expect(sql.grep(/host_inventories/).size).to eq(1)
      expect(sql.grep(/host_inventories/).first).to include("FROM \"hosts\"")
    end

    it "reads the compliance answer in the same statements with or without an inventory, the distribution in the statement of the host's rows" do
      host = own_host(:none)
      op_get("/hosts/#{host.id}/compliance")
      without = statements { op_get("/hosts/#{host.id}/compliance") }
      record_inventory(host, os: kinds["ubuntu 26.04"].first, hostname: "vm-01.example.lan")
      sql = []
      callback = ->(*, payload) { sql << payload[:sql] }
      with = statements { ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { op_get("/hosts/#{host.id}/compliance") } }
      expect(json["distribution"]).to eq(expected(kinds["ubuntu 26.04"].first))
      expect(with).to eq(without) # compliance_spec.rb pins the count (17 for an evaluated host)
      expect(sql.grep(/host_inventories/).size).to eq(1)
      expect(sql.grep(/host_inventories/).first).to include("host_compliance_summaries")
    end
  end
end
