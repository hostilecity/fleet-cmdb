# Ubuntu Pro evidence for specs (UB-PRO #389). The facts are UB-AGENT-EVIDENCE's (#387, docs/backlog/specs/ub-agent-evidence.md).
# SYNTHETIC: their values are written from that spec and the Pro client's documented status format, not taken from a real
# attached machine, whose captures are still open (docs/operations/ub-spike-results.md, "What is still open").
module UbuntuProHelpers
  UBUNTU_OS = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }.freeze
  PRO_MANIFEST_FACTS = [
    { "key" => "pro.attached", "type" => "boolean", "description" => "Ubuntu Pro is attached.", "example" => false },
    { "key" => "pro.services", "type" => "string_list", "description" => "Enabled Ubuntu Pro services.", "max_items" => 8, "example" => [] },
    { "key" => "pro.contract_expires", "type" => "string", "description" => "The Ubuntu Pro contract's expiry date.", "max_length" => 32, "example" => "2027-01-31" }
  ].freeze

  # The server's manifest with the Pro facts, whether #387 has added them yet or not.
  def with_pro_facts
    data = YAML.safe_load_file(ConfigManifest::PATH)
    known = data["facts"].to_set { |fact| fact["key"] }
    data["facts"] += PRO_MANIFEST_FACTS.reject { |fact| known.include?(fact["key"]) }.map { |fact| fact.merge("since" => data["manifest_version"]) }
    Tempfile.create([ "ub-pro-manifest", ".yml" ]) do |file|
      file.write(YAML.dump(data))
      file.flush
      allow(ConfigManifest).to receive(:current).and_return(ConfigManifest.load(Pathname(file.path)))
    end
  end

  # A config report with this Pro evidence; services: nil leaves pro.services unreadable, expires: nil sends no date.
  def report_pro(host, attached: true, services: %w[esm-apps esm-infra], expires: nil, **facts)
    record_config(host, { "pro.attached" => ok_fact(attached), "pro.services" => services ? ok_fact(services) : unreadable_fact,
                          "pro.contract_expires" => ok_fact(expires || "not_present") }.merge(facts.transform_keys(&:to_s)), Time.current)
  end

  def unreadable_fact = { "state" => "unreadable", "value" => nil, "reason" => "the status file could not be parsed" }

  def ubuntu_fixture(name) = JSON.parse(Rails.root.join("spec/fixtures/ubuntu/osv/#{name}.json").read)
end

RSpec.configure { |config| config.include UbuntuProHelpers }
