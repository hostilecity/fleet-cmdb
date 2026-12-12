# CIS-aligned rules (FR-2.2, DEC-10, DEC-12): data, never code. A rule names one fact from the config fact
# manifest (ConfigManifest) and a condition built from a closed set of operators. Rule files are YAML (or
# JSON) validated against docs/api/rules/v1/cis-rules.schema.json and then against the manifest, as a whole,
# before anything is stored (CisRules::RuleFile, P2-S04).
#
#   CisRules::Import.call(File.read("rules.yml"), actor: Audit::SYSTEM)
#
# Storage is CisRule (the stable key and enabled flag) and CisRuleVersion (one immutable row per definition).
module CisRules
  FORMAT_VERSION = 1
  # The image copies docs/api/rules in from the "api" build context, as it does the agent API schemas.
  SCHEMA_PATH = Pathname(ENV.fetch("FLEET_RULES_SCHEMA_DIR") { Rails.root.join("../docs/api/rules").to_s }).expand_path.join("v1/cis-rules.schema.json")
  SEVERITIES = %w[low medium high critical].freeze
  DEFINITION_FIELDS = %w[reference title severity applies_to fact condition remediation].freeze
  # The starter rule file of each release in the fleet profile (Ecosystems::TABLE's profiles; DEC-36, UB-NEUTRAL), as
  # bin/rails rules:import FILE= takes it. The Configuration tab's empty state names the host's own, or every one for a
  # host outside the profile. ubuntu-26.04.yml comes with UB-CIS.
  STARTER_FILES = { "Debian:13" => "config/rules/debian-13.yml", "Ubuntu:26.04:LTS" => "config/rules/ubuntu-26.04.yml" }.freeze

  # Everything a version of a rule says. Its content hash decides whether an import creates a new version.
  Definition = Data.define(:key, :reference, :title, :severity, :applies_to, :fact, :condition, :remediation) do
    def self.from_h(rule) = new(key: rule.fetch("key"), **DEFINITION_FIELDS.to_h { |name| [ name.to_sym, rule.fetch(name) ] })

    # The definition's fields except the key, as stored and audited.
    def fields = to_h.except(:key).transform_keys(&:to_s)

    def content_hash = Digest::SHA256.hexdigest(CisRules.canonical_json(fields))
  end

  module_function

  # The starter files to name for a host matched to this profile (Ecosystems.for_os): its own, or every one when the
  # host is outside the fleet profile or has not reported its os (nil).
  def starter_files(profile) = STARTER_FILES.key?(profile) ? [ STARTER_FILES[profile] ] : STARTER_FILES.values

  # JSON with object keys sorted at every level, so equal definitions hash equally whatever the file's order.
  def canonical_json(value) = JSON.generate(canonical(value))

  def canonical(value)
    case value
    when Hash then value.map { |key, sub| [ key.to_s, canonical(sub) ] }.sort_by(&:first).to_h
    when Array then value.map { |item| canonical(item) }
    else value
    end
  end

  # Patterns follow ECMA-262, as JSON Schema says: `$` is the end of the string, so "key\n" does not pass.
  def schemer = @schemer ||= JSONSchemer.schema(JSON.parse(SCHEMA_PATH.read), regexp_resolver: "ecma")

  # One rule on its own, so the file's other checks run only on rules whose shape is right.
  def rule_schemer = @rule_schemer ||= schemer.ref("#/$defs/rule")

  private_class_method :canonical
end
