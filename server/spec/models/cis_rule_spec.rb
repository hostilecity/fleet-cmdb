require "rails_helper"

# CisRule.define! refuses a definition that applies to no distribution, whoever calls it (UB-NEUTRAL, review of #432):
# a rule with none applies to no host. The form and the import refuse it first; this is the model's own guard.
RSpec.describe CisRule do
  def definition(**overrides) = CisRules::Definition.from_h(cis_rule_hash.merge(overrides.transform_keys(&:to_s)))

  it "refuses to create a rule that applies to no distribution, writing nothing" do
    expect { described_class.transaction { described_class.define!(definition(applies_to: []), actor: Audit::SYSTEM) } }
      .to raise_error(ArgumentError, "ssh-root-login-off applies to no distribution; a rule needs at least one")
    expect([ described_class.count, CisRuleVersion.count, AuditEntry.count ]).to eq([ 0, 0, 0 ])
  end

  it "refuses a new version that applies to no distribution, keeping the current one" do
    define_cis_rules(cis_rule_hash)
    expect { described_class.transaction { described_class.define!(definition(applies_to: []), actor: Audit::SYSTEM) } }.to raise_error(ArgumentError)
    expect(described_class.find_by!(key: "ssh-root-login-off").current_version).to have_attributes(version: 1, applies_to: cis_rule_hash["applies_to"])
    expect(CisRuleVersion.count).to eq(1)
  end
end
