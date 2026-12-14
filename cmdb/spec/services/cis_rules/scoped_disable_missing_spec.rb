require "rails_helper"

# Scoped DISABLE_MISSING (UB-S20, DEC-36): a rule file's `platforms` limit which missing rules an import disables, so
# importing debian-13.yml or ubuntu-26.04.yml never disables the other's rules; a file without platforms is refused
# once more than one distribution's rules exist; and a rule with an every-release entry is never disabled.
RSpec.describe "Scoped DISABLE_MISSING" do
  debian_text = Rails.root.join("config/rules/debian-13.yml").read
  ubuntu_text = Rails.root.join("config/rules/ubuntu-26.04.yml").read
  debian_keys = CisRules::RuleFile.parse(debian_text).rules.map { |rule| rule.definition.key }
  ubuntu_keys = CisRules::RuleFile.parse(ubuntu_text).rules.map { |rule| rule.definition.key }
  refusal = "/: #{CisRules::Scope::REFUSED}"

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  def import(text, disable_missing: true) = CisRules::Import.call(text, actor: Audit::SYSTEM, disable_missing:)

  def plan(text, disable_missing: true) = CisRules::ImportPlan.call(text, disable_missing:)

  def file(*rules, platforms: nil) = JSON.generate({ "format_version" => 1, "platforms" => platforms, "rules" => rules }.compact)

  def ubuntu_rule(**overrides) = cis_rule_hash(key: "ubuntu-x", applies_to: [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ], **overrides)

  let(:ubuntu2604) { [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ] }

  describe CisRules::Scope do
    it "puts a rule within the platforms only when every entry names their distribution and only their versions" do
      within = ->(applies_to, platforms = ubuntu2604) { described_class.within?(applies_to, platforms) }
      expect(within.call(ubuntu2604)).to be(true)
      expect(within.call([ { "distribution" => "ubuntu", "versions" => [ "26.04", "28.04" ] } ])).to be(false)
      expect(within.call([ { "distribution" => "ubuntu", "versions" => [ "26.04", "28.04" ] } ],
                         [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] }, { "distribution" => "ubuntu", "versions" => [ "28.04" ] } ])).to be(true)
      expect(within.call([ *ubuntu2604, { "distribution" => "debian", "versions" => [ "13" ] } ])).to be(false)
      expect(within.call([ { "distribution" => "debian", "versions" => [ "13" ] } ])).to be(false)
      expect(within.call([ { "distribution" => "ubuntu" } ])).to be(false) # every release is never within one release
      expect(within.call([])).to be(false)
    end
  end

  it "imports the Ubuntu file with DISABLE_MISSING and disables no Debian rule, and the reverse" do
    expect(import(debian_text)).to have_attributes(ok?: true, disabled: [])
    expect(import(ubuntu_text)).to have_attributes(ok?: true, disabled: [])
    expect(import(debian_text)).to have_attributes(ok?: true, disabled: [])
    expect(CisRule.enabled.count).to eq(debian_keys.size + ubuntu_keys.size)
  end

  it "still disables a missing rule within the file's platforms, and previews exactly that" do
    import(debian_text)
    import(ubuntu_text)
    import(file(ubuntu_rule, platforms: ubuntu2604), disable_missing: false)
    preview = plan(ubuntu_text).plan
    expect(preview.disabling.map(&:key)).to eq([ "ubuntu-x" ])
    expect(preview.not_listed.select(&:outside).map(&:key)).to match_array(debian_keys)
    expect(import(ubuntu_text)).to have_attributes(ok?: true, disabled: [ "ubuntu-x" ])
    expect(CisRule.enabled.where(key: debian_keys).count).to eq(debian_keys.size)
  end

  it "never disables a rule with an every-release entry, or one spanning two distributions" do
    import(ubuntu_text)
    import(file(ubuntu_rule(key: "ubuntu-any", applies_to: [ { "distribution" => "ubuntu" } ]),
                ubuntu_rule(key: "ubuntu-or-debian", applies_to: [ *ubuntu2604, { "distribution" => "debian", "versions" => [ "13" ] } ])), disable_missing: false)
    expect(plan(ubuntu_text).plan.not_listed.map { |rule| [ rule.key, rule.disable, rule.outside ] }).to contain_exactly([ "ubuntu-any", false, true ], [ "ubuntu-or-debian", false, true ])
    expect(import(ubuntu_text)).to have_attributes(ok?: true, disabled: [])
  end

  describe "a file whose rules lie outside its own platforms (review of #395)" do
    # The reviewer's case: a copy of ubuntu-26.04.yml whose header was copied from debian-13.yml.
    mislabelled = ubuntu_text.sub('platforms: [{ distribution: ubuntu, versions: ["26.04"] }]', 'platforms: [{ distribution: debian, versions: ["13"] }]')

    it "is refused as a file, in the preview and the import, with or without DISABLE_MISSING, and disables no Debian rule" do
      expect(mislabelled).not_to eq(ubuntu_text)
      import(debian_text)
      [ true, false ].each do |disable_missing|
        expect(plan(mislabelled, disable_missing:)).to have_attributes(ok?: false, plan: nil)
        result = import(mislabelled, disable_missing:)
        expect(result).to have_attributes(ok?: false, created: [], disabled: [])
        expect(result.errors.size).to eq(ubuntu_keys.size)
        expect(result.errors.first).to eq("/platforms: does not cover ubuntu-2604-ssh-root-login-off (/rules/0): every rule in the file must apply within the file's platforms")
      end
      expect(CisRule.enabled.pluck(:key)).to match_array(debian_keys)
    end

    it "refuses a rule for every release, or for another release, under single-release platforms" do
      any = ubuntu_rule(key: "ubuntu-any", applies_to: [ { "distribution" => "ubuntu" } ])
      other = ubuntu_rule(key: "ubuntu-2404", applies_to: [ { "distribution" => "ubuntu", "versions" => [ "24.04" ] } ])
      expect(CisRules::RuleFile.parse(file(ubuntu_rule, any, other, platforms: ubuntu2604)).errors)
        .to eq([ "/platforms: does not cover ubuntu-any (/rules/1): every rule in the file must apply within the file's platforms",
                 "/platforms: does not cover ubuntu-2404 (/rules/2): every rule in the file must apply within the file's platforms" ])
      expect(CisRules::RuleFile.parse(file(ubuntu_rule, platforms: ubuntu2604)).errors).to eq([])
    end
  end

  describe "a file without platforms" do
    it "is refused for DISABLE_MISSING once two distributions' rules exist, in the preview and the import, writing nothing" do
      import(debian_text)
      import(ubuntu_text)
      text = file(cis_rule_hash(condition: { "eq" => "without-password" }))
      expect(plan(text)).to have_attributes(ok?: false, plan: nil)
      expect(plan(text).errors.map(&:to_s)).to eq([ refusal ])
      expect { @result = import(text) }.not_to change { [ CisRuleVersion.count, CisRule.enabled.count, AuditEntry.count ] }
      expect(@result).to have_attributes(ok?: false, errors: [ refusal ], disabled: [])
      expect(import(text, disable_missing: false)).to have_attributes(ok?: true, versioned: [ "ssh-root-login-off" ])
      expect(plan(text, disable_missing: false)).to be_ok
    end

    it "is refused when the file itself brings a second distribution, so it cannot disable the stored one's rules" do
      import(debian_text)
      expect(import(file(ubuntu_rule))).to have_attributes(ok?: false, errors: [ refusal ])
      expect(CisRule.where(key: "ubuntu-x")).to be_empty
    end

    it "keeps today's behaviour while one distribution's rules exist" do
      import(debian_text)
      text = file(cis_rule_hash(key: "local-root-login"))
      expect(plan(text).plan.disabling.size).to eq(debian_keys.size)
      expect(import(text).disabled.size).to eq(debian_keys.size)
    end
  end
end
