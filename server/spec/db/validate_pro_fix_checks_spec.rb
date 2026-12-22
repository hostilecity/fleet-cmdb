require "rails_helper"
require Rails.root.join("db/migrate/20261214383003_validate_pro_fix_checks")

# The follow-up validation of the two checks 20261214383001 adds NOT VALID (review of #461, S1), as 20261121259003 did
# for the triage checks: inline at container start on small tables, otherwise left to the rake task.
RSpec.describe ValidateProFixChecks do
  # The DDL runs in the test's transaction and is rolled back with it.
  def names = %w[advisory_packages_pocket_valid chunk_matches_pro_pocket_valid]

  def validated = ApplicationRecord.connection.select_rows("SELECT conname, convalidated FROM pg_constraint WHERE conname IN ('#{names.join("', '")}') ORDER BY 1")

  def as_added # as 20261214383001 leaves them: NOT VALID
    ApplicationRecord.connection.execute(<<~SQL)
      ALTER TABLE chunk_matches DROP CONSTRAINT chunk_matches_pro_pocket_valid;
      ALTER TABLE chunk_matches ADD CONSTRAINT chunk_matches_pro_pocket_valid CHECK (#{VulnerabilityTriage::Checks::PRO[0][2]}) NOT VALID;
      ALTER TABLE advisory_packages DROP CONSTRAINT advisory_packages_pocket_valid;
      ALTER TABLE advisory_packages ADD CONSTRAINT advisory_packages_pocket_valid CHECK (#{VulnerabilityTriage::Checks::PRO[1][2]}) NOT VALID;
    SQL
  end

  def migrate = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:up) }

  it "validates both checks at container start on tables within INLINE_BYTES" do
    as_added
    expect(validated).to eq(names.map { |name| [ name, false ] })
    migrate
    expect(validated).to eq(names.map { |name| [ name, true ] })
    expect { ActiveRecord::Migration.suppress_messages { described_class.new.migrate(:down) } }.not_to(change { validated })
  end

  # Verification of #461, S1: after #277's documented rollback (its checks dropped by hand, schema_migrations kept), a roll
  # forward to this image must not restore them at boot: that would UPDATE every resolved finding and take ACCESS
  # EXCLUSIVE locks. Only the two Pro checks are this migration's; the rake task restores the rest.
  it "validates only the Pro checks: never restores a missing triage check, never updates findings" do
    as_added
    ApplicationRecord.connection.execute(<<~SQL)
      ALTER TABLE vulnerability_findings DROP CONSTRAINT vulnerability_findings_bucket_valid;
      ALTER TABLE chunk_matches DROP CONSTRAINT chunk_matches_base_valid;
    SQL
    statements = []
    thread = Thread.current
    subscriber = ->(*, payload) { statements << payload[:sql] if Thread.current == thread }
    ActiveSupport::Notifications.subscribed(subscriber, "sql.active_record") { migrate }
    expect(validated).to eq(names.map { |name| [ name, true ] })
    expect(statements.grep(/UPDATE|ADD CONSTRAINT|vulnerability_findings/i)).to eq([])
    expect(ApplicationRecord.connection.select_values("SELECT conname FROM pg_constraint WHERE conname IN ('vulnerability_findings_bucket_valid', 'chunk_matches_base_valid')")).to eq([])
    expect(VulnerabilityTriage::Checks.validate!(inline: true, checks: VulnerabilityTriage::Checks::ALL.first(1), restore: false))
      .to eq([ "chunk_matches_base_valid: missing; run bin/rails vulnerabilities:validate_triage_checks" ])
  end

  it "leaves a larger table NOT VALID for bin/rails vulnerabilities:validate_triage_checks" do
    as_added
    stub_const("VulnerabilityTriage::Checks::INLINE_BYTES", -1)
    migrate
    expect(validated).to eq(names.map { |name| [ name, false ] })
  end
end
