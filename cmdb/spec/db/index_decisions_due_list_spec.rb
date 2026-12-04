require "rails_helper"
require Rails.root.join("db/migrate/20261203329001_index_decisions_due_list")

# The fleet-wide list of decisions due (#329): two indexes built CONCURRENTLY, each replacing the one it supersedes, and
# put back on the way down. CONCURRENTLY cannot run in the test's transaction, so execute is recorded; db/schema.rb holds
# the result.
RSpec.describe IndexDecisionsDueList do
  let(:connection) { ActiveRecord::Base.connection }
  let(:migration) { described_class.new }

  def quiet(&) = ActiveRecord::Migration.suppress_messages(&)

  it "builds the new indexes before dropping the ones they replace, and the reverse on the way down" do
    sent = []
    allow(migration).to receive(:execute) { |sql| sent << sql }
    quiet { migration.up }
    expect(sent).to eq([
      "CREATE INDEX CONCURRENTLY IF NOT EXISTS host_compliance_summaries_decisions_due ON host_compliance_summaries (name_key, host_id) " \
      "WHERE enrollment_state::text = 'active'::text AND (vuln_decisions_suspended > 0 OR vuln_decisions_suspended IS NULL)",
      "CREATE INDEX CONCURRENTLY IF NOT EXISTS index_finding_decisions_due_expiry ON finding_decisions (expires_on, id) WHERE ended_at IS NULL",
      "DROP INDEX CONCURRENTLY IF EXISTS host_compliance_summaries_suspended_due",
      "DROP INDEX CONCURRENTLY IF EXISTS index_finding_decisions_active_expiry"
    ])
    sent.clear
    quiet { migration.down }
    expect(sent.first(2)).to eq([
      "CREATE INDEX CONCURRENTLY IF NOT EXISTS host_compliance_summaries_suspended_due ON host_compliance_summaries (host_id) " \
      "WHERE enrollment_state::text = 'active'::text AND vuln_decisions_suspended > 0",
      "CREATE INDEX CONCURRENTLY IF NOT EXISTS index_finding_decisions_active_expiry ON finding_decisions (expires_on) WHERE ended_at IS NULL"
    ])
    expect(sent.last(2)).to eq([ "DROP INDEX CONCURRENTLY IF EXISTS host_compliance_summaries_decisions_due", "DROP INDEX CONCURRENTLY IF EXISTS index_finding_decisions_due_expiry" ])
  end

  it "drops an index a failed concurrent build left INVALID, so it is built again" do
    sent = []
    allow(migration).to receive(:execute) { |sql| sent << sql }
    name = "index_finding_decisions_due_expiry"
    quiet { migration.send(:drop_invalid, name) }
    expect(sent).to eq([])
    connection.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = '#{name}'::regclass")
    quiet { migration.send(:drop_invalid, name) }
    expect(sent).to eq([ %(DROP INDEX CONCURRENTLY IF EXISTS "#{name}") ])
  end
end
