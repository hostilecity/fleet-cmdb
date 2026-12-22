require "rails_helper"
require Rails.root.join("db/migrate/20261202320001_index_removed_findings_by_resolution_time")

# The partial index of Retention::RemovedFindings (#320) is built CONCURRENTLY, which cannot run in the test's
# transaction; db/schema.rb holds it. A build that was interrupted leaves an INVALID index, which the migration drops
# so that it is built again (review of #330, S4).
RSpec.describe IndexRemovedFindingsByResolutionTime do
  let(:connection) { ActiveRecord::Base.connection }
  let(:migration) { described_class.new }

  def quiet(&) = ActiveRecord::Migration.suppress_messages(&)

  it "drops an index a failed concurrent build left INVALID, so it is built again, and keeps a valid one" do
    sent = []
    allow(migration).to receive(:execute) { |sql| sent << sql }
    quiet { migration.send(:drop_invalid, described_class::NAME) }
    expect(sent).to eq([])
    connection.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = '#{described_class::NAME}'::regclass") # as a stopped CONCURRENTLY build leaves it
    quiet { migration.send(:drop_invalid, described_class::NAME) }
    expect(sent).to eq([ %(DROP INDEX CONCURRENTLY IF EXISTS "#{described_class::NAME}") ])
  end

  it "builds the index only when it is missing, and removes it on the way down" do
    sent = []
    allow(migration).to receive(:add_index) { |*args, **kw| sent << [ :add, args, kw ] }
    allow(migration).to receive(:remove_index) { |*args, **kw| sent << [ :remove, args, kw ] }
    quiet { migration.up }
    quiet { migration.down }
    expect(sent.first).to eq([ :add, [ :vulnerability_findings, %i[resolved_at id] ],
                               { name: described_class::NAME, algorithm: :concurrently, if_not_exists: true, where: "state = 'resolved' AND resolution = 'removed'" } ])
    expect(sent.last).to eq([ :remove, [ :vulnerability_findings ], { name: described_class::NAME, algorithm: :concurrently, if_exists: true } ])
  end
end
