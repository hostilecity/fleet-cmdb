require "rails_helper"
require Rails.root.join("db/migrate/20261222388002_index_baseline_state")

# The Baseline filter's indexes (UB-DEVIATIONS #388), built CONCURRENTLY. That cannot run in the test's transaction, so
# execute is recorded; db/schema.rb holds the result.
RSpec.describe IndexBaselineState do
  let(:connection) { ActiveRecord::Base.connection }
  let(:migration) { described_class.new }
  let(:sent) { [] }

  before { allow(migration).to receive(:execute) { |sql| sent << sql } }

  def run(direction) = ActiveRecord::Migration.suppress_messages { migration.public_send(direction) }

  it "drops an index a stopped build left INVALID and builds it again, so a deploy that is run again repairs it (review of #499)" do
    builds = described_class::INDEXES.map { |name, definition| "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}" }
    run(:up)
    expect(sent).to eq(builds)
    described_class::INDEXES.keys.each_with_index do |name, i|
      sent.clear
      connection.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = '#{name}'::regclass")
      run(:up)
      expect(sent).to eq(builds.dup.insert(i, "DROP INDEX CONCURRENTLY IF EXISTS #{name}"))
      connection.execute("UPDATE pg_index SET indisvalid = true WHERE indexrelid = '#{name}'::regclass")
    end
  end

  it "drops both on the way down" do
    run(:down)
    expect(sent).to eq(described_class::INDEXES.keys.map { |name| "DROP INDEX CONCURRENTLY IF EXISTS #{name}" })
  end
end
