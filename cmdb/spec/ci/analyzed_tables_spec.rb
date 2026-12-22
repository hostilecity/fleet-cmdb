require "rails_helper"

# spec/support/analyzed_tables.rb (#414): an example that analyses a table inside its transaction leaves no statistics of
# its rolled-back rows to the examples after it.
RSpec.describe AnalyzedTables, order: :defined do
  def estimate(table) = ActiveRecord::Base.connection.select_value("SELECT reltuples FROM pg_class WHERE oid = '#{table}'::regclass").to_i

  it "analyses rows inside its transaction, as app code does" do
    connection = ActiveRecord::Base.connection
    connection.execute("INSERT INTO triage_signal_changes (kind, tracker, cve_id, created_at) SELECT 'kev', NULL, 'CVE-2026-' || n, now() FROM generate_series(10000, 12000) n")
    connection.execute("CREATE TABLE analyzed_tables_spec (id integer)")
    connection.execute("ANALYZE triage_signal_changes, analyzed_tables_spec")
    expect(estimate("triage_signal_changes")).to eq(2001)
  end

  it "leaves none of it to the next example, nor fails on a table that is gone" do
    expect(TriageSignalChange.count).to eq(0)
    expect(estimate("triage_signal_changes")).to eq(0)
  end
end
