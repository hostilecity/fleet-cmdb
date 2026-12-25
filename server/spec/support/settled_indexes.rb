# For a spec that asserts which index serves a query: its choice must not depend on the examples before it. A rolled-back
# example leaves its entries in the table's indexes and their depth as it was, so an index can be one level deeper than
# another in the same order. On a table of a few rows that alone makes the planner prefer the other one.
module SettledIndexes
  # Builds the tables' indexes again from their rows and counts the rows, inside the example's transaction. The ANALYZE
  # also makes AnalyzedTables count the tables again after the rollback, since REINDEX writes their counts in place too.
  def settle_indexes!(*tables)
    tables.each { |table| ActiveRecord::Base.connection.execute("REINDEX TABLE #{table}") }
    ActiveRecord::Base.connection.execute("ANALYZE #{tables.join(', ')}")
  end
end

RSpec.configure { |config| config.include SettledIndexes }
