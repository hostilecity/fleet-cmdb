# ANALYZE writes a table's pg_class.reltuples and relpages in place, so an example's rollback does not undo them (#414):
# the specs after it would plan their queries for rows that are gone. So the tables an example analysed, through whatever
# app code, are analysed again once its transaction has ended. An around hook of the configuration, which wraps the one
# that opens and rolls back each example's transaction.
module AnalyzedTables
  STATEMENT = /\A\s*ANALYZE\s+(?!\()(?<tables>[^;]+)/i

  # The tables named by the ANALYZE statements sent while the block runs, by any thread.
  def self.during
    tables = Queue.new
    listener = ->(*, payload) { payload[:sql].to_s[STATEMENT, :tables]&.split(",")&.each { |name| tables << name.strip } }
    ActiveSupport::Notifications.subscribed(listener, "sql.active_record") { yield }
    Array.new(tables.size) { tables.pop }.uniq
  end

  # Analyses them as they are now; one the example created is gone with its transaction.
  def self.restore!(tables)
    connection = ActiveRecord::Base.connection
    tables.each { |name| connection.execute("ANALYZE #{name}") if connection.select_value("SELECT to_regclass(#{connection.quote(name)}) IS NOT NULL") }
  end
end

RSpec.configure do |config|
  config.around { |example| AnalyzedTables.restore!(AnalyzedTables.during { example.run }) }
end
