# The failed re-matching and re-triage runs, by kind (re-check of #352, S2). Signals::Freshness.statuses probes them on
# every page that shows freshness, to withhold the host tab's "No known exploited exposure" badge until a failed run
# is retried; index_evaluation_runs_unfinished leaves failed runs out, so without this the probe scans the table.
# Built CONCURRENTLY outside a transaction (one a stopped build left INVALID is dropped and built again).
class IndexFailedEvaluationRuns < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  NAME = "index_evaluation_runs_failed".freeze

  def up
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(NAME)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{NAME}" if invalid
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{NAME} ON evaluation_runs (kind) WHERE state::text = 'failed'::text"
  end

  def down = execute("DROP INDEX CONCURRENTLY IF EXISTS #{NAME}")
end
