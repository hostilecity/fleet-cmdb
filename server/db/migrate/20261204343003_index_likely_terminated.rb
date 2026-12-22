# After 20261204343001 and its backfill, 20261204343002 (#343), outside a transaction (CREATE INDEX CONCURRENTLY needs
# it): the partial index the "Likely terminated" filter and count read, on the active hosts that are offline, by their
# last heartbeat. It holds only those hosts and changes only when a host goes offline or comes back, or its enrollment
# state changes, so it costs the summaries' other updates nothing, and a heartbeat never writes it (ADR 0026, ADR 0029).
# Built after the backfill, so it is built once, from the copied values. An index a stopped build left INVALID is
# dropped and built again.
class IndexLikelyTerminated < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INDEX = "host_compliance_summaries_likely_terminated".freeze
  DEFINITION = "host_compliance_summaries (offline_last_seen_at, host_id) " \
               "WHERE enrollment_state::text = 'active'::text AND offline_last_seen_at IS NOT NULL".freeze

  def up
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(INDEX)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{INDEX}" if invalid
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{INDEX} ON #{DEFINITION}"
  end

  def down
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{INDEX}"
  end
end
