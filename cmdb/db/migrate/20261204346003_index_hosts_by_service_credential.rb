# After 20261204346002, outside a transaction (CREATE INDEX CONCURRENTLY needs it): the partial indexes that find a
# lineage's hosts, holding only the hosts the API pre-registered, so they cost every other host nothing. One serves the
# hosts a credential may act on (OperatorApi writes find a host by id within it); the other its never-enrolled pending
# hosts, for the cap on them, so that count reads only pending rows however many hosts the lineage has. Then the
# check and the foreign key are validated, which takes no lock that blocks writes. An index a stopped build left INVALID
# is dropped and built again.
class IndexHostsByServiceCredential < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INDEXES = {
    "index_hosts_on_created_by_lineage_id" => "hosts (created_by_lineage_id, id) WHERE created_by_lineage_id IS NOT NULL",
    "index_hosts_pending_by_lineage" => "hosts (created_by_lineage_id, id) WHERE created_by_lineage_id IS NOT NULL AND enrollment_state::text = 'pending'::text"
  }.freeze

  def up
    INDEXES.each do |name, definition|
      invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(name)} AND NOT i.indisvalid")
      execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" if invalid
      execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}"
    end
    validate_check_constraint :hosts, name: "hosts_created_by_lineage_with_credential"
    validate_foreign_key :hosts, name: "fk_hosts_created_by_service_credential"
  end

  def down
    INDEXES.each_key { |name| execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" }
  end
end
