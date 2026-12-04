# After 20261204346002, outside a transaction (CREATE INDEX CONCURRENTLY needs it): the partial index that finds a
# credential's hosts, for replacing it (ServiceCredentials::Replace moves them) and for the cap on its never-enrolled
# pending hosts. It holds only the hosts the API pre-registered, so it costs every other host nothing. Then the foreign
# key is validated, which takes no lock that blocks writes (SHARE UPDATE EXCLUSIVE). An index a stopped build left
# INVALID is dropped and built again.
class IndexHostsByServiceCredential < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INDEX = "index_hosts_on_created_by_service_credential_id".freeze
  DEFINITION = "hosts (created_by_service_credential_id, id) WHERE created_by_service_credential_id IS NOT NULL".freeze

  def up
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(INDEX)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{INDEX}" if invalid
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{INDEX} ON #{DEFINITION}"
    validate_foreign_key :hosts, :service_credentials, column: :created_by_service_credential_id
  end

  def down
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{INDEX}"
  end
end
