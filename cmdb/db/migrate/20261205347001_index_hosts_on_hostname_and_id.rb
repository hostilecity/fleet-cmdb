# OP-HOSTS (#347): the operator API lists the hosts with one hostname by id, 50 at a time after a cursor. With an index
# on hostname alone, PostgreSQL walks the primary key for ORDER BY id LIMIT and filters every host on the way when the
# matches have high ids (14 ms at 100,000 hosts, growing with the fleet). An index on (hostname, id) serves the equality,
# the order, and the cursor in one range scan, and still serves every lookup by hostname, so it replaces
# index_hosts_on_hostname under the same name rather than adding a second index for every host write to keep.
#
# Outside a transaction (CREATE INDEX CONCURRENTLY needs it): the new index is built beside the old one, the old one is
# dropped, and the new one takes its name. An index a stopped build left INVALID is dropped and built again.
class IndexHostsOnHostnameAndId < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  NEW = "index_hosts_on_hostname_and_id".freeze
  OLD = "index_hosts_on_hostname".freeze

  def up
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(NEW)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{NEW}" if invalid
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{NEW} ON hosts (hostname, id)"
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{OLD}"
    execute "ALTER INDEX #{NEW} RENAME TO #{OLD}"
  end

  def down
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{NEW} ON hosts (hostname)"
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{OLD}"
    execute "ALTER INDEX #{NEW} RENAME TO #{OLD}"
  end
end
