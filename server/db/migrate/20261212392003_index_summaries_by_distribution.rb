# After 20261212392001 and its inline backfill (UB-DASH #392), outside a transaction (CREATE INDEX CONCURRENTLY needs it):
# the indexes the fleet list's and the Compliance page's distribution filter read (by distribution, then the name
# tie-break, ADR 0026), and the fleet list's Distribution sort, by display name then host name in each direction (the
# approved mockup fleet.html, review of #437). The "Operating system" sort is gone (the Distribution column replaces it),
# so its two indexes on lower(os_name) are dropped. An index a stopped build left INVALID is dropped and built again.
class IndexSummariesByDistribution < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  IN_FLEET = "WHERE enrollment_state::text <> 'retired'::text".freeze
  INDEXES = {
    "host_compliance_summaries_distribution" => "host_compliance_summaries (distribution, name_key, host_id) #{IN_FLEET}",
    "host_compliance_summaries_distribution_name" => "host_compliance_summaries (distribution_name, name_key, host_id) #{IN_FLEET}",
    "host_compliance_summaries_distribution_name_desc" => "host_compliance_summaries (distribution_name DESC, name_key, host_id) #{IN_FLEET}"
  }.freeze
  DROPPED = {
    "host_compliance_summaries_os" => "host_compliance_summaries (lower(os_name), name_key, host_id) #{IN_FLEET}",
    "host_compliance_summaries_os_desc" => "host_compliance_summaries (lower(os_name) DESC NULLS LAST, name_key, host_id) #{IN_FLEET}"
  }.freeze

  def up
    INDEXES.each { |name, definition| build(name, definition) }
    DROPPED.each_key { |name| execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" }
  end

  def down
    DROPPED.each { |name, definition| build(name, definition) }
    INDEXES.each_key { |name| execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" }
  end

  private

  def build(name, definition)
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(name)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" if invalid
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}"
  end
end
