# The fleet views' distribution (UB-DASH #392, ADR 0036 decision 3, ADR 0026): one fleet, with each host's distribution
# shown, filtered, sorted and totalled from its summary row, never from host_inventories per view.
#
# host_compliance_summaries gains copies of the current machine's os-release ID (lower-cased) and VERSION_ID, the host's
# distribution from them (host_distribution, new: the fleet profile's standard profile, 'other' outside it, NULL when not
# reported) and its display name (host_distribution_name, new), which the Distribution sort reads. Both are collated
# "C", so they sort the same on every server. Version 4 of host_compliance_summaries_sync copies them, under the operator
# API's rule for a re-enrolled host (HostDistribution); version 2 of the inventory update trigger and version 7 of
# host_compliance_summaries_changed sync and recount a host whose os changes, and version 6 of host_compliance_counts
# makes a host whose release left the fleet profile not evaluated at once (review of #437).
#
# DDL only, so it is short, as 20261204343001: add_column takes an ACCESS EXCLUSIVE lock on the summaries and replacing
# the trigger a SHARE ROW EXCLUSIVE lock on host_inventories, both held to commit, and it gives up if a lock is not
# granted within 3 s. No row is rewritten: distribution and distribution_name are added with a constant default, which
# PostgreSQL stores once rather than in each row, so every existing row reads 'unsynced' and "Not known yet" (never
# NULL, which would read "Not reported") until 20261212392002 and its job copy the real values; the defaults are then
# dropped, so a row the sync writes always carries its own value.
class AddDistributionToSummaries < ActiveRecord::Migration[8.1]
  FUNCTIONS = { host_compliance_summaries_sync: [ 4, 3 ], host_compliance_counts: [ 6, 5 ], host_compliance_summaries_changed: [ 7, 6 ] }.freeze

  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :host_compliance_summaries, :os_id, :text
    add_column :host_compliance_summaries, :os_version_id, :text
    add_column :host_compliance_summaries, :distribution, :text, collation: "C", default: "unsynced"
    add_column :host_compliance_summaries, :distribution_name, :text, collation: "C", default: "Not known yet"
    change_column_default :host_compliance_summaries, :distribution, from: "unsynced", to: nil
    change_column_default :host_compliance_summaries, :distribution_name, from: "Not known yet", to: nil
    execute function_sql(:host_distribution, 1)
    execute function_sql(:host_distribution_name, 1)
    # Version 6 of the counts calls host_distribution, and a schema load creates the functions in the order the dump
    # lists them, which is their creation order (fx): dropped and created again, it comes after host_distribution, so
    # db:schema:load never creates it first. host_compliance_summaries_refresh, its only caller, is PL/pgSQL, so nothing
    # depends on it in the catalog.
    execute "DROP FUNCTION host_compliance_counts(bigint[])"
    FUNCTIONS.each { |name, (version, _)| execute function_sql(name, version) }
    replace_trigger(2)
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    replace_trigger(1)
    FUNCTIONS.each { |name, (_, version)| execute function_sql(name, version) }
    execute "DROP FUNCTION host_distribution_name(text, text)"
    execute "DROP FUNCTION host_distribution(text, text)"
    %i[distribution_name distribution os_version_id os_id].each { |column| remove_column :host_compliance_summaries, column }
  end

  private

  def replace_trigger(version)
    execute "DROP TRIGGER host_compliance_summaries_inventory_update ON host_inventories"
    execute Rails.root.join("db/triggers/host_compliance_summaries_inventory_update_v#{format('%02d', version)}.sql").read
  end

  def function_sql(name, version) = Rails.root.join("db/functions/#{name}_v#{format('%02d', version)}.sql").read
end
