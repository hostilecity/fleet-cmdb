# Why the agent could not tell whether a reboot is required (#503, FR-2.6), so that the pages say it is not known.
#
# - The column is nullable with no default, so no row is rewritten: the ALTER takes its lock for a moment and gives up
#   after 3 s.
# - Hosts whose last inventory already carries the warning get it here. Otherwise their pages would read as if no reboot
#   were needed until their next report. It reads every inventory once and writes only those hosts' rows.
# - The index holds only those hosts, for the fleet list's "Nothing to install" filter, which leaves them out. It is built
#   concurrently, and one that a stopped build left INVALID is dropped and built again.
#
# Every step can be run again: a migration that gave up starts over.
class AddRebootUnknownReasonToHostApplicability < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INDEX = "index_host_applicability_reboot_unknown".freeze
  FILL = <<~SQL.squish.freeze
    INSERT INTO host_applicability (host_id, reboot_unknown_reason, reboot_changed_at)
    SELECT i.host_id, left((SELECT string_agg(w ->> 'message', '; ' ORDER BY n) FROM jsonb_array_elements(i.warnings) WITH ORDINALITY AS warning (w, n)
                            WHERE w ->> 'field' = 'reboot_required'), 1024), now()
    FROM host_inventories i WHERE i.warnings @> '[{"field": "reboot_required"}]'
    ON CONFLICT (host_id) DO UPDATE SET reboot_unknown_reason = EXCLUDED.reboot_unknown_reason WHERE host_applicability.reboot_required IS NULL
  SQL

  def up
    step { add_column :host_applicability, :reboot_unknown_reason, :string, limit: 1024, if_not_exists: true }
    execute FILL
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(INDEX)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{INDEX}" if invalid
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{INDEX} ON host_applicability (host_id) WHERE reboot_unknown_reason IS NOT NULL"
  end

  def down
    step { remove_column :host_applicability, :reboot_unknown_reason, if_exists: true } # its index goes with it
  end

  private

  def step
    transaction do
      execute "SET LOCAL lock_timeout = '3s'"
      yield
    end
  end
end
