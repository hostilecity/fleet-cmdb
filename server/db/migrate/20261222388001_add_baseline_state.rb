# UB-DEVIATIONS (#388, FR-S.7, ADR 0036 section 9): whether each host matches its distribution's baseline, for the fleet
# list's Baseline filter and the line under a host's distribution.
#
# - host_configs.baseline_state: the state of the host's last config facts (BaselineEvaluation.stored_state).
# - host_compliance_summaries.baseline_state: that state with what the facts do not say
#   (host_compliance_summaries_baseline), kept by host_compliance_summaries_flush version 5.
#
# Both default to 2, not known, which PostgreSQL stores once rather than in each row, so no row is rewritten. Every host
# reads "Baseline not known" until its next config report, within 6 hours, which is true: nothing has compared it. DDL only,
# so it is short. The indexes: 20261222388002.
#
# Each table's change is a transaction of its own, so the migration never holds one table's lock while it waits for
# another's and cannot deadlock with matching or a report, which take them in orders of their own (review of #499). The
# columns come first, then what reads them, then the triggers. Each step waits at most 3 s for its lock and can be run
# again: a migration that gave up starts over from the first.
class AddBaselineState < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  COLUMNS = %i[host_configs host_compliance_summaries].freeze
  # Table => { trigger => when it fires }.
  TRIGGERS = {
    host_vulnerability_evaluations: {
      host_baseline_kernel_insert: "AFTER INSERT ON host_vulnerability_evaluations FOR EACH ROW WHEN (NEW.kernel_not_matched IS NOT NULL)",
      host_baseline_kernel_delete: "AFTER DELETE ON host_vulnerability_evaluations FOR EACH ROW WHEN (OLD.kernel_not_matched IS NOT NULL)",
      host_baseline_kernel_update: "AFTER UPDATE ON host_vulnerability_evaluations FOR EACH ROW WHEN (OLD.kernel_not_matched IS DISTINCT FROM NEW.kernel_not_matched " \
                                   "OR NEW.kernel_not_matched IS NOT NULL AND (OLD.kernel_release IS DISTINCT FROM NEW.kernel_release OR OLD.evaluated_at IS DISTINCT FROM NEW.evaluated_at))"
    },
    host_configs: {
      host_baseline_config_insert_delete: "AFTER INSERT OR DELETE ON host_configs FOR EACH ROW",
      host_baseline_config_update: "AFTER UPDATE ON host_configs FOR EACH ROW WHEN (OLD.baseline_state <> NEW.baseline_state OR OLD.received_at <> NEW.received_at)"
    },
    host_inventories: {
      host_baseline_running_kernel: "AFTER UPDATE ON host_inventories FOR EACH ROW WHEN (OLD.stable ->> 'kernel_version' IS DISTINCT FROM NEW.stable ->> 'kernel_version')"
    }
  }.freeze

  def up
    COLUMNS.each { |table| step { add_column table, :baseline_state, :integer, limit: 2, null: false, default: 2, if_not_exists: true } }
    step do
      execute function_sql(:host_compliance_summaries_baseline, 1)
      execute function_sql(:host_compliance_summaries_flush, 5)
      execute function_sql(:host_baseline_changed, 1)
    end
    TRIGGERS.each_value do |triggers|
      step { triggers.each { |name, on| execute "CREATE OR REPLACE TRIGGER #{name} #{on} EXECUTE FUNCTION host_baseline_changed()" } }
    end
  end

  def down
    TRIGGERS.each { |table, triggers| step { triggers.each_key { |name| execute "DROP TRIGGER IF EXISTS #{name} ON #{table}" } } }
    step do
      execute function_sql(:host_compliance_summaries_flush, 4)
      execute "DROP FUNCTION IF EXISTS host_baseline_changed(), host_compliance_summaries_baseline(bigint[])"
    end
    COLUMNS.reverse_each { |table| step { remove_column table, :baseline_state, if_exists: true } }
  end

  private

  def step
    transaction do
      execute "SET LOCAL lock_timeout = '3s'"
      yield
    end
  end

  def function_sql(name, version) = Rails.root.join("db/functions/#{name}_v#{format('%02d', version)}.sql").read
end
