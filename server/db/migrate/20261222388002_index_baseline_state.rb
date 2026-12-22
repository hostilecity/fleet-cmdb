# UB-DEVIATIONS (#388): the fleet list's Baseline filter in name order, over the active hosts that deviate or are not known
# to match, and the config reports BaselineAgeJob watches: those that match, by age. Built concurrently, outside a
# transaction. An index a stopped build left INVALID is dropped and built again (review of #499).
class IndexBaselineState < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INDEXES = {
    "host_compliance_summaries_baseline" => "host_compliance_summaries (name_key, host_id) WHERE enrollment_state::text = 'active'::text AND baseline_state > 0",
    "index_host_configs_matching_by_age" => "host_configs (LEAST(collected_at, received_at)) WHERE baseline_state = 0"
  }.freeze

  def up
    INDEXES.each do |name, definition|
      invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(name)} AND NOT i.indisvalid")
      execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" if invalid
      execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}"
    end
  end

  def down
    INDEXES.each_key { |name| execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" }
  end
end
