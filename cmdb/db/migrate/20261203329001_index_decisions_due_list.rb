# The fleet-wide list of decisions due (#329, owner decision 2026-12-03), outside a transaction so summary flushes and
# decisions go on meanwhile. Each index is built CONCURRENTLY (one a stopped build left INVALID is dropped and built
# again, as 20261202263002 does), then the one it replaces is dropped CONCURRENTLY:
#
# 1. host_compliance_summaries_decisions_due replaces host_compliance_summaries_suspended_due: the active hosts whose
#    summaries count a suspended decision due, or have not counted them yet after the upgrade (NULL), by name. The list
#    reads them in order, a page at a time; the Risk page's panel reads the same rows (its predicate implies this one).
#    Like the old one, it changes only when that count, the enrollment state, or the host's name does.
# 2. index_finding_decisions_due_expiry replaces index_finding_decisions_active_expiry: the active decisions by last
#    day and id, so a page boundary is one range read even when many decisions share a last day (a fleet-wide accepted
#    risk). The hourly expiry and the panel's counts read it as they read the old one.
class IndexDecisionsDueList < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  NEW = {
    "host_compliance_summaries_decisions_due" =>
      "host_compliance_summaries (name_key, host_id) WHERE enrollment_state::text = 'active'::text " \
      "AND (vuln_decisions_suspended > 0 OR vuln_decisions_suspended IS NULL)",
    "index_finding_decisions_due_expiry" => "finding_decisions (expires_on, id) WHERE ended_at IS NULL"
  }.freeze
  OLD = {
    "host_compliance_summaries_suspended_due" =>
      "host_compliance_summaries (host_id) WHERE enrollment_state::text = 'active'::text AND vuln_decisions_suspended > 0",
    "index_finding_decisions_active_expiry" => "finding_decisions (expires_on) WHERE ended_at IS NULL"
  }.freeze

  def up = swap(build: NEW, drop: OLD)

  def down = swap(build: OLD, drop: NEW)

  private

  def swap(build:, drop:)
    build.each do |name, definition|
      drop_invalid(name)
      execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}"
    end
    drop.each_key { |name| execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" }
  end

  # Drops index if it is INVALID (a failed CONCURRENTLY build), so it is built again.
  def drop_invalid(index)
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(index)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{quote_table_name(index)}" if invalid
  end
end
