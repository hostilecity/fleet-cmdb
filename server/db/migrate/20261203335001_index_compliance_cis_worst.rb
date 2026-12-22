# The Compliance page becomes CIS-aligned checks only (owner decision 2026-12-03, #335): worst first sorts by open CIS
# failures (critical, high, medium, low), then lowest pass rate, then name, with no vulnerability count in the key. Outside
# a transaction, so summary flushes go on meanwhile:
#
# 1. host_compliance_summaries_cis_worst, partial on active hosts, built CONCURRENTLY (an index a stopped build left
#    INVALID is dropped and built again, as 20261123262002 does). Every key ascending, so a page boundary is one row
#    comparison; a host with nothing evaluated has no pass rate (read as 2) and sorts after every host evaluated.
# 2. host_compliance_summaries_worst, the old key with the vulnerability counts in it, dropped CONCURRENTLY: nothing reads
#    it, and every summary update that changes a count wrote it.
class IndexComplianceCisWorst < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  ACTIVE = "enrollment_state::text = 'active'::text".freeze
  CIS_WORST = "(- cis_critical), (- cis_high), (- cis_medium), (- cis_low), COALESCE(pass_rate, 2::numeric), name_key, host_id".freeze
  OLD_WORST = "nothing_evaluated, (- (cis_critical + vuln_critical)), (- (cis_high + vuln_high)), (- (cis_medium + vuln_medium)), " \
              "(- (cis_low + vuln_low)), (- vuln_unknown), COALESCE(pass_rate, 2::numeric), name_key, host_id".freeze

  def up
    drop_invalid("host_compliance_summaries_cis_worst")
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS host_compliance_summaries_cis_worst ON host_compliance_summaries (#{CIS_WORST}) WHERE #{ACTIVE}"
    execute "DROP INDEX CONCURRENTLY IF EXISTS host_compliance_summaries_worst"
  end

  def down
    drop_invalid("host_compliance_summaries_worst")
    execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS host_compliance_summaries_worst ON host_compliance_summaries (#{OLD_WORST}) WHERE #{ACTIVE}"
    execute "DROP INDEX CONCURRENTLY IF EXISTS host_compliance_summaries_cis_worst"
  end

  private

  # Drops index if it is INVALID (a failed CONCURRENTLY build), so it is built again.
  def drop_invalid(index)
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(index)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{quote_table_name(index)}" if invalid
  end
end
