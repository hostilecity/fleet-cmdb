# After 20261202263001 (VT-RISK-PAGE #263), outside a transaction so agents keep reporting:
#
# 1. Three indexes, built CONCURRENTLY (an index a stopped build left INVALID is dropped and built again, as
#    20261123262002 does):
#    - index_vulnerability_findings_fix_available, partial on the open findings in Fix available (bucket 1), keyed by
#      ecosystem, source package, and host, with the rule, fixed version, and advisory included: the daily quick wins
#      read it alone, in its order (an index-only scan), about the hosts times their Fix available findings (spec
#      VT-S08, the epic's S12), never the findings in other buckets.
#    - index_finding_decisions_suspended, partial on suspended decisions: the Risk page's decisions due read only
#      these, however many decisions have ended otherwise.
#    - host_compliance_summaries_run, partial on active hosts with a run: the Risk page's longest run, read in order.
# 2. Every host's summary recounted by the resumable ComplianceFixRecount (on compliance_kernel_recounts), for
#    vuln_kernel_not_running, then its progress row dropped. As 20261123262002: inline only when its estimate is at
#    most INLINE_SECONDS; above that it refuses with UPGRADE_STEP before recounting anything, and the operator runs
#    bin/rails compliance_summaries:recount_kernels in the waiting container, then restarts it
#    (docs/operations/upgrades.md). Each attempt repeats step 1, which finds nothing left to do. Until a host is
#    recounted, its kernels not running read "not counted yet", never 0.
class IndexRiskPage < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INLINE_SECONDS = 90
  UPGRADE_STEP = "fleet-cmdb upgrade step needed".freeze
  RUNBOOK = "On the server VM, as the deploy user, recount in this waiting container, then restart it: " \
            "docker exec fleet-cmdb bin/rails compliance_summaries:recount_kernels && docker restart fleet-cmdb (docs/operations/upgrades.md).".freeze
  INDEXES = {
    "index_vulnerability_findings_fix_available" =>
      "vulnerability_findings (last_ecosystem, last_source, host_id) INCLUDE (bucket_rule, last_fixed_version, advisory_id) WHERE bucket = 1",
    "index_finding_decisions_suspended" => "finding_decisions (host_id, advisory_id) WHERE ended_why::text = 'suspended'::text",
    "host_compliance_summaries_run" =>
      "host_compliance_summaries (no_fixable_critical_since, host_id) WHERE enrollment_state::text = 'active'::text AND no_fixable_critical_since IS NOT NULL"
  }.freeze

  def up
    INDEXES.each do |name, definition|
      drop_invalid(name)
      execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}"
    end
    recount
  end

  def down
    INDEXES.each_key { |name| execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" }
    require_relative "20261202263001_add_risk_page"
    AddRiskPage.new.create_progress unless table_exists?(AddRiskPage::PROGRESS)
  end

  private

  # Drops index if it is INVALID (a failed CONCURRENTLY build), so it is built again.
  def drop_invalid(index)
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(index)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{quote_table_name(index)}" if invalid
  end

  # The recount when it fits in INLINE_SECONDS; else the upgrade step, before it.
  def recount
    recount = ComplianceFixRecount.new(table: AddRiskPage::PROGRESS, log: ->(message) { say(message, true) })
    estimate = recount.estimate(within: INLINE_SECONDS)
    if estimate.seconds > INLINE_SECONDS
      raise "#{UPGRADE_STEP}: recounting every host's findings on kernels that are not running would take #{too_long(estimate)}, " \
            "too long for container start; the Risk page reads them as not counted yet until then. #{RUNBOOK}"
    end
    recount.run!
    drop_table AddRiskPage::PROGRESS, if_exists: true
  end

  def too_long(estimate)
    return "about #{(estimate.seconds / 60).ceil} min" if estimate.complete?

    "more than #{INLINE_SECONDS} s (it stopped counting there; docs/operations/upgrades.md has the rates)"
  end
end
