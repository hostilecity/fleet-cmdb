# After 20261202263001 (VT-RISK-PAGE #263), outside a transaction (CREATE INDEX CONCURRENTLY needs it):
#
# 1. Five indexes, built CONCURRENTLY (an index a stopped build left INVALID is dropped and built again, as
#    20261123262002 does):
#    - index_vulnerability_findings_fix_available, partial on the open findings in Fix available (bucket 1), keyed by
#      ecosystem, source package, and host, with the rule and advisory included: the daily quick wins read it alone, in
#      its order (an index-only scan), about the hosts times their Fix available findings (spec VT-S08, the epic's S12),
#      never the findings in other buckets (VulnerabilityQuickWins.build_index!). Its build reads the whole findings
#      heap while the container is not serving, so above VulnerabilityTriage::Checks::INLINE_BYTES (2 GB) it is left
#      for bin/rails vulnerabilities:index_quick_wins, with the server up, and the quick wins wait for it (review of
#      #331, S2).
#    - index_finding_decisions_suspended, partial on suspended decisions, by host, newest first: the Risk page lists a
#      host's latest suspended decisions due from it when few are due (review of #331, R1).
#    - index_finding_decisions_suspended_recent, the same across hosts, newest first: the Risk page walks it when many
#      are due (the third re-check of #331, S1), and while a host's summary has not counted them yet. Both are small and
#      written only when a decision is suspended.
#    - host_compliance_summaries_run, partial on active hosts with a run: the Risk page's longest run, read in order.
#    - host_compliance_summaries_suspended_due, partial on active hosts whose summary counts a suspended decision due:
#      the Risk page lists those from these hosts' decisions only (review of #331, R1). It changes only when that count
#      or the enrollment state does, so it costs a summary's other updates no HOT update.
# 2. Every host's summary recounted by the resumable ComplianceFixRecount (on compliance_kernel_recounts), for
#    vuln_kernel_not_running and vuln_decisions_suspended, then its progress row dropped: inline when its estimate is at most INLINE_SECONDS, else
#    left to ComplianceKernelRecountJob (hourly), online, with the server up. The column is NULL until a host is
#    recounted and the Risk page reads that as "not counted yet", so the upgrade never waits for it (review of #331,
#    S3): the migration always finishes.
class IndexRiskPage < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INLINE_SECONDS = 90
  INDEXES = {
    "index_finding_decisions_suspended" => "finding_decisions (host_id, ended_at DESC, id DESC) WHERE ended_why::text = 'suspended'::text",
    "index_finding_decisions_suspended_recent" => "finding_decisions (ended_at DESC, id DESC) WHERE ended_why::text = 'suspended'::text",
    "host_compliance_summaries_run" =>
      "host_compliance_summaries (no_fixable_critical_since, host_id) WHERE enrollment_state::text = 'active'::text AND no_fixable_critical_since IS NOT NULL",
    "host_compliance_summaries_suspended_due" =>
      "host_compliance_summaries (host_id) WHERE enrollment_state::text = 'active'::text AND vuln_decisions_suspended > 0"
  }.freeze

  def up
    INDEXES.each do |name, definition|
      drop_invalid(name)
      execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}"
    end
    say(VulnerabilityQuickWins.build_index!(inline: true), true)
    recount
  end

  def down
    [ *INDEXES.keys, VulnerabilityQuickWins::INDEX ].each { |name| execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" }
    require_relative "20261202263001_add_risk_page"
    AddRiskPage.new.create_progress unless table_exists?(AddRiskPage::PROGRESS)
  end

  private

  # Drops index if it is INVALID (a failed CONCURRENTLY build), so it is built again.
  def drop_invalid(index)
    invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(index)} AND NOT i.indisvalid")
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{quote_table_name(index)}" if invalid
  end

  # The recount when it fits in INLINE_SECONDS; else ComplianceKernelRecountJob does it online.
  def recount
    recount = ComplianceFixRecount.new(table: AddRiskPage::PROGRESS, log: ->(message) { say(message, true) })
    estimate = recount.estimate(within: INLINE_SECONDS)
    if estimate.seconds > INLINE_SECONDS
      return say("the recount of the findings on kernels that are not running would take #{too_long(estimate)}: ComplianceKernelRecountJob " \
                 "does it with the server up (or bin/rails compliance_summaries:recount_kernels); the Risk page says \"not counted yet\" until then", true)
    end
    recount.run!
    drop_table AddRiskPage::PROGRESS, if_exists: true
  end

  def too_long(estimate)
    return "about #{(estimate.seconds / 60).ceil} min" if estimate.complete?

    "more than #{INLINE_SECONDS} s"
  end
end
