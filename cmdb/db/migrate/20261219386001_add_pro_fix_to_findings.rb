# UB-TRIAGE-RULES (#386, ADR 0036 owner decision 6, Amendments 1 and 3): a finding whose only fix is in Ubuntu Pro and that
# the host cannot install is Needs attention (N3), never Fix available, and the host tab counts those findings apart as
# its "Pro-only fix" (approved mockup ubuntu/app-vulns.html#pro_fix_count).
#
# - vulnerability_findings.pro_fix: the active finding's verdict has a Pro fix (chunk_matches.pro_fixed_version) and no
#   fix of its own, in a pocket its host's profile does not install from (VulnerabilityTriage.pro_blocked_fix?). Written
#   by the transitions with the bucket, false on a resolved finding.
# - host_compliance_summaries.pro_fix_count: its open findings in Needs attention with pro_fix, counted by version 7 of
#   host_compliance_counts and version 6 of host_compliance_summaries_refresh; version 8 of host_compliance_summaries_changed
#   recounts a host whose findings' flag changes.
#
# Both columns are NOT NULL with a constant default, which PostgreSQL stores once rather than in each row, so no row is
# rewritten. Every row there reads false and 0, which is right for every Debian finding and host; a Ubuntu one gets its
# flag, and its host its count, from the re-match 20261219386002 queues. DDL only, so it is short: each ALTER takes an
# ACCESS EXCLUSIVE lock and gives up after 3 s.
class AddProFixToFindings < ActiveRecord::Migration[8.1]
  FUNCTIONS = { host_compliance_counts: [ 7, 6 ], host_compliance_summaries_refresh: [ 6, 5 ], host_compliance_summaries_changed: [ 8, 7 ] }.freeze

  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :vulnerability_findings, :pro_fix, :boolean, null: false, default: false
    add_column :host_compliance_summaries, :pro_fix_count, :integer, null: false, default: 0
    # Its result columns change; host_compliance_summaries_refresh, its only caller, is PL/pgSQL, so nothing depends on it
    # in the catalog, and created again it still comes after host_distribution in a schema load (20261212392001).
    execute "DROP FUNCTION host_compliance_counts(bigint[])"
    FUNCTIONS.each { |name, (version, _)| execute function_sql(name, version) }
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    execute "DROP FUNCTION host_compliance_counts(bigint[])"
    FUNCTIONS.each { |name, (_, version)| execute function_sql(name, version) }
    remove_column :host_compliance_summaries, :pro_fix_count
    remove_column :vulnerability_findings, :pro_fix
  end

  private

  def function_sql(name, version) = Rails.root.join("db/functions/#{name}_v#{format('%02d', version)}.sql").read
end
