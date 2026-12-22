# The kept per-rule counts (UB-CIS-COUNTS #415) stop counting a re-enrolled host's previous machine's config report (#430):
# cis_rule_counts_sync v02. Only the function is replaced, so no table is locked or rewritten; hosts whose re-enrollment is
# under way are brought in line by the next migration, and any other by the daily reconcile.
class CountCurrentMachineReportsInRuleCounts < ActiveRecord::Migration[8.1]
  def up = execute(function_sql(2))
  def down = execute(function_sql(1))

  private

  def function_sql(version) = Rails.root.join("db/functions/cis_rule_counts_sync_v0#{version}.sql").read
end
