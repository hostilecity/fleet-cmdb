# The fleet Risk page's data (VT-RISK-PAGE #263, FR-2.6; the epic's VT-M5 and VT-M6, spec VT-S08):
#
# - vulnerability_daily_totals: one row per UTC day, written once just after midnight by summing the active hosts'
#   summaries (VulnerabilityDailyTotals): the open findings per bucket and the hosts with any, per severity, the hosts
#   per exposure tier, the work items, the Needs attention findings with an accepted risk and the Low risk findings
#   under a control (read through the decisions in force), and the kinds of run that changed buckets that day (from
#   the evaluation runs, which record whether the hosts' counts changed). Kept FLEET_DAILY_TOTALS_DAYS (400) days. A
#   day is written once (the first write wins), so running the job twice changes nothing. Not partitioned: it grows
#   by one row a day, whatever the fleet size (ADR 0027 partitions the history that grows with hosts).
# - vulnerability_quick_wins: rebuilt once a day (VulnerabilityQuickWins), replaced whole in one transaction: the 50
#   source packages whose upgrade clears the most open Fix available findings, with the highest fixed version among
#   them, the findings, hosts, and how many are critical or high; and one row each for the reboots (K1 or the agent's
#   flag), the new kernels to install (K2), and the tidy-up of kernels that are not running (I1, which changes no
#   exposure).
# - host_compliance_summaries.vuln_kernel_not_running: the host's open findings in rule I1, counted by version 5 of
#   host_compliance_counts and host_compliance_summaries_refresh. NULL on the hosts there at the upgrade until each is
#   recounted (20261202263002 inline, or ComplianceKernelRecountJob online on a large database), never a 0 that stands
#   for data not counted yet. A host enrolled after the upgrade starts at 0 (the column's default), which is its count:
#   it has no finding yet, and its first one recounts it (review of #331, R2). The recount's progress is the one row of
#   compliance_kernel_recounts (ComplianceFixRecount).
# - host_compliance_summaries.vuln_decisions_suspended: the host's suspended decisions due (its open advisories whose
#   latest decision is suspended, none of their findings in Needs attention), counted by the same functions, so the
#   Risk page sums it instead of reading every suspended decision ever recorded (review of #331, S6). NULL and 0 as
#   above; the page reads the decisions themselves while any active host's is NULL.
#
# One transaction: new tables, two nullable columns with a default for new rows (metadata only), and the two functions. The indexes are built
# concurrently by 20261202263002.
class AddRiskPage < ActiveRecord::Migration[8.1]
  FUNCTIONS = { host_compliance_counts: [ 5, 4 ], host_compliance_summaries_refresh: [ 5, 4 ] }.freeze
  PROGRESS = "compliance_kernel_recounts".freeze

  def up
    create_daily_totals
    create_quick_wins
    add_summary_counts
    execute "DROP FUNCTION host_compliance_counts(bigint[])" # its result columns change; the refresh that reads it is replaced below
    FUNCTIONS.each { |name, (version, _)| execute sql("functions/#{name}_v#{format('%02d', version)}") }
    create_progress
  end

  # NULL on the rows there now (not counted yet), 0 on every row inserted from now on: a new host has no finding and
  # no decision, and its first one queues its recount (review of #331, R2). Two statements, so the default does not
  # fill the rows already there.
  def add_summary_counts
    %i[vuln_kernel_not_running vuln_decisions_suspended].each do |column|
      add_column :host_compliance_summaries, column, :integer
      change_column_default :host_compliance_summaries, column, from: nil, to: 0
    end
  end

  # The recount's progress: the last host id recounted (ComplianceFixRecount, table: PROGRESS). Also used by
  # 20261202263002's down.
  def create_progress
    create_table PROGRESS, id: :smallint do |t|
      t.bigint :last_host_id, null: false, default: 0
      t.check_constraint "id = 1", name: "#{PROGRESS}_one_row"
    end
    execute "INSERT INTO #{PROGRESS} (id, last_host_id) VALUES (1, 0)"
  end

  def down
    drop_table PROGRESS, if_exists: true
    execute "DROP FUNCTION host_compliance_counts(bigint[])"
    FUNCTIONS.each { |name, (_, version)| execute sql("functions/#{name}_v#{format('%02d', version)}") }
    remove_column :host_compliance_summaries, :vuln_decisions_suspended
    remove_column :host_compliance_summaries, :vuln_kernel_not_running
    drop_table :vulnerability_quick_wins
    drop_table :vulnerability_daily_totals
  end

  private

  def create_daily_totals
    create_table :vulnerability_daily_totals, primary_key: :day, id: :date do |t|
      t.datetime :taken_at, null: false
      t.integer :hosts, null: false # active hosts
      t.integer :hosts_evaluated, null: false
      t.integer :hosts_scored, null: false
      %w[fix attention low_risk ignorable].each do |bucket|
        t.bigint bucket, null: false
        t.integer "#{bucket}_hosts", null: false
      end
      t.bigint :attention_accepted, null: false # Needs attention findings with an accepted risk in force
      t.bigint :low_risk_controlled, null: false # Low risk findings under a control (rule O1)
      t.bigint :kernel_not_running # rule I1; NULL while a host is not recounted since the upgrade
      %w[critical high medium low unknown].each { |severity| t.bigint severity, null: false }
      t.integer :hosts_by_tier, array: true, null: false # [Minimal, Low, Fixes waiting, Exposed no fix, Known exploited]
      t.integer :work_items, null: false
      t.string :marks, array: true, null: false, default: [] # the kinds of run that changed buckets that day
      t.check_constraint "cardinality(hosts_by_tier) = 5", name: "vulnerability_daily_totals_tiers"
      t.check_constraint "marks <@ ARRAY['advisories', 'kev', 'daily', 'all']::varchar[]", name: "vulnerability_daily_totals_marks"
    end
  end

  def create_quick_wins
    create_table :vulnerability_quick_wins do |t|
      t.string :kind, limit: 16, null: false
      t.integer :position, null: false
      t.string :ecosystem, limit: 64
      t.string :source, limit: 128
      t.string :fixed_version, limit: 256
      t.bigint :findings, null: false
      t.integer :hosts, null: false
      t.bigint :critical, null: false, default: 0
      t.bigint :high, null: false, default: 0
      t.datetime :built_at, null: false
      t.index %i[kind position], unique: true
      t.check_constraint "kind IN ('upgrade', 'reboot', 'kernel_install', 'tidy')", name: "vulnerability_quick_wins_kind"
      t.check_constraint "(kind = 'upgrade') = (source IS NOT NULL)", name: "vulnerability_quick_wins_source"
    end
  end

  def sql(path) = Rails.root.join("db/#{path}.sql").read
end
