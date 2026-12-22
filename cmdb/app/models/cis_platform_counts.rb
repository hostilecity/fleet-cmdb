# Fleet-wide CIS result counts for the rules list and a version page (UB-CIS-SKIP, review of #412). The evaluator keeps
# no row for a rule on a host it cannot apply to, so those hosts are counted from their platform: the os-release id and
# version_id of their inventory, read as CisRules::Evaluator reads them, and whether they have sent a config report.
#
# - A host with a row: its stored result.
# - A host with no row, on a platform the rule cannot match (os known): what the evaluator would have stored there
#   (CisEvaluation.derived), not_applicable when the rule is enabled and the host has reported, else not_evaluated.
# - Any other host with no row (the rule can apply, or the os is unknown): not evaluated. One that has reported is
#   counted as "awaiting": it has not been evaluated for the rule yet (a new rule, a widened applies_to, a run not
#   finished or failed, or a stored not_evaluated row from before the host's first report), so a reader never says the
#   rule passes everywhere or does not apply while any are left. It is never not applicable. One that has not reported is not_evaluated, as the evaluator would store it.
#
# Where the counts come from (UB-CIS-COUNTS #415): the per-rule fleet counts the database keeps (CisRuleCounts), one
# statement over a table of about rules x versions x platforms x results rows, whatever the fleet's size. While those
# cannot be read (the backfill after the upgrade or a rebuild has not reached every host, or a count drifted below
# zero), from cis_results as before (scan): each host's platform is read once (a CTE over the fleet's hosts, their
# inventories and config reports), then the hosts are counted per platform and the stored rows grouped by rule (and,
# for a version page, version), result, and platform, joined to that CTE by host id: about 3 s at 100,000 hosts (#412).
# The scan is also the specs' oracle for the kept counts.
module CisPlatformCounts
  # The os the evaluator matches against, in SQL: an id that is a string that is not blank in Ruby's sense
  # (CisRules::Evaluator.os_known?, with its PRESENT_SQL), and a version_id that is a string (applies? compares it with
  # strings). One copy, shared with the counts' triggers and the reconcile (db/functions/cis_rule_counts_os_*; review of
  # #424); spec/models/cis_rule_counts_os_spec.rb checks that it uses PRESENT_SQL and agrees with the evaluator.
  OS_ID = "cis_rule_counts_os_id(host_inventories.stable)".freeze
  OS_VERSION = "cis_rule_counts_os_version(host_inventories.stable)".freeze
  # Whether the host's current machine has sent a config report: a re-enrolled host's previous one's does not count
  # (HostEvidence, #430). cis_rule_counts_sync keeps the same.
  REPORTED = "(host_configs.host_id IS NOT NULL AND NOT #{HostEvidence::CIS})".freeze
  JOINS = "LEFT JOIN host_inventories ON host_inventories.host_id = hosts.id LEFT JOIN host_configs ON host_configs.host_id = hosts.id".freeze

  module_function

  # { rule id => { result => count } } over the hosts in the fleet, every host counted once for every rule. One
  # statement.
  def by_rule(rules)
    platforms, stored = read(rules.map(&:id), versions: false)
    rules.to_h { |rule| [ rule.id, counts(rule, platforms, stored[rule.id]) ] }
  end

  # How many hosts have no row for the rule and would have stored not_applicable under its current version: the hosts
  # a version page counts as using the current version without a row. One statement.
  def derived_not_applicable(rule)
    platforms, stored = read([ rule.id ], versions: false)
    derived(rule, platforms, stored[rule.id]).fetch("not_applicable", 0)
  end

  # How many hosts in the fleet have a current result that uses this version of the rule: their stored rows naming it,
  # and, for the current version, the hosts whose result is derived not applicable (a version page). One statement.
  def using_version(rule, version)
    platforms, stored, versions = read([ rule.id ], versions: true)
    used = versions[rule.id][version.id]
    version.id == rule.current_version_id ? used + derived(rule, platforms, stored[rule.id]).fetch("not_applicable", 0) : used
  end

  # The rows CisRuleCounts.read gives, counted from cis_results: [[rule id, version id, result, os id, os version,
  # reported, hosts]], with rows of no rule counting the fleet's hosts per platform. Reads every result of the rules.
  # Without versions, the version id is nil and the rows are grouped without it: grouping by it too made the rules
  # list's fallback about 2.4 times slower at 100,000 hosts (#415's benchmark).
  def scan(rule_ids, versions: true) = CisResult.connection.select_rows(scan_sql(rule_ids.map { |id| Integer(id) }.presence || [ nil ], versions))

  def scan_sql(rule_ids, versions)
    hosts = Host.in_fleet.joins(JOINS).select("hosts.id AS host_id", "#{OS_ID} AS os_id", "#{OS_VERSION} AS os_version", "#{REPORTED} AS reported")
    version = versions ? "r.cis_rule_version_id" : "NULL::bigint"
    CisResult.sanitize_sql_array([ <<~SQL.squish, rule_ids ])
      WITH platform AS MATERIALIZED (#{hosts.to_sql})
      SELECT NULL::bigint, NULL::bigint, NULL::varchar, os_id, os_version, reported, count(*) FROM platform GROUP BY os_id, os_version, reported
      UNION ALL
      SELECT r.cis_rule_id, #{version}, r.result, p.os_id, p.os_version, p.reported, count(*)
        FROM cis_results r JOIN platform p ON p.host_id = r.host_id
       WHERE r.cis_rule_id IN (?)
       GROUP BY r.cis_rule_id, #{version}, r.result, p.os_id, p.os_version, p.reported
    SQL
  end

  # [{ [id, version_id, reported] => hosts }, { rule id => { [id, version_id, reported] => { result => rows } } },
  #  { rule id => { rule version id => rows } }] (the last only with versions)
  def read(rule_ids, versions:)
    platforms = Hash.new(0)
    stored = Hash.new { |hash, rule_id| hash[rule_id] = Hash.new { |inner, key| inner[key] = Hash.new(0) } }
    by_version = Hash.new { |hash, rule_id| hash[rule_id] = Hash.new(0) }
    (CisRuleCounts.read(rule_ids) || scan(rule_ids, versions:)).each do |rule_id, version_id, result, id, os_version, reported, count|
      key = [ id, os_version, reported ]
      next platforms[key] += count if rule_id.nil?

      stored[rule_id][key][result] += count
      by_version[rule_id][version_id] += count
    end
    [ platforms, stored, by_version ]
  end

  # The rule's counts: its stored results, and every host without a row as derived or not_evaluated. A stored
  # not_evaluated row of an enabled rule on a host that has reported since is stale (re-review of #412): it was written
  # before the host's first config report, or while the rule was disabled, and the evaluation that replaces it has not
  # run. It counts as awaiting where the rule can apply, and as derived (not applicable) where it cannot.
  def counts(rule, platforms, stored)
    out = Hash.new(0)
    stored.each do |(id, version_id, reported), results|
      results.each do |result, count|
        next out[result] += count unless result == "not_evaluated" && rule.enabled && reported

        os = id && { "id" => id, "version_id" => version_id }
        outcome = os && CisEvaluation.derived(rule.current_version, enabled: true, reported: true, os:)
        out[outcome ? outcome.result : "awaiting"] += count
      end
    end
    derived(rule, platforms, stored).each { |result, count| out[result] += count }
    out.reject { |_, count| count.zero? }
  end

  # The hosts with no row for the rule, by the result a reader shows for them.
  def derived(rule, platforms, stored)
    out = Hash.new(0)
    platforms.each do |(id, version_id, reported), hosts|
      missing = hosts - stored[[ id, version_id, reported ]].values.sum
      next unless missing.positive?

      os = id && { "id" => id, "version_id" => version_id }
      outcome = os && CisEvaluation.derived(rule.current_version, enabled: rule.enabled, reported:, os:)
      out[outcome ? outcome.result : (reported ? "awaiting" : "not_evaluated")] += missing
    end
    out
  end

  private_class_method :scan_sql, :read, :counts, :derived
end
