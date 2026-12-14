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
# One statement a view: each host's platform is read once (a CTE over the fleet's hosts, their inventories and config
# reports), then the hosts are counted per platform and the stored rows grouped by rule, result, and platform, joined to
# that CTE by host id. Reading the platform from the inventory's jsonb for every result row instead made the rules list
# three times slower at 100,000 hosts (measured in #412).
module CisPlatformCounts
  # The os the evaluator matches against, in SQL: an id that is a string that is not blank in Ruby's sense
  # (CisRules::Evaluator.os_known? and its PRESENT_SQL), and a version_id that is a string (applies? compares it with strings).
  OS_ID = "CASE WHEN jsonb_typeof(host_inventories.stable -> 'os' -> 'id') = 'string' " \
          "AND (host_inventories.stable -> 'os' ->> 'id') ~ '#{CisRules::Evaluator::PRESENT_SQL}' THEN host_inventories.stable -> 'os' ->> 'id' END".freeze
  OS_VERSION = "CASE WHEN jsonb_typeof(host_inventories.stable -> 'os' -> 'version_id') = 'string' THEN host_inventories.stable -> 'os' ->> 'version_id' END".freeze
  REPORTED = "host_configs.host_id IS NOT NULL".freeze
  JOINS = "LEFT JOIN host_inventories ON host_inventories.host_id = hosts.id LEFT JOIN host_configs ON host_configs.host_id = hosts.id".freeze

  module_function

  # { rule id => { result => count } } over the hosts in the fleet, every host counted once for every rule. One
  # statement.
  def by_rule(rules)
    platforms, stored = read(rules.map(&:id))
    rules.to_h { |rule| [ rule.id, counts(rule, platforms, stored[rule.id]) ] }
  end

  # How many hosts have no row for the rule and would have stored not_applicable under its current version: the hosts
  # a version page counts as using the current version without a row. One statement.
  def derived_not_applicable(rule)
    platforms, stored = read([ rule.id ])
    derived(rule, platforms, stored[rule.id]).fetch("not_applicable", 0)
  end

  # [{ [id, version_id, reported] => hosts }, { rule id => { [id, version_id, reported] => { result => rows } } }]
  def read(rule_ids)
    platforms = Hash.new(0)
    stored = Hash.new { |hash, rule_id| hash[rule_id] = Hash.new { |inner, key| inner[key] = Hash.new(0) } }
    CisResult.connection.select_rows(sql(rule_ids)).each do |rule_id, result, id, version_id, reported, count|
      key = [ id, version_id, reported ]
      rule_id.nil? ? platforms[key] += count : stored[rule_id][key][result] += count
    end
    [ platforms, stored ]
  end

  def sql(rule_ids)
    hosts = Host.in_fleet.joins(JOINS).select("hosts.id AS host_id", "#{OS_ID} AS os_id", "#{OS_VERSION} AS os_version", "#{REPORTED} AS reported")
    rules = rule_ids.empty? ? "NULL" : rule_ids.map { |id| Integer(id) }.join(",")
    <<~SQL.squish
      WITH platform AS MATERIALIZED (#{hosts.to_sql})
      SELECT NULL::bigint, NULL::varchar, os_id, os_version, reported, count(*) FROM platform GROUP BY os_id, os_version, reported
      UNION ALL
      SELECT r.cis_rule_id, r.result, p.os_id, p.os_version, p.reported, count(*)
        FROM cis_results r JOIN platform p ON p.host_id = r.host_id
       WHERE r.cis_rule_id IN (#{rules})
       GROUP BY r.cis_rule_id, r.result, p.os_id, p.os_version, p.reported
    SQL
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

  private_class_method :read, :sql, :counts, :derived
end
