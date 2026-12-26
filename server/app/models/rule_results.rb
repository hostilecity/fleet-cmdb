# One rule's results on every host in the fleet (P2-D06, rule.html "Results on hosts" and "Fleet effect", and the
# disable confirmation). A host with no stored result yet shows as not evaluated, with why, unless the rule cannot apply
# to its os: the evaluator keeps no row for those (UB-CIS-SKIP), and they show what it would have stored (not applicable,
# or not evaluated when the rule is disabled or the host has sent no config report). Four queries whatever the fleet
# size: the hosts with their os, their results for this rule, those results' versions, and which hosts have a config
# report.
class RuleResults
  ORDER = %w[fail not_readable pass not_applicable not_evaluated].freeze

  # result is the stored result, the derived one (UB-CIS-SKIP), or "not_evaluated" when there is none; stored is the
  # CisResult or nil; version is the rule version the result names (a derived not_applicable names the current one).
  # pending: whether the stored result is from a config report older than the host's latest, which waits (#529).
  Row = Data.define(:host, :stored, :result, :reason, :version, :pending)

  # The latest config snapshot of a host whose results are not all from it (the operator API's config_report_pending). Only
  # hosts whose CIS evaluation was asked for and has not run (HostJobRequest) can have one, so the others cost an index probe.
  PENDING = "CASE WHEN EXISTS (SELECT 1 FROM host_job_requests q WHERE q.host_id = hosts.id AND q.kind = 'cis') THEN pending_config_snapshot_id(hosts.id) END AS pending_config_snapshot_id".freeze

  def initialize(rule)
    @rule = rule
  end

  def rows
    @rows ||= begin
      hosts = Host.in_fleet.left_joins(:inventory, :host_config).select("hosts.*", "host_inventories.stable -> 'os' AS cis_os", "#{HostEvidence::CIS} AS superseded", PENDING).to_a
      results = CisResult.where(cis_rule_id: @rule.id, host_id: hosts.map(&:id)).includes(:cis_rule_version).index_by(&:host_id)
      reporting = Partitions.with_set_aside(ConfigSnapshot).where(host_id: hosts.map(&:id)).distinct.pluck(:host_id).to_set
      hosts.each { |host| reporting.delete(host.id) if host["superseded"] } # a re-enrolled host's previous machine's (#430)
      hosts.map do |host|
        stored = results[host.id]
        derived = stored ? nil : CisCompliance.derived(@rule, host["cis_os"], reporting.include?(host.id), superseded: host["superseded"])
        reason = stored&.reason || derived&.reason || (reporting.include?(host.id) ? "The rule has not been evaluated on this host yet." : CisEvaluation.no_report(host["superseded"]))
        Row.new(host:, stored:, result: stored&.result || derived&.result || "not_evaluated", reason:, version: stored ? stored.cis_rule_version : derived&.cis_rule_version,
                pending: pending?(host.pending_config_snapshot_id, stored))
      end.sort_by { |row| [ ORDER.index(row.result), row.host.name.downcase, row.host.id ] }
    end
  end

  def counts = @counts ||= rows.map(&:result).tally

  def count(result) = counts.fetch(result, 0)

  # Hosts with a real result: every host with a config report once the rule is enabled and evaluated.
  def evaluated = count("pass") + count("fail") + count("not_readable") + count("not_applicable")

  def without_report = rows.count { |row| CisEvaluation::NO_REPORTS.include?(row.reason) }

  def failing = rows.select { |row| row.result == "fail" }.map(&:host)

  private

  # A rule change's run may have evaluated this rule on the latest report already, with the host's others still waiting.
  def pending?(latest, stored)
    return false if latest.nil? || stored.nil? || stored.result == "not_evaluated"

    stored.config_snapshot_id.nil? || stored.config_snapshot_id < latest
  end
end
