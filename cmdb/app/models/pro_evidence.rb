# A host's Ubuntu Pro evidence, and the matching profile it gives (UB-PRO #389, UB-S18; ADR 0036 Amendment 1): the config
# facts pro.attached, pro.services and pro.contract_expires (UB-AGENT-EVIDENCE #387, from the Pro client's public status
# file) of the host's latest config report.
#
# The profile is a Pro one (Ecosystems.pro_profile) only on good evidence. Everything else keeps the standard profile, on
# which no Pro fix is the host's fix and installing one resolves nothing, so doubt never makes a host look safer:
# - pro.attached is not read as true, or pro.services is not a list naming esm-infra or esm-apps (A4, A5; Livepatch alone
#   is no ESM service);
# - the contract has expired (owner, 2026-12-08): the date is before the server's clock, so from 00:00 UTC of the day it
#   names. With no date given, the services decide (ADR 0036, "Expired contracts");
# - a date is there and cannot be read (owner, 2026-12-22);
# - the report is older than FRESH, by the earlier of when the agent collected it and when the server received it (an agent
#   sends a failed report again with its first body), so a host that stopped reporting is not credited for ever;
# - the report is a previous machine's: the host is pending a re-enrollment, or has a newer credential (HostDistribution's
#   rule);
# - a fact is missing, as on every host whose agent predates them.
#
# Read by HostContext in the statement that reads the inventory (COLUMN over JOIN), so a batch costs no more statements. The
# profile is decided again on every config report, changed or not (reconsider!), and hourly for the hosts on a Pro profile
# (ProEvidenceExpiryJob), since a contract or a report ages with no report to say so.
class ProEvidence
  FACTS = %w[pro.attached pro.services pro.contract_expires].freeze
  # How long a config report is evidence: 12 of the agent's default 6-hour intervals.
  FRESH = 3.days
  NO_DATE = "not_present".freeze
  DATE = /\A\d{4}-\d{2}-\d{2}\z/

  # Over host_inventories. Only for the distributions with a Pro profile (Ecosystems.pro_distributions), so no other host's
  # facts are read. Fixed text, never interpolated; a spec checks that it names those distributions and FACTS.
  JOIN = "LEFT JOIN hosts pro_hosts ON pro_hosts.id = host_inventories.host_id " \
         "LEFT JOIN host_configs pro_configs ON pro_configs.host_id = host_inventories.host_id".freeze
  COLUMN = <<~SQL.squish.freeze
    CASE WHEN lower(host_inventories.stable #>> '{os,id}') IN ('ubuntu')
          AND pro_hosts.enrollment_state <> 'pending'
          AND NOT EXISTS (SELECT 1 FROM agent_credentials pro_credentials WHERE pro_credentials.host_id = pro_configs.host_id
                          AND pro_credentials.created_at > pro_configs.received_at)
         THEN jsonb_build_object('dated_at', extract(epoch FROM LEAST(pro_configs.collected_at, pro_configs.received_at)),
                                 'pro.attached', pro_configs.facts -> 'pro.attached',
                                 'pro.services', pro_configs.facts -> 'pro.services',
                                 'pro.contract_expires', pro_configs.facts -> 'pro.contract_expires') END
  SQL

  # row: COLUMN's value, or nil.
  def self.from_row(row)
    row = row.presence || {}
    new(row, dated_at: row["dated_at"] && Time.at(row["dated_at"].to_r).utc)
  end

  # One host's evidence, or evidence of nothing when it has no inventory.
  def self.of(host_id) = from_row(HostInventory.where(host_id:).joins(JOIN).pick(Arel.sql(COLUMN)))

  # facts: { key => { "state" =>, "value" => } }, as HostConfig stores them. dated_at: when they were true, at the latest.
  def initialize(facts, dated_at:)
    @facts = facts
    @dated_at = dated_at
  end

  def attached? = value("pro.attached") == true

  # The enabled ESM services the file lists, in Ecosystems::POCKETS' order; [] when it lists none or cannot be read.
  def listed_services
    names = value("pro.services")
    names.is_a?(Array) ? Ecosystems::POCKETS & names : []
  end

  # The date the contract expires, or nil when none was read.
  def contract_expires
    text = value("pro.contract_expires")
    Date.iso8601(text) if text.is_a?(String) && text.match?(DATE)
  rescue Date::Error
    nil
  end

  # Whether the status file has a date this server cannot read, so whether the contract has expired is not known: not when it
  # has none ("not_present") or the agent does not report the fact.
  def contract_unreadable?
    row = @facts["pro.contract_expires"]
    return false unless row.is_a?(Hash) && %w[ok unreadable].include?(row["state"])

    row["state"] == "unreadable" || (row["value"] != NO_DATE && contract_expires.nil?)
  end

  def expired?(now) = !contract_expires.nil? && contract_expires.beginning_of_day <= now

  def fresh?(now) = !@dated_at.nil? && @dated_at > now - FRESH

  # The ESM services the host can install from now: [] unless every condition above holds.
  def services(now: Time.current) = attached? && fresh?(now) && !contract_unreadable? && !expired?(now) ? listed_services : []

  # The profile of a host of a standard profile ("Ubuntu:26.04:LTS"): a Pro one, or the standard one.
  def profile(standard, now: Time.current) = Ecosystems.pro_profile(standard, services(now:)) || standard

  # Whether only time took the profile from the host: the contract's date passed or the report got old, and what the report
  # says would still give it.
  def lapsed?(profile)
    attached? && !contract_unreadable? && Ecosystems.pro_profile(Ecosystems.primary(profile), listed_services) == profile
  end

  # The hosts among evaluations ([host id, the profile its findings were matched on]) that are now of another profile of
  # the same release, each with its move's priority: a lapse, or a change of what its report says. Read from the evidence
  # and not from what the last report changed, so a host left out for lack of room keeps its priority when it is tried
  # again. One statement.
  def self.moves(evaluations, now: Time.current)
    rows = HostInventory.where(host_id: evaluations.map(&:first)).joins(JOIN).pluck(:host_id, Arel.sql(COLUMN)).to_h
    evaluations.each_with_object({}) do |(host_id, profile), moves|
      evidence = from_row(rows[host_id])
      next if evidence.profile(Ecosystems.primary(profile), now:) == profile

      moves[host_id] = evidence.lapsed?(profile) ? ProProfileMoveJob::LAPSED_PRIORITY : ProProfileMoveJob::CHANGED_PRIORITY
    end
  end

  # After a config report is stored, under its host's lock: moves the host when its evidence now gives another profile than
  # its findings were matched on (ProProfileMoveJob, once the report has committed). Only for an evaluated host: any other
  # is matched when it becomes one, and a match under way that reads the new evidence under the host's lock, without the
  # verdicts for it, queues another (VulnerabilityMatcher::Run#host). One read by key for a host of a distribution with no
  # Pro profile, two for the rest.
  def self.reconsider!(host_id)
    profile = HostVulnerabilityEvaluation.where(host_id:, state: "evaluated").pick(:ecosystem)
    return unless profile && Ecosystems.pro_profiles(Ecosystems.primary(profile)).any?

    priority = moves([ [ host_id, profile ] ])[host_id] or return
    ActiveRecord.after_all_transactions_commit { ProProfileMoveJob.queue!([ host_id ], priority:) }
  end

  private

  def value(fact)
    row = @facts[fact]
    row["value"] if row.is_a?(Hash) && row["state"] == "ok"
  end
end
