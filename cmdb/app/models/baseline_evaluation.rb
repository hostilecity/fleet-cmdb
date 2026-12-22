# A host compared with its distribution's baseline (UB-DEVIATIONS #388, FR-S.7, ADR 0036 sections 9 and 10; Baselines), from
# the facts of its last config report and its last matching run's kernel check. Fixed code, not a CIS-aligned rule: it
# changes no pass rate. A Debian host is compared for its package sources only (owner decision 10).
#
# It is worked out where it is shown, from rows the page or the read already loads, so it always follows the clock (an
# expired Pro contract, a report that is old) and the baseline file. Only the state (STATES) is stored, for the fleet
# list's filter: host_configs.baseline_state for the facts, and host_compliance_summaries.baseline_state, which adds what
# the server knows besides (db/functions/host_compliance_summaries_baseline_v01.sql).
#
# Unknown is never fine (honesty rules 1 and 6): a fact that was not reported or could not be read, no config report, one
# that is old (ProEvidence::FRESH), and a running kernel that was not checked are each baseline_unknown, and the host then never "matches".
class BaselineEvaluation
  # One deviation, note or unknown: its code, what is behind it (words for the page: BaselineHelper), and its kind.
  Item = Data.define(:code, :facts) do
    def kind = { "baseline_unknown" => :unknown, "vendor_packages_untracked" => :note }.fetch(code, :deviation)
  end

  STATES = { matches: 0, deviates: 1, unknown: 2 }.freeze
  # In the operator API's order (HostComplianceRead::VULNERABILITY_CAVEATS).
  CODES = %w[kernel_not_matched snaps_installed apt_sources_outside_baseline security_source_missing vendor_packages_untracked pro_services_incomplete pro_contract_expired
             livepatch_active auto_updates_off needrestart_not_list kernel_track_hwe baseline_unknown].freeze

  SOURCE_FACTS = %w[apt.sources apt.vendor_packages].freeze
  UBUNTU_FACTS = %w[pro.attached pro.services pro.contract_expires livepatch.state snaps.count needrestart.mode kernel.metapackage auto_updates.enabled].freeze
  FACTS = (SOURCE_FACTS + UBUNTU_FACTS).freeze

  # The host's report as a page's own statement reads it: these facts alone, whether the report is the current machine's
  # (HostDistribution's rule: no agent credential is newer), and when its facts were true at the latest. config: the host_configs table or its alias.
  def self.columns(config)
    keys = FACTS.map { |key| "'#{key}'" }.join(", ") # fixed names; read as a class loads, so with no database connection
    [ "(SELECT jsonb_object_agg(k, #{config}.facts -> k) FILTER (WHERE #{config}.facts ? k) FROM unnest(ARRAY[#{keys}]) k)",
      current_sql(config), dated_sql(config) ]
  end

  # When a config report's facts were true, at the latest: ProEvidence's rule (its COLUMN's dated_at). An agent sends a
  # failed report again with its first body. The index BaselineAgeJob reads is on this expression.
  def self.dated_sql(config) = "LEAST(#{config}.collected_at, #{config}.received_at)"

  # Whether a report is the current machine's: no agent credential is newer. report: its table or alias.
  def self.current_sql(report)
    "NOT EXISTS (SELECT 1 FROM agent_credentials baseline_credentials WHERE baseline_credentials.host_id = #{report}.host_id " \
      "AND baseline_credentials.created_at > #{report}.received_at)"
  end

  # Whether this server knows the kernel the host runs, as SQL: the last matching run's kernel_not_matched, or NULL when it
  # is not about this machine and this kernel. A run from before the host's newest credential, or on packages or an
  # inventory from before it, checked the previous machine; one for another release than the inventory's, an earlier
  # kernel. inventory: the host_inventories table or its alias. host_compliance_summaries_baseline has the same rule.
  # (HostEvidence, #430, clears the check when a re-enrollment starts and runs none until the new machine has sent both.)
  def self.kernel_sql(inventory)
    "(SELECT baseline_checks.kernel_not_matched FROM host_vulnerability_evaluations baseline_checks " \
      "JOIN host_package_sets baseline_packages ON baseline_packages.host_id = baseline_checks.host_id " \
      "WHERE baseline_checks.host_id = #{inventory}.host_id AND baseline_checks.kernel_release = #{inventory}.stable ->> 'kernel_version' " \
      "AND NOT EXISTS (SELECT 1 FROM agent_credentials baseline_credentials WHERE baseline_credentials.host_id = baseline_checks.host_id " \
      "AND baseline_credentials.created_at > LEAST(baseline_checks.evaluated_at, baseline_packages.received_at, #{inventory}.received_at)))"
  end

  # What a config report stores for the fleet list: the state of its facts alone, on the os the host reports.
  def self.stored_state(os:, facts:, dated_at:, now: Time.current)
    STATES.fetch(new(os:, facts:, dated_at:, now:, kernel_not_matched: false).state)
  end

  # Again with the os an inventory has just reported, for the config report the host already sent.
  def self.refresh!(host_id, os)
    config = HostConfig.find_by(host_id:)
    config&.update!(baseline_state: stored_state(os:, facts: config.facts, dated_at: [ config.collected_at, config.received_at ].min))
  end

  attr_reader :os, :dated_at, :kernel_release

  # facts: the last config report's, nil without one; dated_at: dated_sql's, the one date the report has here. kernel_not_matched: kernel_sql's, nil
  # when the running kernel was not checked; kernel_release: the release it was checked as.
  # waiting: os is a previous machine's, so nothing is known of the current one, not even whether its release has a baseline.
  def initialize(os:, facts:, dated_at:, kernel_not_matched: nil, kernel_release: nil, waiting: false, now: Time.current)
    @os = os
    @waiting = waiting
    @facts = (facts unless waiting)
    @dated_at = dated_at
    @pro = ProEvidence.new(@facts || {}, dated_at:) # the contract's and the age's rules (UB-PRO #389)
    @kernel_not_matched = kernel_not_matched
    @kernel_release = kernel_release
    @now = now
    @baseline = Baselines.for_os(os)
  end

  def in_profile? = @waiting || !@baseline.nil?
  def reported? = !@facts.nil?
  # Whether the host is held to more than its package sources.
  def full? = @baseline&.needrestart_mode.present?
  def distribution = @os["id"].to_s.capitalize

  def old? = !@pro.fresh?(@now)

  def items = @items ||= in_profile? ? [ *(reported? ? [ *sources, *ubuntu, *unknown, *vendor ] : [ item("baseline_unknown") ]) ] : []
  def codes = CODES & items.map(&:code)
  def find(code) = items.find { |found| found.code == code }

  def state
    return :deviates if !in_profile? || items.any? { |found| found.kind == :deviation }

    items.any? { |found| found.kind == :unknown } ? :unknown : :matches
  end

  def matches? = state == :matches

  def kernel_metapackages = value("kernel.metapackage")
  def pro_attached = value("pro.attached")
  def pro_services = @pro.listed_services
  def pro_services_known? = !value("pro.services").nil?
  def pro_expires = @pro.contract_expires
  def pro_expires_unread? = @pro.contract_unreadable?
  # The profile the evidence gives a host of a standard one now, as matching decides it.
  def pro_profile(standard) = @pro.profile(standard, now: @now)
  def pro_expired? = @pro.attached? && @pro.expired?(@now)

  # { [name, architecture, version] => the vendor repository's name } of the packages the agent found in one.
  def vendor_packages
    @vendor_packages ||= Array((value("apt.vendor_packages") if in_profile?)).filter_map do |line|
      name, architecture, version, host = line.split
      repository = @baseline.vendor_repositories.find { |known| known.host == host }
      [ [ name, architecture, version ], repository ] if repository
    end.to_h
  end

  private

  def item(code, **facts) = Item.new(code:, facts:)

  # The value of a fact that was read, else nil.
  def value(key) = @facts&.dig(key, "state") == "ok" ? @facts.dig(key, "value") : nil

  # Every enabled source the baseline does not allow, as it was reported; of an allowed suite, only the components that
  # are not. Ubuntu Pro's own sources are allowed unless the host says that it is not attached.
  def sources
    pro = @baseline.pro&.sources unless pro_attached == false
    allowed = [ @baseline.archive, *@baseline.vendor_repositories.map(&:sources), pro ].compact
    entries = Array(value("apt.sources")).filter_map do |line|
      host, suite, *components = line.split
      outside = allowed.filter_map { |sources| sources.outside(host, suite, components) }.min_by(&:size) || components
      next if outside.empty? && allowed.any? { |sources| sources.outside(host, suite, components) }

      [ host, suite, *outside ].join(" ")
    end
    [ (item("apt_sources_outside_baseline", entries:) if entries.any?), (item("security_source_missing") unless security_source?) ].compact
  end

  # Whether an enabled source gives the archive's security updates, or the host did not say. Any archive's suite named
  # "...-security" counts, since one the baseline does not allow is a deviation already; Ubuntu Pro's own do not.
  def security_source?
    listed = value("apt.sources") or return true

    listed.any? do |line|
      _host, suite, *components = line.split
      suite.end_with?("-security") && components.include?("main") && !@baseline.pro&.sources&.suites&.include?(suite)
    end
  end

  def vendor
    vendor_packages.empty? ? [] : [ item("vendor_packages_untracked", packages: vendor_packages.group_by(&:last).transform_values { |found| found.map { |(name, *), _| name } }) ]
  end

  def ubuntu
    return [] unless full?

    hwe = Array(value("kernel.metapackage")).grep(/-hwe-/)
    snaps, mode, livepatch = value("snaps.count").to_i, value("needrestart.mode"), value("livepatch.state")
    [
      (item("kernel_track_hwe", packages: hwe) if hwe.any?),
      (item("kernel_not_matched", release: @kernel_release) if @kernel_not_matched),
      pro,
      (item("livepatch_active", state: livepatch) if %w[enabled applied].include?(livepatch)),
      (item("snaps_installed", count: snaps) if snaps.positive?),
      (item("needrestart_not_list", mode:) if mode && mode != @baseline.needrestart_mode),
      (item("auto_updates_off") if value("auto_updates.enabled") == false)
    ].compact
  end

  def pro
    return nil unless @pro.attached?
    return item("pro_contract_expired", on: pro_expires) if pro_expired?

    missing = @baseline.pro.services - pro_services
    item("pro_services_incomplete", missing:) if pro_services_known? && missing.any?
  end

  # What is not known: the report's age, the facts an older agent does not send, those it could not read, by reason, and
  # the kernel.
  def unknown
    expected = full? ? FACTS : SOURCE_FACTS
    unread = expected.select { |key| @facts.dig(key, "state") == "unreadable" }.group_by { |key| @facts.dig(key, "reason") }
    # A date the agent sent that is none.
    unread = unread.merge("it is not a date" => [ "pro.contract_expires" ]) if full? && value("pro.contract_expires") && pro_expires_unread?
    absent = expected.reject { |key| %w[ok unreadable].include?(@facts.dig(key, "state")) }
    [
      (item("baseline_unknown", old: dated_at) if old?),
      (item("baseline_unknown", not_reported: absent) if absent.any?),
      *unread.map { |reason, keys| item("baseline_unknown", unreadable: keys, reason:) },
      (item("baseline_unknown", kernel: true) if full? && @kernel_not_matched.nil?)
    ].compact
  end
end
