# What the summary tiles under a host's header show on every tab (P2-D02 to P2-D04, owner decision Q1 on the
# P2-D01 review): the host's CIS-aligned pass rate, its vulnerability exposure and work remaining (VT-SCORES #262,
# epic decision 18: they replace the open count and the Packages tile, whose count the Packages tab shows), when each
# report type last arrived and whether it is on schedule (ReportSchedule), and its open tasks by state for the Tasks
# tab (P3-DASH-TASKS). A fixed number of queries.
class HostSummary
  REPORT_TYPES = %w[config packages inventory].freeze
  # Read with the inventory's received_at, in the same statement: the host's distribution as host_compliance_counts v06
  # decides it from the inventory the host still has (host_distribution), and the os-release ID and VERSION_ID it names.
  INVENTORY_OS = [ "host_distribution(stable #>> '{os,id}', stable #>> '{os,version_id}')", "stable #>> '{os,id}'", "stable #>> '{os,version_id}'",
                   # Whether the host was re-enrolled and its new machine has not sent its inventory and config report (#430).
                   HostEvidence.superseded_sql(host_id: "host_inventories.host_id", state: "(SELECT h.enrollment_state FROM hosts h WHERE h.id = host_inventories.host_id)",
                                               times: [ "host_inventories.received_at", "(SELECT c.received_at FROM host_configs c WHERE c.host_id = host_inventories.host_id)" ]) ]
                 .map { |sql| Arel.sql(sql) }.freeze

  # Why the agent could not tell whether a reboot is required (#503), read in the same statement.
  REBOOT_UNKNOWN = Arel.sql("(SELECT a.reboot_unknown_reason FROM host_applicability a WHERE a.host_id = host_inventories.host_id)").freeze

  # The latest config snapshot, when some results are from an older one (the operator API's config_report_pending).
  PENDING_CONFIG = Arel.sql("pending_config_snapshot_id(host_configs.host_id)").freeze

  attr_reader :cis, :package_set, :vulnerability_evaluation, :open_by_severity, :open_by_bucket, :received, :open_tasks,
              :intervals, :now, :scores, :work_done, :work_cleared, :badges, :pro_fix_count, :baseline

  def initialize(host, now: Time.current)
    @now = now
    @first_seen_at = host.first_seen_at
    @intervals = ReportSchedule.intervals
    # Before the results, so an evaluation that commits in between never leaves the old ones beside "nothing waits" (#529).
    config_at, @pending_config_snapshot_id, facts, current, dated_at = HostConfig.where(host_id: host.id).pick(:received_at, PENDING_CONFIG, *BaselineEvaluation.columns("host_configs").map { |sql| Arel.sql(sql) })
    @cis = CisCompliance.for_host(host.id)
    @package_set = HostPackageSet.find_by(host_id: host.id)
    @vulnerability_evaluation = HostVulnerabilityEvaluation.find_by(host_id: host.id)
    # By severity and triage bucket in one query (VT-HOST-TAB #260: the tab bar's "N to act on").
    by_bucket = VulnerabilityFinding.active.where(host_id: host.id).joins(:advisory).group("advisories.severity", :bucket).count
    @open_by_severity = by_bucket.group_by { |(severity, _), _| severity }.transform_values { |rows| rows.sum(&:last) }
    @open_by_bucket = by_bucket.group_by { |(_, bucket), _| VulnerabilityTriage.bucket_for(bucket) }.transform_values { |rows| rows.sum(&:last) }
    inventory_at, @inventory_distribution, kernel_not_matched, inventoried, @reboot_unknown_reason, *@inventory_os, @reenrolled = HostInventory.where(host_id: host.id)
      .pick(:received_at, INVENTORY_OS.first, Arel.sql(BaselineEvaluation.kernel_sql("host_inventories")), Arel.sql(BaselineEvaluation.current_sql("host_inventories")), REBOOT_UNKNOWN, *INVENTORY_OS.drop(1))
    @baseline = baseline_of((facts || {} if current), dated_at:, waiting: host.enrollment_state == "pending" || !inventoried, kernel_not_matched:)
    @received = { "config" => config_at, "packages" => @package_set&.received_at,
                  "inventory" => inventory_at }
    @open_tasks = Task.open_now.where(host_id: host.id).group(:state).count
    load_scores(host.id)
  end

  # What qualifies the tier and points (VulnerabilityExposure.qualifiers): KEV's and EPSS's freshness and the tracker
  # data of the release the host was evaluated for, as on the fleet list; read when the tile is drawn (two queries).
  # ADR 0036 honesty rule 9 (UB-OSV): "not fully checked" while the last full import of the host's ecosystem refused
  # records naming it: from advisory_statuses when the page has read them (the Vulnerabilities tab), else one query.
  def qualifiers
    @qualifiers ||= [ *VulnerabilityExposure.qualifiers(signals: Signals::Freshness.statuses(now:), tracker: tracker_status), refused_qualifier, (VulnerabilityExposure::KERNEL_QUALIFIER if vulnerability_evaluation&.kernel_not_matched) ].compact
  end

  # Advisories::Freshness statuses the page read already, so the tile does not read the refused counts again.
  attr_writer :advisory_statuses

  # "not fully checked (12 Ubuntu 26.04 LTS (resolute) records could not be read)", or nil.
  def refused_qualifier
    profile = vulnerability_evaluation&.ecosystem
    ecosystem = profile && Ecosystems.primary(profile)
    return nil unless ecosystem

    status = if @advisory_statuses then Advisories::Freshness.for_profile(@advisory_statuses, profile)
    else
      refused = Advisories::Freshness.refused_counts.dig(Ecosystems.feed(profile), ecosystem).to_i
      Advisories::Freshness::Status.new(ecosystem:, updated_at: nil, stale: true, refused:)
    end
    Advisories::Freshness.refused_qualifier(status)
  end

  # The triage data of the host's own tracker and release, for the profile it was evaluated on (UB-TRACKERS: Ubuntu's
  # for a Ubuntu host, never Debian's), or nil when the profile has none to read (one query): it qualifies the work too,
  # and withholds the run while stale (re-check of #305, S2).
  def tracker_status
    return @tracker_status if defined?(@tracker_status)

    profile = vulnerability_evaluation&.ecosystem
    @tracker_status = DebianTriage::Releases.for_profile(profile) && DebianTriage::Freshness.for_profile(DebianTriage::Freshness.statuses(now:), profile)
  end

  # Findings that are open or reopened.
  def open_findings = open_by_severity.values.sum

  # [[severity, count], ...] from critical to unknown, leaving out severities with none.
  def open_severities = Advisory::SEVERITIES.filter_map { |severity| [ severity, open_by_severity[severity] ] if open_by_severity[severity] }

  # Open findings in Fix available or Needs attention (epic decision 17), or nil while any open finding has no bucket
  # yet (the upgrade's background re-triage has not reached the host, #277 item 15): then no count stands for them.
  def to_act_on = open_by_bucket.key?(nil) ? nil : open_by_bucket.values_at("fix", "attention").sum(&:to_i)

  # Whether the host was re-enrolled and its CIS-aligned checks wait for its new machine's reports (HostEvidence).
  def reenrolled? = @reenrolled || false

  # A host is evaluated for vulnerabilities only once matching has run and found it evaluable, and while its inventory
  # names a release in the fleet profile: a host whose release left it is not evaluated from that inventory's commit on,
  # as its summary counts it (host_compliance_counts v06; UB-DASH, review of #437), not from its next match.
  def vulnerabilities_evaluated? = vulnerability_evaluation.present? && !vulnerability_evaluation.not_evaluated? && !off_profile?

  # Whether the host's inventory names a release outside the fleet profile (ADR 0036 decision 3), even while a
  # re-enrollment is pending: its findings are then the ones kept from its last evaluation.
  def off_profile? = @inventory_distribution == Ecosystems::DISTRIBUTION_OTHER

  # "Ubuntu 26.10 is not in the fleet profile (Debian 13 and Ubuntu 26.04 LTS on x86_64), so no advisory data is matched
  # for it." for a host off_profile? (approved mockup ubuntu/states.html#off-profile), else nil. Never while the host waits
  # for its new machine's reports (#430): the release is then the previous machine's, or not matched yet.
  def off_profile_reason
    return nil if !off_profile? || waiting_for_new_machine?

    "#{FleetDistributions.release_name(*@inventory_os)} is not in the fleet profile (#{FleetDistributions.profile_words}), so no advisory data is matched for it."
  end

  # Whether its vulnerabilities wait for its new machine's reports, as its evaluation says; a host never matched has none,
  # and goes by what its checks wait for.
  def waiting_for_new_machine? = vulnerability_evaluation ? vulnerability_evaluation.reason == HostEvidence::REASON : reenrolled?

  # When the findings of a host not evaluated now were last checked, and as which profile (#447): [time, profile], or nil
  # while it is evaluated and when that time is not stored. From the row already loaded: no query.
  def kept_from = (vulnerability_evaluation&.kept_from unless vulnerabilities_evaluated?)&.then { |from| from if from.first }

  # Why the host is not evaluated, for its tiles: the off-profile reason, else its last matching run's, else nil.
  def not_evaluated_reason = off_profile_reason || vulnerability_evaluation&.detail || (HostEvidence::DETAIL if waiting_for_new_machine?)

  # Whether the host's latest package set is not the one its last evaluation matched (review of #352, S1): a new report
  # waits for its match job, so the summary still counts the old set. From the two rows already loaded: no query.
  def report_pending? = vulnerabilities_evaluated? && package_set&.package_set_id != vulnerability_evaluation.package_set_id

  # Whether the host's latest config report is not evaluated in full yet, so some of its CIS-aligned results are from an
  # earlier one (#529).
  def config_report_pending? = !@pending_config_snapshot_id.nil?

  # When a report changed the host's running kernel or listener evidence and queued its re-triage, which has not run
  # since (#364, the evaluation row's marker; no query), or nil. Kernel and listener re-triages only.
  def retriage_requested_at = vulnerability_evaluation&.retriage_requested_at

  # Why it is not known whether the host needs a reboot, in its agent's words (#503), or nil. nil too when a reboot is
  # work already (a newer kernel is installed): then it is known.
  def reboot_unknown_reason = (@reboot_unknown_reason unless scores&.work_reboot)

  # Whether any report has arrived.
  def any_received? = received.values.any?

  # Each report type's state against its interval (ReportSchedule): :on_schedule, :overdue, :missing, or :awaited.
  def report_state(type)
    ReportSchedule.state(received_at: received[type], interval: intervals.fetch(type), first_seen_at: @first_seen_at, now:)
  end

  # Whether the host's Ubuntu Pro evidence gives it another profile than its findings were matched on: its contract has just
  # lapsed or its services changed, and ProProfileMoveJob has not moved it yet. From the rows loaded already.
  def pro_moving?
    profile = vulnerability_evaluation&.ecosystem
    !profile.nil? && !baseline.nil? && baseline.pro_profile(Ecosystems.primary(profile)) != profile
  end

  # How many of pro_fix_count need one of these ESM services (Ecosystems::POCKETS), from the verdicts of the set and profile
  # the findings were matched on; nil when the host is not evaluated, or its findings are still another profile's
  # (pro_moving?), which says nothing of what waits. A query only on a host that has such findings.
  def pro_fixes_of(services)
    return nil if !vulnerabilities_evaluated? || pro_moving?
    return 0 if pro_fix_count.zero?

    chunks = PackageStore.chunk_ids_of(vulnerability_evaluation.package_set_id)
    VulnerabilityFinding.active.where(host_id: vulnerability_evaluation.host_id, pro_fix: true, bucket: VulnerabilityTriage::BUCKETS.fetch("attention"))
                        .where("EXISTS (SELECT 1 FROM chunk_matches m WHERE m.package_chunk_id IN (:chunks) AND m.ecosystem = :ecosystem AND m.advisory_id = vulnerability_findings.advisory_id " \
                               "AND m.package = vulnerability_findings.package AND m.architecture = vulnerability_findings.architecture AND m.pro_pocket IN (:services))",
                               chunks: chunks.presence || [ nil ], ecosystem: vulnerability_evaluation.ecosystem, services:).count
  end

  # The report types in a state, in the order of REPORT_TYPES.
  def report_types(state) = REPORT_TYPES.select { |type| report_state(type) == state }

  private

  # The host compared with its baseline (UB-DEVIATIONS #388), from the rows loaded above, or nil while its operating system
  # is not known. A config report from before the host's newest credential is the previous machine's. waiting: so is the
  # inventory, or the host is pending (HostDistribution's rule), and nothing is known of the current machine.
  def baseline_of(facts, dated_at:, waiting:, kernel_not_matched:)
    id, version_id = @inventory_os
    return nil if id.nil?

    BaselineEvaluation.new(os: { "id" => id, "version_id" => version_id }, facts:, dated_at:, now:, waiting:,
                           kernel_not_matched:, kernel_release: vulnerability_evaluation&.kernel_release)
  end

  # The host's exposure and work from its summary row (VulnerabilityExposure::Scores; nil before the row exists), the
  # work events of the last HostVulnerabilityWork::WINDOW for the tile's progress, and the badge settings: three
  # queries.
  def load_scores(host_id)
    row = HostComplianceSummary.find_by(host_id:)
    # The host's Needs attention findings whose only fix is in Ubuntu Pro it cannot install (UB-TRIAGE-RULES #386).
    @pro_fix_count = row&.pro_fix_count.to_i
    @scores = row && VulnerabilityExposure::Scores.from(row, packages_received_at: received["packages"])
    @work_done, cleared = VulnerabilityWorkEvent.where(host_id:, occurred_at: (now - HostVulnerabilityWork::WINDOW)..now)
                                                .pick(Arel.sql("count(*)"), Arel.sql("COALESCE(sum(findings_cleared), 0)"))
    @work_cleared = cleared.to_i
    @badges = Setting.vulnerability_badges
  end
end
