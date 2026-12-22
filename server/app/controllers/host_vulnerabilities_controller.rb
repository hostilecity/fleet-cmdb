# A host's Vulnerabilities tab and the findings for one package (P2-D04, FR-2.4, FR-2.5; approved mockups
# host-vulns.html, host-vuln-package.html, states-packages-vulns.html). Read-only.
#
# - Findings grouped by binary package (owner decision Q16), one row per package with its advisories collapsed under
#   it (owner request): the row shows how many advisories it has, the worst
#   severity, how many have a fix available (open list) or how they resolved (resolved list), and their states;
#   HostFindingGroups ranks and pages them (see there). The severity filter matches single advisories. Filterable by state (open and reopened by default, resolved, all),
#   severity, and text (package, source package, or advisory id); a text search opens the groups it finds.
# - A host that is not evaluated says so and why (HostVulnerabilityEvaluation, or HostContext before matching has
#   run), never an empty list; findings kept from an earlier evaluation say they may be out of date. Packages the
#   matcher could not check are listed. Advisory data freshness (Advisories::Freshness, P2-S13) is shown.
# - package: the findings for one package name on the host, with when each was first seen, resolved, and reopened, its
#   bucket and reason, in keyset pages (HostPackageFindings, #283); the tab's "N more" link opens it with the tab's filters.
#   Its decision tags are the tab's (VT-OVERRIDES #261).
# - Triage (VT-HOST-TAB #260, FR-2.6; approved mockup vuln-triage/host-vulns.html): the open list is drawn by
#   bucket (HostTriageSections): a strip of the four bucket counts, which always add up to the open count (counted in
#   the state counts' one grouped query, so over the whole open list whatever the filters), work remaining and 30-day
#   progress in work items (HostVulnerabilityWork), and one section per bucket. A signal filter (?signal= kev, epss,
#   network, listening: #280) combines with the others; ?bucket= keeps one section and ?rule= opens one Low risk or Ignorable rule's
#   package rows. Open findings with no bucket yet (a host the upgrade's background re-triage has not reached) are
#   "not triaged yet", never 0 in every bucket. The bucket strip replaces VT-FIXABLE's fix chips (#256), whose
#   "Fix available" meant a different thing than the bucket.
# - Debian's triage (P2-D08, ADR 0022; owner decisions T1 to T8 on #134): FindingTriage for the page's findings, in
#   a fixed number of queries. The tab shows it under the advisory on open and reopened rows, with the "Debian: no
#   security update planned" chip (debian=no_dsa, open and reopened findings, counted within that state) and a
#   notice when the host release's triage is stale; the package page shows it on every row. It never changes a
#   finding's state, severity, the filters, or any count.
class HostVulnerabilitiesController < ApplicationController
  include HostTab

  STATES = %w[open resolved all].freeze
  # The signal filter (VT-HOST-TAB #260): known exploited (the finding's stored KEV flag), EPSS in the high band (any
  # CVE of the advisory), network with no login and no user action (the advisory's CVSS vector), and listening on the
  # network (#280: the finding's package is one a process holding a socket on the network loads, by the host's current
  # library scan, the evidence rule N5 and the "Listening: network" signal read; listening_filter).
  SIGNALS = %w[kev epss network listening].freeze
  # The advisory's CVE ids, as VulnerabilityTriage::Base reads them (AdvisoryCves, UB-CVE-IDS).
  EPSS_HIGH_SQL = <<~SQL.squish.freeze
    EXISTS (SELECT 1 FROM epss_scores e WHERE e.band = 'high'
            AND e.cve_id = ANY (#{AdvisoryCves::ADVISORIES_SQL}))
  SQL
  QUERY_MAX = 100
  UBUNTU_CHIP = "deferred_or_ignored".freeze
  PRO_FIX = "only".freeze
  # The findings the Pro-only fix line counts (host_compliance_counts' pro_fix_count): flagged and in Needs attention, so
  # the filter lists exactly them whatever other bucket a host rule moved a flagged finding to (review of #467).
  PRO_FIX_WHERE = { pro_fix: true, bucket: VulnerabilityTriage::BUCKETS.fetch("attention") }.freeze

  reads_from_replica only: %i[show package] # a caught-up replica when one is configured (#198)
  before_action :load_host_tab

  def show
    load_evaluation
    # Counted on the findings alone, in one query: the details' joins add no rows (#254). Grouped by the triage bucket
    # too (VT-HOST-TAB #260), so the four buckets add up to the open count in the same snapshot; a NULL bucket on an
    # open finding is one the upgrade's background re-triage has not reached yet (#277 item 15).
    by_state = VulnerabilityFinding.where(host_id: @host.id).group(:state, :bucket).count
    count = ->(states) { by_state.sum { |(state, _), n| states.include?(state) ? n : 0 } }
    @state_counts = { "open" => count.(%w[open reopened]), "resolved" => count.(%w[resolved]) }
    @state_counts["all"] = @state_counts.values.sum
    @bucket_counts = (VulnerabilityTriage::BUCKETS.keys + [ "untriaged" ]).index_with(0)
    by_state.each { |(state, bucket), n| @bucket_counts[VulnerabilityTriage.bucket_for(bucket) || "untriaged"] += n unless state == "resolved" }
    @state = STATES.include?(params[:state]) ? params[:state] : "open"
    @severity = Advisory::SEVERITIES.include?(params[:severity]) ? params[:severity] : nil
    @query = params[:q].to_s.strip.first(QUERY_MAX)
    @signal = SIGNALS.include?(params[:signal]) && @state != "resolved" ? params[:signal] : nil
    @bucket = HostTriageSections::BUCKETS.include?(params[:bucket]) && @state != "resolved" ? params[:bucket] : nil
    @rule = HostTriageSections.rule_param(params[:rule]) if @state != "resolved"
    # The chip narrows the open and reopened list, the rows that show Debian's triage (T3, T5).
    @debian = params[:debian] == "no_dsa" && @state == "open" ? "no_dsa" : nil
    # Ubuntu's chip, on Ubuntu hosts only (UB-TRIAGE-SOURCE; approved mockup ubuntu/app-vulns.html): deferred or ignored.
    @ubuntu_chip = params[:triage] == UBUNTU_CHIP && @state == "open" ? UBUNTU_CHIP : nil
    # The Pro-only fix line's "Show them" (UB-TRIAGE-RULES #386; approved mockup ubuntu/app-vulns.html#pro_fix_count): the
    # open findings whose only fix is in Ubuntu Pro this host cannot install (the finding's pro_fix flag).
    @pro_fix = params[:pro_fix] == PRO_FIX && @state == "open" ? PRO_FIX : nil
    # VT-FIXABLE's ?fix=available is gone (#301): the bucket strip is the tab's only "Fix available", and an old link's
    # parameter is ignored like any other unknown one.
    load_triage_context
    load_listening
    scope = filtered(host_findings)
    unless @state == "resolved"
      # The chip counts every open and reopened finding Debian plans no security update for, whatever the severity and
      # text filters (T3), in one SQL count (review of #253, S6), over the host's details (its source, #302).
      if @state == "open"
        @no_dsa_count = FindingTriage.no_dsa(VulnerabilityFinding.with_host_details(@host.id).active.joins(:advisory), release: @triage_release, status: @triage_status).count
        @ubuntu_chip_count = ubuntu_chip(VulnerabilityFinding.with_host_details(@host.id).active.joins(:advisory)).count
      end
      scope = FindingTriage.no_dsa(scope, release: @triage_release, status: @triage_status) if @debian
      scope = ubuntu_chip(scope) if @ubuntu_chip
      scope = scope.where(PRO_FIX_WHERE) if @pro_fix
      scope = with_signal(scope) if @signal
      cursors = HostTriageSections::CURSORS.to_h { |section| [ section, [ params[:"#{section}_after"], params[:"#{section}_before"] ] ] }
      # With no open finding triaged yet, only the not-triaged section is drawn: no bucket reads 0 for them (#277 item 15).
      untriaged_only = @bucket_counts["untriaged"].positive? && @bucket_counts["untriaged"] == @state_counts["open"]
      # The host's decisions (VT-OVERRIDES #261): the decision column, O1's reasons, and the decisions due. One query.
      @decisions = HostDecisions.new(@host.id)
      @sections = HostTriageSections.new(scope.where(state: %w[open reopened]), host_id: @host.id, bucket: untriaged_only ? "untriaged" : @bucket, rule: @rule, cursors:,
                                                                                untriaged: @bucket_counts["untriaged"], decisions: @decisions, ecosystem: @words_profile)
      @work = HostVulnerabilityWork.new(@host.id, decisions: @decisions)
      @listeners = @listening ? @listening.coverage : VulnerabilityTriage::HostFacts.listener_coverage(@host.id)
      # Why the host has its points (VT-SCORES #262), for a scored host only: a host not evaluated, or not triaged
      # yet, has no points to explain.
      @exposure = HostExposure.new(@host.id) if @summary.scores&.scored?
    end
    @resolved_groups = (groups(scope.where(state: "resolved"), :resolved) unless @state == "open")
    # Debian's triage for the open and reopened rows drawn on the page (T5); none on the resolved list, nor for a Fix
    # available row's witnesses, which are not drawn (review of #321, N3).
    @triage = @sections && FindingTriage.load(@sections.drawn)
    @advisory_count = AdvisoryPackage.where(ecosystem: Ecosystems.primary(@evaluation.ecosystem)).distinct.count(:advisory_id) if @summary.vulnerabilities_evaluated?
    load_pro_state
    # Backports are matched against the release they are built from too (#274): the tab says which, and where that
    # release's data names nothing for one.
    @backports = HostBackports.new(@evaluation.ecosystem, @package_set&.package_set_id, host_id: @host.id) if @summary.vulnerabilities_evaluated?
  end

  # One package's findings, paged (#283). With no filter, every finding of the package in every state, as before. The
  # tab's "N more" link carries its filters, each checked against a fixed list (state, severity, signal, debian,
  # section and rule), the package's own architectures (arch), or a pattern (the cursors), and the text search capped as on the tab, so the page lists
  # exactly the findings the link counts, from the one after the last the tab drew. The filters are the tab's own
  # (filtered, with_signal, FindingTriage.no_dsa, HostTriageSections.section_scope).
  def package
    @package = params[:package].to_s
    load_evaluation
    @installed = PackageStore.entries(PackageStore.chunk_ids_of(@package_set&.package_set_id), names: [ @package ])
    # The package's whole counts, whatever the filters: by state, by the stored fix flag, and by architecture (the ones
    # ?arch= may name), in one query, on the plain table (#302).
    by_state = VulnerabilityFinding.where(host_id: @host.id, package: @package).group(:state, Arel.sql(VulnerabilityFinding::FIX_SQL), :architecture).count
    @package_counts = VulnerabilityFinding::STATES.index_with { |state| by_state.sum { |(s, _, _), n| s == state ? n : 0 } }
    @open_fixable = by_state.sum { |(state, fixable, _), n| state != "resolved" && fixable ? n : 0 }
    @architectures = (by_state.keys.map(&:last) + @installed.map(&:architecture)).uniq
    raise ActiveRecord::RecordNotFound, "the host has no such package and no finding for it" if @installed.empty? && by_state.empty?

    load_package_filters
    load_triage_context
    load_listening
    # The host's decisions (VT-OVERRIDES #261), for the same decision tags as the tab's. One query.
    @page = HostPackageFindings.new(package_scope(host_findings.where(package: @package)), host_id: @host.id, after: HostPackageFindings.cursor(params[:after]), before: HostPackageFindings.cursor(params[:before]),
                                                             count: (@package_counts.values.sum if @filters.empty?), decisions: HostDecisions.new(@host.id))
    # Opened from the tab's "N more" row (?from=tab, with its cursor): the page starts after the findings the row drew.
    @from_tab = params[:from] == "tab" && params[:after].present? && @page.notice.nil?
    # How many the row drew: a resolved row's link says state=resolved and drew fewer (#319).
    @tab_drawn = @state == "resolved" ? HostTriageSections::RESOLVED_NESTED_MAX : HostTriageSections::NESTED_MAX
    @findings = @page.findings
    @set = @package_set
    @evaluated = @summary.vulnerabilities_evaluated? # not while the inventory names a release outside the fleet profile
    # The package and advisory pairs the matcher could not compare for this package, and whether the list it keeps was cut
    # short, so that this package may be among the ones it no longer shows (review of #120).
    @unchecked = @evaluated ? @evaluation.not_evaluated.select { |entry| entry["package"] == @package } : []
    @unchecked_cut_short = @evaluated && @evaluation.not_evaluated_count > @evaluation.not_evaluated.size
    @ecosystem = @findings.first&.ecosystem || HostVulnerabilityEvaluation.where(host_id: @host.id).pick(:ecosystem)
    # Every source the package's findings name, not only the page's, in the same query, over the host's details (#302).
    sources = VulnerabilityFinding.with_host_details(@host.id).where(package: @package).select(:source).distinct
    siblings = VulnerabilityFinding.with_host_details(@host.id).where.not(package: @package)
    @siblings = siblings.where(source: @installed.filter_map(&:source)).or(siblings.where(source: sources)).distinct.order(:package).pluck(:package)
    @triage = FindingTriage.load(@findings) # every row on the page, as today's note (T5)
  end

  private

  # The exploitation signals' freshness, read before the host's summary (HostTab): KEV's retriage then never reads
  # older than the counts, so a run that commits between the two statements cannot leave an old count beside "no
  # re-triage" (review of #352, N2).
  def load_host_tab
    @signals = Signals::Freshness.statuses
    super
  end

  # The ESM services of a host evaluated on a Ubuntu Pro profile (UB-PRO #389), from the profile its findings were matched
  # on, and its contract's date, read only then.
  def load_pro_state
    @pro_services = @summary.vulnerabilities_evaluated? ? Ecosystems.pockets(@evaluation.ecosystem) : []
    @pro_contract_expires = ProEvidence.of(@host.id).contract_expires if @pro_services.any?
  end

  # The host's own tracker and release (UB-TRACKERS: Ubuntu's for a Ubuntu host), and its triage freshness, for the
  # freshness line, the stale or "not available" notice, the legend, and the stale reason's date (T8). One query.
  def load_triage_context
    @triage_os = @host.inventory&.stable&.dig("os")
    tracker, @triage_release = DebianTriage::Releases.tracker_release(@triage_os)
    @triage_tracker = tracker || DebianTriage::Trackers.for_os_id(@triage_os.is_a?(Hash) ? @triage_os["id"] : nil)
    @triage_status = @triage_release && DebianTriage::Freshness.statuses.find { |status| status.tracker == tracker && status.release == @triage_release }
    # Debian's chip is shown on Debian hosts only (UB-TRACKERS), and Ubuntu's on Ubuntu hosts only (UB-TRIAGE-SOURCE), so
    # each filter applies on its own hosts only.
    unless @triage_tracker == DebianTriage::TRACKER
      @debian = nil
      @filters&.delete(:debian)
    end
    # Ubuntu's chip is drawn only while the host's triage is current, so its filter applies only then too (review of #460):
    # a bookmark from fresher days never filters to an empty list the page cannot explain.
    return if @triage_tracker == UbuntuTriage::TRACKER && @triage_status && !@triage_status.stale

    @ubuntu_chip = nil
    @filters&.delete(:triage)
  end

  # Ubuntu's chip over a scope of findings with details and advisories, for the host's own pockets (its profile).
  def ubuntu_chip(scope)
    FindingTriage.deferred_or_ignored(scope, release: @triage_release, status: @triage_status, profile: @evaluation&.ecosystem || @context&.ecosystem)
  end

  def load_evaluation
    @evaluation = HostVulnerabilityEvaluation.find_by(host_id: @host.id)
    @context = HostContext.load([ @host.id ]).first unless @evaluation
    statuses = Advisories::Freshness.statuses
    @summary.advisory_statuses = statuses # the tier's "not fully checked" reads them (rule 9), not the counts again
    profile = @evaluation&.ecosystem || @context&.ecosystem
    # Honesty rule 8 (ADR 0036; UB-OSV, now that Ubuntu's feed is always listed): a host's tab shows its own release's
    # advisory freshness, so Ubuntu data never refreshed does not mark a Debian host, nor the reverse; a host with no
    # profile shows every release's.
    own = profile && Advisories::Freshness.for_profile(statuses, profile)
    @freshness = own ? [ own ] : statuses
    # The run badge is withheld while the advisory data for the host's release is stale (VT-M5 rule 2).
    @advisories_stale = Advisories::Freshness.stale_for?(statuses, profile)
    @package_set = HostPackageSet.find_by(host_id: @host.id)
    @words_profile = words_profile
  end

  # The profile the page's words follow (distribution, Pro-only fix line, controls, kernel notes): the evaluation's, or,
  # when it has none (a host that moved to a release outside the fleet profile and was matched again), the one its open
  # findings were matched on, which they keep, so a Ubuntu host's findings never read Debian's words (review of #467).
  # nil when neither tells. The first open finding in the host's unique index, read only then.
  def words_profile
    @evaluation&.ecosystem || VulnerabilityFinding.active.where(host_id: @host.id).order(:advisory_id).limit(1).pick(:last_ecosystem) || @context&.ecosystem
  end

  # The host's findings for the tab and the package page (#302): the plain table, so that counts, groups, and sorts
  # look up no detail and the loaders add the details to the rows they show; with the host's details
  # (VulnerabilityFinding.with_host_details) only when a filter reads one: the text search (the source), Debian's
  # no-DSA chip (the source, ecosystem, and installed version), or Ubuntu's chip (the source and installed version).
  def host_findings
    base = @query.present? || @debian || @ubuntu_chip ? VulnerabilityFinding.with_host_details(@host.id) : VulnerabilityFinding
    base.where(host_id: @host.id)
  end

  def with_signal(scope)
    case @signal
    when "kev" then scope.where(kev: true)
    when "epss" then scope.where(EPSS_HIGH_SQL)
    when "listening" then listening_filter(scope)
    else scope.where(advisories: { cvss_av: "N", cvss_pr: "N", cvss_ui: "N" })
    end
  end

  # The host's listener evidence, for ?signal=listening only (#280): one statement, which also gives the Needs
  # attention section's coverage note (load_listening replaces listener_coverage's read), so the filter and the note
  # read the same row.
  def load_listening
    @listening = VulnerabilityTriage::HostFacts.listener_evidence(@host.id) if @signal == "listening"
  end

  # The findings whose package a process holding a socket on the network loads, as one array parameter whatever the
  # number of packages (the row's own list: at most 50,000 names, which AgentApi::PackageReport enforces as the agent
  # does; inlined into the statement's text when prepared statements are off, the pooler's mode). No read of other
  # findings. When the host's evidence is not known (no in-use report, the scan off, failed, or more than 24 hours
  # old, a kernel before 5.14), no finding is listed, whatever packages a source names with it, and the page says why
  # (listening_unknown), never "none match": the filter never makes a host look as if nothing on it listens.
  def listening_filter(scope)
    return scope.none unless @listening.coverage == :known

    scope.where("vulnerability_findings.package = ANY (?::varchar[])", PG::TextEncoder::Array.new.encode(@listening.network_packages))
  end

  def filtered(findings)
    scope = findings.joins(:advisory).preload(:advisory)
    scope = scope.where(state: @state == "open" ? %w[open reopened] : "resolved") unless @state == "all"
    scope = scope.where(advisories: { severity: @severity }) if @severity
    if @query.present?
      pattern = "%#{VulnerabilityFinding.sanitize_sql_like(@query)}%"
      scope = scope.where("vulnerability_findings.package ILIKE :p OR vulnerability_findings.source ILIKE :p OR advisories.advisory_id ILIKE :p", p: pattern)
    end
    scope
  end

  # The package page's filters (#283), each kept only when it is one of the tab's values. Its state defaults to every
  # state, as the page always listed; @filters are the ones kept, for its links; the tab's link says "open", or
  # "resolved" from a row of its resolved list (#303). The signal applies to every state: the tab's resolved list keeps
  # it under "All", so a resolved row's link carries it. The Debian chip and a section apply to the open and reopened
  # list only. The tab no longer has a fix filter (#301), so the page ignores a ?fix= too.
  def load_package_filters
    @state = STATES.include?(params[:state]) ? params[:state] : "all"
    @severity = Advisory::SEVERITIES.include?(params[:severity]) ? params[:severity] : nil
    @query = params[:q].to_s.strip.first(QUERY_MAX)
    @signal = SIGNALS.include?(params[:signal]) ? params[:signal] : nil
    @debian = params[:debian] == "no_dsa" && @state == "open" ? "no_dsa" : nil
    @ubuntu_chip = params[:triage] == UBUNTU_CHIP && @state == "open" ? UBUNTU_CHIP : nil
    @pro_fix = params[:pro_fix] == PRO_FIX && @state == "open" ? PRO_FIX : nil
    @arch = params[:arch].to_s if @architectures.include?(params[:arch].to_s) # one of the package's own, never echoed otherwise
    @rule = HostTriageSections.rule_param(params[:rule])
    section = params[:section].to_s
    @section = section if @state == "open" && HostTriageSections::PACKAGE_SECTIONS.include?(section) && (section != "rule" || @rule)
    @rule = nil unless @section == "rule"
    @filters = { state: (@state unless @state == "all"), severity: @severity, signal: @signal, q: @query.presence, debian: @debian,
                 triage: @ubuntu_chip, pro_fix: @pro_fix, section: @section, rule: @rule, arch: @arch }.compact
  end

  # The package page's findings: the tab's filters in the tab's order, then the architecture.
  def package_scope(findings)
    scope = filtered(findings)
    scope = FindingTriage.no_dsa(scope, release: @triage_release, status: @triage_status) if @debian
    scope = ubuntu_chip(scope) if @ubuntu_chip
    scope = scope.where(PRO_FIX_WHERE) if @pro_fix
    scope = with_signal(scope) if @signal
    scope = HostTriageSections.section_scope(scope, @section, @rule) if @section
    @arch ? scope.where(architecture: @arch) : scope
  end

  # One section's page of package groups, each with its own cursor (after and before for the open section,
  # resolved_after and resolved_before for the resolved one). The open section ranks the biggest offenders first; the
  # resolved one keeps worst severity, then first seen (review of #253, S3), and draws fewer findings a row (#319).
  def groups(scope, section)
    prefix = section == :resolved ? "resolved_" : ""
    rank = section == :resolved ? :severity : :offenders
    drawn_max = section == :resolved ? HostTriageSections::RESOLVED_NESTED_MAX : HostTriageSections::NESTED_MAX
    HostFindingGroups.new(scope, host_id: @host.id, rank:, after: HostFindingGroups.cursor(params[:"#{prefix}after"], rank), before: HostFindingGroups.cursor(params[:"#{prefix}before"], rank),
                                 drawn_max:)
  end
end
