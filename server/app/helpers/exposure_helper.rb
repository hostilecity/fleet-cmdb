# The exposure tier, points, work items, and run badge as the fleet list, the host summary tiles, and the host tab show
# them (VT-SCORES #262, VT-D06; mockups fleet.html, tiles.html, states.html), with the honesty rules of the epic's VT-M5:
#
# - A host that is not evaluated, or not triaged yet, shows that in words, never a tier, 0 points, or "Nothing to
#   install". So does a host whose package report is older than the badge setting when its count is 0 ("Not known"):
#   a stale host never shows 0 points or "Nothing to install"; a count above 0 is shown with its date.
# - A stale or never-imported KEV, EPSS, or host's own triage source (UB-TRACKERS) qualifies the tier ("not checked against KEV or
#   EPSS"); the tier is never shown as a plain lower one (B1).
# - A run badge is withheld, saying why, when the host is stale or the advisory data is; its words are exactly its
#   claim ("No fixable critical for 12 days", "12-day run · 1 fixable critical, 4 days left").
# - Words and shapes (the tier's bars, the badge's mark), never colour alone.
module ExposureHelper
  # The fleet list's caption, naming its sort.
  def fleet_caption(fleet)
    return "Hosts, highest exposure first: by tier, then points" if fleet.sort == "exposure"
    return "Hosts, most work first" if fleet.sort == "work"

    "Hosts, #{{ 'last_seen' => 'last seen', 'cis' => 'CIS pass rate', 'vulns' => 'open vulnerabilities' }.fetch(fleet.sort, fleet.sort)} #{fleet.aria_sort(fleet.sort)}"
  end

  def tier_label(tier) = tag.span(VulnerabilityExposure.tier_name(tier), class: "tier t#{tier}")

  # "4 upgrades and a reboot", "22 upgrades, a new kernel, a reboot", "a reboot".
  def work_words(scores)
    parts = []
    parts << pluralize(number_with_delimiter(scores.work_upgrades), "upgrade") if scores.work_upgrades.positive?
    parts << "a new kernel" if scores.work_kernel_install
    parts << "a reboot" if scores.work_reboot
    parts.to_sentence(words_connector: ", ", two_words_connector: " and ", last_word_connector: ", ")
  end

  # Where a host's agent could not tell whether it needs a reboot (#503; the words of a task's result, approved by the
  # owner 2026-12-22), or nil when a reboot is among its work items anyway. A count of 0 work items is then "Not known".
  REBOOT_UNKNOWN = "Reboot required: Not known".freeze
  def reboot_unknown_words(scores, unknown) = (REBOOT_UNKNOWN if unknown && !scores.work_reboot)

  # The fleet's work, from totals with work_items and reboot_unknown_hosts (#503): the work items on their hosts, then how
  # many hosts' reboot state is not known (a batch's words, approved by the owner 2026-12-22). With no work item counted, only
  # that: "0 work items" would read as if nothing were left. hosts: "3 scored hosts".
  def fleet_work_words(totals, hosts)
    known = "#{pluralize(number_with_delimiter(totals.work_items), 'work item')} on #{hosts}" if totals.work_items.positive? || totals.reboot_unknown_hosts.zero?
    [ known, reboot_unknown_hosts_words(totals) ].compact.join(" · ")
  end

  # "Not known whether 2 hosts need a reboot", or nil when it is known of every scored host.
  def reboot_unknown_hosts_words(totals)
    count = totals.reboot_unknown_hosts
    "Not known whether #{pluralize(number_with_delimiter(count), 'host')} #{count == 1 ? 'needs' : 'need'} a reboot" if count.positive?
  end

  # "9 findings need attention", "1 finding needs attention", "0 need attention".
  def attention_words(count)
    return "0 need attention" if count.zero?

    "#{pluralize(number_with_delimiter(count), 'finding')} #{count == 1 ? 'needs' : 'need'} attention"
  end

  # "1 finding needs attention, no fix yet" for a host with no work item, or nil with no such finding.
  def attention_unfixed_words(scores) = ("#{attention_words(scores.vuln_attention)}, no fix yet" if scores.vuln_attention.positive?)

  # Whether the host's package report is older than the badge setting (VT-M5 rule 2).
  def scores_stale?(scores, badges, now: Time.current)
    received = scores.packages_received_at
    received.nil? || received < now - badges[:report_max_age]
  end

  # "as of the package report 2 days ago" when the package report is overdue (ReportSchedule), else nil.
  def scores_as_of(scores, package_interval, now: Time.current)
    received = scores.packages_received_at
    return nil unless received && now - received > ReportSchedule::OVERDUE_INTERVALS * package_interval

    "as of the package report #{seen_ago(received)}"
  end

  # The fleet list's Exposure cell: tier, points, how many findings need attention.
  # sources: { signals: [KEV and EPSS statuses], trackers: [DebianTriage::Freshness::Status of every tracker and release],
  # advisories: [Advisories::Freshness statuses] }.
  # distribution: the Risk page's Most exposed ranks add the host's distribution to the points line ("394 points · … ·
  # Ubuntu 26.04 LTS", approved mockup ubuntu/risk.html).
  def fleet_exposure_cell(host, row, sources:, badges:, package_interval:, distribution: false)
    return tag.span("Not tracked", class: "muted") unless row
    # A host being rebuilt says so to everyone (#430: never hidden), before its distribution: that is the previous machine's.
    return safe_join([ tag.span("Not evaluated", class: "not-eval"), tag.span(vuln_reason_line(row), class: "reason-line") ]) if !row.vulns_evaluated? && row.vuln_reason == HostEvidence::REASON
    return off_profile_exposure(host, row) if !row.vulns_evaluated? && off_profile?(host)
    return tag.span(safe_join([ "Not evaluated", tag.span(": #{vuln_reason_line(row).downcase_first}", class: "visually-hidden") ]), class: "not-eval") unless row.vulns_evaluated?

    scores = row.scores
    return tag.span("Not triaged yet", class: "not-eval") unless scores.scored?
    return not_known(scores) if scores.exposure_points.zero? && scores_stale?(scores, badges)

    # One short line each, so the column stays narrow enough for the table to fit at 1,280 px.
    lines = [ [ pluralize(number_with_delimiter(scores.exposure_points), "point"), attention_words(scores.vuln_attention), (host.distribution_name if distribution && Ecosystems.supported.include?(host.distribution)) ].compact.join(" · "),
              *row_qualifiers(row, sources), scores_as_of(scores, package_interval) ].compact
    safe_join([ link_to(tier_label(scores.exposure_tier), vulnerabilities_host_path(host, anchor: "score")), *lines.map { |line| tag.span(line, class: "rate-detail") } ])
  end

  # The fleet list's Work cell: work items and what they are, or "Nothing to install" with the run badge.
  # sources: as fleet_exposure_cell's; only the tracker's qualifies work (F2: Debian's fixes before the advisory data's;
  # KEV and EPSS move findings into Needs attention, never into Fix available).
  def fleet_work_cell(host, row, badges:, package_interval:, advisories_stale:, sources:)
    return tag.span("Not tracked", class: "muted") unless row
    return safe_join([ tag.span("Not known", class: "muted"), *[ "not in the", "fleet profile" ].map { |line| tag.span(line, class: "rate-detail") } ]) if !row.vulns_evaluated? && row.vuln_reason != HostEvidence::REASON && off_profile?(host)
    return tag.span("Not known", class: "not-eval") unless row.vulns_evaluated?

    scores = row.scores
    return tag.span("Not counted yet", class: "not-eval") unless scores.scored?
    return not_known(scores) if scores.work_items.zero? && scores_stale?(scores, badges)

    as_of = scores_as_of(scores, package_interval)
    tracker = row_tracker(row, sources)
    qualifier = VulnerabilityExposure.qualifiers(signals: [], tracker:)
    reboot = reboot_unknown_words(scores, row.reboot_unknown)
    if scores.work_items.zero? && reboot
      return safe_join([ tag.span("Not known", class: "not-eval"), *[ reboot, attention_unfixed_words(scores), *qualifier, as_of ].compact.map { |line| tag.span(line, class: "rate-detail") } ])
    end
    if scores.work_items.zero?
      lines = [ attention_unfixed_words(scores), *qualifier, as_of ].compact
      return safe_join([ tag.span("Nothing to install", class: "none-open"), *lines.map { |line| tag.span(line, class: "rate-detail") },
                         run_badge(scores, badges:, advisories_stale:, tracker_stale: tracker&.stale, tracker: tracker&.tracker) ].compact)
    end

    safe_join([ link_to(pluralize(number_with_delimiter(scores.work_items), "work item"), vulnerabilities_host_path(host, anchor: "work")),
                *[ work_words(scores), reboot, *qualifier, as_of ].compact.map { |line| tag.span(line, class: "rate-detail") } ])
  end

  # A host outside the fleet profile (UB-DASH; approved mockups ubuntu/fleet.html and states.html#off-profile): "Not
  # evaluated" with the release and why, never a tier or 0 points (honesty rule 1), and the findings kept from its last
  # evaluation, which are not re-checked (owner decision 16, ADR 0036 section 1), with that evaluation's date (#447), or
  # "its last evaluation" when the server did not store it.
  def off_profile_exposure(host, row)
    kept = row.vulns_open.positive? ? [ "#{pluralize(number_with_delimiter(row.vulns_open), 'finding')} kept", "from #{row.kept_from_at ? kept_date(row.kept_from_at) : 'its last evaluation'},", "not re-checked" ] : []
    safe_join([ tag.span(safe_join([ "Not evaluated", tag.span(": not in the fleet profile", class: "visually-hidden") ]), class: "not-eval"),
                tag.span("#{host_release(host)}: not in the fleet profile", class: "reason-line"), *kept.map { |line| tag.span(line, class: "rate-detail") } ])
  end

  # The day kept findings were last checked, "2026-11-30" (UTC, as every time here; approved mockups ubuntu/fleet.html, #447).
  def kept_date(time) = time.utc.to_date.iso8601

  # The run badge, or why it is withheld (withheld: true to say so; the fleet list leaves it out), or nil when the host
  # has no run.
  # id: the element id (the host tab's "run_badge"; none on the fleet list, which has a badge a row). tracker: the host's
  # tracker, which the tracker_stale reason names (UB-TRACKERS).
  def run_badge(scores, badges:, advisories_stale:, tracker_stale: false, tracker: nil, withheld: false, id: nil, now: Time.current)
    return nil unless scores.scored?

    reason = VulnerabilityExposure.withheld(received: scores.packages_received_at, advisories_stale:, tracker_stale:, now:, max_age: badges[:report_max_age])
    return (run_withheld(reason, scores, id:, tracker:) if withheld) if reason

    run = VulnerabilityExposure.run(scores, now:, grace: badges[:run_grace])
    return nil unless run

    days = run.days(now)
    if run.grace?
      left = (run.left / 1.day).ceil
      tag.span(safe_join([ "#{days}-day run", tag.span("#{pluralize(run.open, 'fixable critical')}, #{pluralize(left, 'day')} left", class: "scope") ], " · "),
               class: "honest grace run-badge", id:)
    else
      tag.span(safe_join([ "No fixable critical", tag.span(days.zero? ? "for less than a day" : "for #{pluralize(days, 'day')}", class: "scope") ], " "),
               class: "honest streak run-badge", id:)
    end
  end

  # tracker_stale names the host's own tracker (withheld_why; UB-TRACKERS: "Ubuntu's triage data is out of date or not
  # imported").
  RUN_WITHHELD = { no_report: "no package report yet", advisories_stale: "the advisory data is out of date" }.freeze

  def withheld_why(words, reason, tracker)
    reason == :tracker_stale ? "#{DebianTriage::Trackers.label(tracker)}'s triage data is out of date or not imported" : words.fetch(reason)
  end

  def run_withheld(reason, scores, id: nil, tracker: nil)
    why = reason == :report_old ? "last package report #{seen_ago(scores.packages_received_at)}" : withheld_why(RUN_WITHHELD, reason, tracker)
    tag.span(safe_join([ "Run withheld", tag.span(why, class: "scope") ], ": "), class: "honest withheld run-badge", id:)
  end

  # The "No known exploited exposure" badge (#300; mockup states.html), on the host tab's Progress beside the run
  # only (owner decision 2026-12-04: not on the tiles or the Risk page): no KEV advisory outside Ignorable, from the
  # summary row. Withheld, saying why (VulnerabilityExposure.kev_withheld), as the run is. nil when the host has a KEV
  # advisory outside Ignorable: there is nothing to withhold, and its tier and tile already say so.
  # evaluated: HostSummary#vulnerabilities_evaluated?; kev: KEV's Signals::Freshness::Status, as the page read it.
  # report_pending: the host's latest package set is not the one it was last evaluated against (HostSummary, no query).
  # retriage_queued: a report changed the host's kernel or listener evidence and its re-triage has not run (#364,
  # HostSummary#retriage_requested_at, no query).
  def kev_badge(scores, evaluated:, kev:, badges:, advisories_stale:, tracker_stale: false, tracker: nil, report_pending: false, retriage_queued: false,
                id: nil, now: Time.current)
    return nil if scores&.scored? && scores.vuln_kev_advisories.positive?

    reason = VulnerabilityExposure.kev_withheld(scores, evaluated:, kev:, advisories_stale:, tracker_stale:, report_pending:, retriage_queued:,
                                                now:, max_age: badges[:report_max_age])
    return tag.span("No known exploited exposure", class: "honest kev-badge", id:) unless reason

    why = case reason
    when :report_old then "last package report #{seen_ago(scores.packages_received_at)}"
    when :kev_stale then "the KEV data was last imported #{seen_ago(kev.updated_at)}"
    else withheld_why(KEV_WITHHELD, reason, tracker)
    end
    tag.span(safe_join([ "Known exploited badge withheld", tag.span(why, class: "scope") ], ": "), class: "honest withheld kev-badge", id:)
  end

  KEV_WITHHELD = RUN_WITHHELD.merge(not_evaluated: "this host is not evaluated now", not_triaged: "this host's open findings are not all triaged yet",
                                    report_pending: "the latest package report is not evaluated yet",
                                    retriage_queued: "this host's findings wait for a re-triage after its kernel or listeners changed",
                                    kev_never: "the KEV data has never been imported",
                                    retriage_pending: "the findings are waiting for a re-triage after a data change",
                                    retriage_failed: "a re-triage failed and waits for a retry on the Data sources page").freeze

  # The note beside the Risk page's known exploited count while a change the findings' KEV flags or buckets depend on
  # waits for its run, the run is unfinished, or it failed (#355, owner decision 2026-12-06): until it reaches every
  # host, the count can read lower than the stored data makes it. kev: KEV's Signals::Freshness::Status as the page read
  # it (Status#retriage, in the statuses statement the page already runs, so the note adds no statement). nil when
  # nothing waits. Not on the tiles or the fleet list (owner decision: a note on every row for most of the day). A failed
  # run is not "in progress": it waits for a retry on the Data sources page (approved by the owner, 2026-12-06).
  RETRIAGE_NOTES = { "pending" => "re-check in progress, may read lower", "failed" => "re-check failed, may read lower until it is retried" }.freeze
  def retriage_note(kev) = RETRIAGE_NOTES[kev&.retriage]

  # The note beside the host tab's tier and points (#355), or nil. Besides KEV's re-triage, the tier and points wait for
  # three more things the page already reads, so the note adds no statement (review of #362, and #364):
  # - an EPSS change waiting for the daily run (EPSS's Status#retriage, S2): rules N2 and I5 move findings between
  #   buckets on it, though no KEV finding's, so the Risk page's known exploited count leaves it out;
  # - the host's latest package report not evaluated yet (report_pending: HostSummary#report_pending?, which reads rows
  #   the summary has loaded; S1): the summary still counts the old set until the match job runs;
  # - the host's own re-triage queued after a report changed its running kernel or listener evidence (#364, owner
  #   decision 2026-12-06: retriage_requested_at, HostSummary#retriage_requested_at, from the evaluation row the summary
  #   has loaded). Its job retries for about six minutes; a marker older than HostVulnerabilityEvaluation::RETRIAGE_EXPECTED
  #   belongs to a job that failed, was dropped, or waits behind a long queue, so the note says how long it has waited
  #   instead of "queued", and where a failed job is listed. Its time is the first re-check still waiting (the stamp keeps
  #   it, owner 2026-12-06), and it is never dropped on age: only the host's transitions clear it.
  # A failed run comes first, since only a retry ends it; then the host's own reasons, the report and then its queued
  # re-triage; then a fleet-wide re-check. signals: both Signals::Freshness::Status, as the page read them before the
  # summary.
  REPORT_PENDING_NOTE = "the latest package report is not evaluated yet, may read lower".freeze
  RETRIAGE_QUEUED_NOTE = "this host's re-check after its kernel or listeners changed is queued, may read lower".freeze
  def score_note(signals, report_pending:, retriage_requested_at: nil, now: Time.current)
    retriage = signals.map(&:retriage)
    return RETRIAGE_NOTES.fetch("failed") if retriage.include?("failed")
    return REPORT_PENDING_NOTE if report_pending
    return retriage_queued_note(retriage_requested_at, now:) if retriage_requested_at

    RETRIAGE_NOTES["pending"] if retriage.include?("pending")
  end

  def retriage_queued_note(requested_at, now:)
    return RETRIAGE_QUEUED_NOTE if requested_at > now - HostVulnerabilityEvaluation::RETRIAGE_EXPECTED

    safe_join([ "this host's re-check after its kernel or listeners changed has been queued for #{distance_of_time_in_words(requested_at, now)}, " \
                "may read lower until it runs (if its job failed, it is listed on ", link_to("Failed jobs", failed_jobs_path), ")" ])
  end

  # The host summary tiles (mockup tiles.html): [big, detail] of Vulnerability exposure for a scored host.
  # qualifiers: VulnerabilityExposure.qualifiers for the host.
  def exposure_tile_parts(scores, qualifiers:, badges:, now: Time.current)
    stale = scores_stale?(scores, badges, now:)
    return [ tag.span("Not known", class: "not-eval"), "Last package report #{seen_ago(scores.packages_received_at)}" ] if stale && scores.exposure_points.zero?

    detail = [ pluralize(number_with_delimiter(scores.exposure_points), "point"),
               ("#{number_with_delimiter(scores.vuln_kev_advisories)} known exploited" if scores.vuln_kev_advisories.positive?),
               attention_words(scores.vuln_attention), *qualifiers,
               ("as of the package report #{seen_ago(scores.packages_received_at)}" if stale) ].compact.join(" · ")
    [ tier_label(scores.exposure_tier), detail ]
  end

  # [big, detail] of Work remaining for a scored host: work items, what they are and the findings they clear, and the
  # progress of the last 30 days (withheld when the package report is old, VT-M5 rule 2).
  # qualifiers: the tracker's (VulnerabilityExposure.qualifiers with no signals), which can leave fixes uncounted.
  # reboot_unknown: HostSummary#reboot_unknown_reason; with no other work, there is no count and no progress to show.
  def work_tile_parts(scores, done:, badges:, qualifiers: [], reboot_unknown: nil, now: Time.current)
    stale = scores_stale?(scores, badges, now:)
    return [ tag.span("Not known", class: "not-eval"), "Last package report #{seen_ago(scores.packages_received_at)}" ] if stale && scores.work_items.zero?

    items = scores.work_items
    reboot = reboot_unknown_words(scores, reboot_unknown)
    return [ tag.span("Not known", class: "not-eval"), [ reboot, attention_unfixed_words(scores), *qualifiers ].compact.join(" · ") ] if items.zero? && reboot

    big = safe_join([ number_with_delimiter(items), " ", tag.small(items == 1 ? "work item" : "work items") ])
    what = if items.zero?
      [ "Nothing to install", attention_unfixed_words(scores), *qualifiers ].compact.join(" · ")
    else
      [ "#{work_words(scores)} · clears #{pluralize(number_with_delimiter(scores.vuln_fix), 'finding')}", *reboot, *qualifiers ].join(" · ")
    end
    progress = if stale then "progress withheld: last package report #{seen_ago(scores.packages_received_at)}"
    elsif (total = done + items).zero? then nil
    # The meter's own text is hidden from assistive technology: the words after it say the same (review of #305, N6).
    else safe_join([ tag.meter("#{done} of #{total}", min: 0, max: total, value: done, "aria-hidden": "true"), " #{done} of #{total} done in 30 days" ])
    end
    [ big, safe_join([ what, progress ].compact, tag.br) ]
  end

  private

  # A fleet row's qualifiers: KEV and EPSS, and its release's tracker data.
  # And "not fully checked" while its release had records refused (ADR 0036 honesty rule 9; sources[:advisories], the
  # page's Advisories::Freshness statuses, read once).
  def row_qualifiers(row, sources)
    refused = Advisories::Freshness.refused_qualifier(Advisories::Freshness.for_profile(Array(sources[:advisories]), row.vuln_ecosystem))
    [ *VulnerabilityExposure.qualifiers(signals: sources[:signals], tracker: row_tracker(row, sources)), refused, (VulnerabilityExposure::KERNEL_QUALIFIER if row.kernel_not_matched) ].compact
  end

  # The triage status of a fleet row's own tracker and release (UB-TRACKERS; never imported when the statuses have none
  # for it), or nil when its profile has no tracker release to read.
  def row_tracker(row, sources) = DebianTriage::Freshness.for_profile(sources[:trackers], row.vuln_ecosystem)

  def not_known(scores)
    safe_join([ tag.span("Not known", class: "not-eval"), tag.span("last package report #{seen_ago(scores.packages_received_at)}", class: "rate-detail") ])
  end
end
