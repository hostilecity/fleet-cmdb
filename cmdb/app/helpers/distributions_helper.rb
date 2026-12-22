# Each host's distribution as the fleet views show it (UB-DASH #392, ADR 0036 decision 3; approved mockups
# docs/mockups/ubuntu/fleet.html, compliance.html, risk.html, states.html#off-profile, words.html): the fleet profile's
# codename-free name ("Ubuntu 26.04 LTS", a Pro host too), "<release>: not in the fleet profile" for a
# release outside it, and "Not reported" before an inventory names one. Read from the summary's copies
# (FleetCompliance::DISTRIBUTION_COLUMNS), selected with the page's hosts.
module DistributionsHelper
  # Whether a host loaded with the summary's distribution reports a release outside the fleet profile.
  def off_profile?(host) = host.has_attribute?(:distribution) && host.distribution == Ecosystems::DISTRIBUTION_OTHER

  # "Ubuntu 26.10", as the host reports its release.
  def host_release(host) = FleetDistributions.release_name(host.os_id, host.os_version_id)

  # The fleet list's Distribution cell, and the line under a host's name on the Compliance page (line: true): the
  # summary's display name (host_distribution_name, the column the Distribution sort reads), so the text and the sort
  # never disagree.
  def distribution_label(host, line: false)
    css = if off_profile?(host) then "dist off"
    elsif host.distribution.nil? || host.distribution == FleetDistributions::UNSYNCED then line ? "dist unavailable" : "unavailable"
    elsif line then "dist"
    end
    css ? tag.span(host.distribution_name, class: css) : host.distribution_name
  end

  # The Overview's "Distribution" inventory row (O18, approved mockup edge-overview.html): the fleet profile's name and
  # whether the host is in it, from the inventory the page shows. os: the inventory's os hash, with an id.
  def inventory_distribution(os)
    profile = Ecosystems.for_os(os)
    name, where = profile ? [ Ecosystems.distribution_name(profile), "in the fleet profile" ] : [ FleetDistributions.release_name(os["id"], os["version_id"]), "not in the fleet profile" ]
    safe_join([ name, " ", tag.span(where, class: "muted") ])
  end

  # The Compliance page's totals line: "12 of 13 hosts evaluated: 7 Ubuntu 26.04 LTS, …" and, when hosts are
  # not evaluated, "Not evaluated hosts are not counted (1 not in the fleet profile)." (approved mockup compliance.html).
  def cis_counted_words(totals)
    evaluated = totals.distributions.select { |_, _, count| count.positive? }
                      .map { |distribution, _, count| "#{number_with_delimiter(count)} #{distribution_group_name(distribution)}" }
    words = "#{number_with_delimiter(totals.cis_evaluated)} of #{pluralize(number_with_delimiter(totals.hosts), 'host')} evaluated#{": #{evaluated.join(', ')}" if evaluated.any?}."
    return words unless totals.cis_evaluated < totals.hosts

    off = totals.by_distribution.fetch(Ecosystems::DISTRIBUTION_OTHER, [ 0, 0 ]).then { |hosts, count| hosts - count }
    "#{words} Not evaluated hosts are not counted#{" (#{number_with_delimiter(off)} not in the fleet profile)" if off.positive?}."
  end

  # The Compliance page's applied filter: "Showing hosts running Ubuntu 26.04 LTS.", "Showing hosts not in the fleet profile."
  def distribution_applied_words(slug)
    case slug
    when FleetDistributions::NOT_IN_PROFILE then "Showing hosts not in the fleet profile."
    when FleetDistributions::NOT_REPORTED then "Showing hosts whose distribution is not reported."
    else "Showing hosts running #{FleetDistributions.name(slug)}."
    end
  end

  # A group's name in a count ("7 Ubuntu 26.04 LTS", "1 not in the fleet profile", "1 not reported").
  def distribution_group_name(distribution)
    name = FleetDistributions.name_for(distribution)
    Ecosystems.supported.include?(distribution) ? name : name.downcase_first
  end

  # The Risk page's heading counts: "13 active hosts (12 Ubuntu 26.04 LTS, 1 not in the fleet profile)".
  def hosts_by_distribution(totals, groups)
    parts = groups.map { |distribution, group| "#{number_with_delimiter(group.hosts)} #{distribution_group_name(distribution)}" }
    safe_join([ pluralize(number_with_delimiter(totals.hosts), "active host"), (" (#{parts.join(', ')})" if parts.any?) ].compact)
  end

  # The Risk table's Data cell for a row outside the fleet profile's distributions: "Not evaluated" only when none of its
  # hosts is (group.evaluated), and why the row has no data date (review of #437).
  GROUP_REASONS = {
    Ecosystems::DISTRIBUTION_OTHER => "Releases outside the fleet profile. Findings kept from each host's last evaluation, not re-checked",
    nil => "No inventory names the distribution, or it is the previous machine's while a re-enrollment is pending or not yet reported",
    FleetDistributions::UNSYNCED => "Being copied into the summaries after the upgrade; not counted by distribution yet"
  }.freeze
  def distribution_group_reason(distribution, group)
    reason = GROUP_REASONS.fetch(distribution)
    reason = reason.sub("last evaluation", "last evaluation #{kept_group_dates(group.kept)}") if distribution == Ecosystems::DISTRIBUTION_OTHER && group.kept&.first_at
    safe_join([ (tag.span("Not evaluated", class: "not-eval") if group.evaluated.zero?), tag.span(reason, class: "reason-line") ].compact)
  end

  # When a group's kept findings were last checked (#447; approved mockup ubuntu/risk.html): "as Ubuntu 26.04 LTS
  # (2026-11-30)", with the first and last day when its hosts differ, no release when they were evaluated as different
  # ones, and how many hosts have no stored date, so a date never stands for them.
  def kept_group_dates(kept)
    names = [ kept.first_ecosystem, kept.last_ecosystem ].uniq.map { |profile| Ecosystems.distribution_name(profile) }.uniq
    days = [ kept.first_at, kept.last_at ].map { |time| kept_date(time) }.uniq.join(" to ")
    undated = "; no date for #{pluralize(number_with_delimiter(kept.undated), 'host')}" if kept.undated.positive?
    "#{"as #{names.first} " if names.one?}(#{days}#{undated})"
  end

  # Data sources' "Hosts using it" cell: the active hosts on a fleet release, linked to the same set on Compliance (owner
  # decision on #129; no link without a release, ecosystem nil). While the backfill after #392's upgrade has rows left
  # (unsynced), the count is only a floor, so it says "Not known yet" with how many are not counted (review of #437).
  def data_source_hosts(hosts, unsynced, ecosystem)
    words = pluralize(number_with_delimiter(hosts), "host")
    count = ecosystem ? link_to(words, compliance_path(distribution: FleetDistributions.slug_for(ecosystem))) : words
    return count if unsynced.zero?

    safe_join([ tag.span(FleetDistributions::UNSYNCED_NAME, class: "not-eval"),
                tag.span(safe_join([ "at least ", count, " (#{pluralize(number_with_delimiter(unsynced), 'host')} not counted yet)" ]), class: "state-note") ])
  end

  # The advisory feed each distribution's data comes from, as the Risk page's table names it (approved mockup risk.html):
  # the short source words the mockup draws, keyed by Advisories::Feeds' keys (a spec checks every feed has one; the
  # feeds' own titles, "Debian advisories (OSV)", are the Data sources panels' headings).
  ADVISORY_SOURCES = { "debian" => "OSV, Debian", "ubuntu" => "Canonical OSV" }.freeze

  # Whether this server refreshes a profile's advisory data on a schedule: its feed's URL is set (UB-OSV, per feed).
  def advisory_refresh_on?(profile) = Advisories::Feeds.for(Ecosystems.feed(profile)).configured?

  # The Risk page's "Data" cell for a distribution of the fleet profile (honesty rule 8: its own sources only): its
  # advisory data's date, and its own triage's under it. advisory: its Advisories::Freshness status, or nil when none is
  # listed; tracker: its DebianTriage::Freshness status, or nil when it has no tracker release.
  def distribution_data_cell(profile, advisory, tracker)
    source = " (#{ADVISORY_SOURCES.fetch(Ecosystems.feed(profile))})"
    words = if advisory.nil? || advisory.never? then "Advisories: not imported yet"
    elsif advisory.stale then "Advisories out of date since #{utc(advisory.updated_at)}#{source}"
    else "Advisories #{seen_ago(advisory.updated_at)}#{source}"
    end
    # Why the data is not refreshed, beside its date (review of #437), as the triage line says "turned off".
    words = "#{words}; feed turned off on this server" unless advisory_refresh_on?(profile)
    safe_join([ words, (tag.span("Triage: #{distribution_triage_words(tracker)}", class: "state-note") if tracker) ].compact)
  end

  def distribution_triage_words(tracker)
    words = DebianTriage::Trackers.words(tracker.tracker)
    return "#{words[:name]}'s triage is not available on this server" if triage_not_available?(tracker)

    when_words = if DebianTriage::Trackers.url(tracker.tracker).nil? && tracker.stale then "turned off on this server"
    elsif tracker.never? then "not imported yet"
    elsif tracker.stale then "out of date since #{utc(tracker.updated_at)}"
    else seen_ago(tracker.updated_at)
    end
    "#{words[:data]} for #{tracker.release}, #{when_words}"
  end

  # The Risk page's tier qualifiers per tracker (UB-TRACKERS' words, "(release)" after each), with a stale tracker's
  # hosts named by their distribution where the tracker has words of its own for it ("; Ubuntu 26.04 LTS hosts are scored
  # with the last imported data", the words table's "Risk tier qualifier"; Debian's keep theirs). pairs: [[profile,
  # tracker status]].
  def tracker_tier_qualifiers(pairs)
    pairs.flat_map do |profile, status|
      VulnerabilityExposure.qualifiers(signals: [], tracker: status).map do |qualifier|
        scored = status.stale && !status.never? && DebianTriage::Trackers.words(status.tracker)[:stale]
        "#{qualifier} (#{status.release})#{"; #{Ecosystems.distribution_name(profile)} hosts are scored with the last imported data" if scored}"
      end
    end
  end

  # The Risk page's qualifier for hosts on a kernel this server does not know (UB-DEVIATIONS #388, approved mockup
  # ubuntu/risk.html): "kernel findings may be incomplete on 1 Ubuntu 26.04 LTS host (kernel not recognised)".
  def kernel_tier_qualifiers(totals)
    totals.filter_map do |distribution, total|
      next unless total.kernel_unknown.positive?

      "#{VulnerabilityExposure::KERNEL_QUALIFIER} on #{number_with_delimiter(total.kernel_unknown)} #{distribution_group_name(distribution)} #{'host'.pluralize(total.kernel_unknown)} (kernel not recognised)"
    end
  end
end
