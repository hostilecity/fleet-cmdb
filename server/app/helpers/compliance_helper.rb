# Display helpers for the fleet compliance view (CIS-aligned checks only since #335) and the fleet list's compliance panel and columns (P2-D05, approved mockups
# compliance.html and fleet.html). Three things look different on purpose: a grey 0 is a severity with nothing open on a
# host that has something open, "None open" is an evaluated host with nothing open, and "Not evaluated" with its reason is
# a host the server could not judge. The product says "CIS-aligned" and "passes N of M checks", never "compliant" (ADR 0010).
module ComplianceHelper
  # Why a host's vulnerabilities are not evaluated, in a short line (the host's Vulnerabilities tab says it in full).
  VULN_REASONS = {
    "reenrolled" => "Re-enrolled, and its new machine has not reported yet",
    "no_inventory" => "No inventory yet, so the distribution is not known",
    "unmapped_distribution" => "Its distribution is not in the fleet profile",
    "no_package_report" => "No package report yet",
    "unsupported_package_manager" => "Its package manager is not supported",
    "unreadable_packages" => "Its package database could not be read",
    "no_advisory_data" => "No advisory data imported for %s"
  }.freeze

  def vuln_reason_line(row)
    return "Not matched against advisories yet" unless (line = VULN_REASONS[row.vuln_reason])

    format(line, Ecosystems.primary(row.vuln_ecosystem) || row.vuln_ecosystem) # never a +pro key (UB-PRO)
  end

  # long: the Compliance page's cell, which says in full why a host outside the fleet profile has no result (UB-DASH;
  # approved mockup ubuntu/compliance.html).
  def cis_reason_line(row, rules_defined, long: false)
    return "No rules are defined" unless rules_defined
    return VULN_REASONS.fetch(HostEvidence::REASON) if row.reenrolled
    return "No config report yet" unless row.config_report?
    return "No rule applies to #{host_release(row.host)}#{': it is not in the fleet profile. This is not zero failures.' if long}" if off_profile?(row.host)

    "No check has a pass or fail result yet"
  end

  # "Not evaluated" and its reason, in one cell spanning the columns it stands for.
  def not_evaluated_cell(reason, colspan)
    tag.td(safe_join([ tag.span("Not evaluated", class: "not-eval"), tag.span(reason, class: "reason-line") ]), colspan:)
  end

  # pending: the latest config report is not evaluated yet, so what is open now is not known (#529).
  def none_open_cell(colspan, pending: false) = tag.td(pending ? tag.span("None open when last evaluated", class: "state-note") : tag.span("None open", class: "none-open"), colspan:)

  # One severity's count: grey when zero, bold when critical or high and not zero.
  def sevcount_cell(count, severity)
    tag.td(count, class: [ "sevcount", ("zero" if count.zero?), ("hot" if count.positive? && severity.in?(%w[critical high])) ])
  end

  # Beside results that are from an earlier config report than the host's latest (#529; the operator API's
  # config_report_pending). The host's tab says it in full.
  CONFIG_REPORT_PENDING = "Latest config report not evaluated yet".freeze
  def config_report_pending_line = tag.span(CONFIG_REPORT_PENDING, class: "reason-line")

  # "2 hosts' latest config reports are not evaluated yet, so their earlier results are counted.", or nil with none. From
  # FleetCompliance's totals. When more hosts may wait than were looked at (FleetCompliance::PENDING_LIMIT): "At least 2",
  # or "Some hosts' ... may not be" when none of those looked at does, never silence.
  def cis_pending_words(totals)
    count = totals.cis_pending
    return (totals.cis_pending_more ? "Some hosts' latest config reports may not be evaluated yet, so their earlier results are counted." : nil) if count.zero?

    words = count == 1 ? "1 host's latest config report is not evaluated yet, so its earlier results are counted." : "#{number_with_delimiter(count)} hosts' latest config reports are not evaluated yet, so their earlier results are counted."
    totals.cis_pending_more ? "At least #{words}" : words
  end

  # The pass rate with its meter, and "passes 33 of 35 checks", or "passed" and why while its latest config report waits.
  def pass_rate_cell(row)
    tag.td(safe_join([ tag.span(safe_join([ pass_percent(row.pass_rate), share_meter(row.cis_passed, row.cis_counted, "Pass rate") ]), class: "rate"),
                       tag.span("#{row.config_report_pending? ? 'passed' : 'passes'} #{row.cis_passed} of #{row.cis_counted} checks", class: "rate-detail"),
                       (config_report_pending_line if row.config_report_pending?) ].compact))
  end

  # "Config 5 hours ago" and "No package report yet" on two lines, worded as on the host reports tile, or "Never" when
  # neither has arrived.
  def last_reports(row)
    return "Never" unless row.config_received_at || row.packages_received_at

    safe_join([ report_age("config", row.config_received_at), report_age("packages", row.packages_received_at) ], tag.br)
  end

  # "1 critical, 3 high" for the fleet list's summary panel.
  def critical_and_high(counts) = "#{counts['critical']} critical, #{counts['high']} high"

  # The worst severity with something open, when it is critical or high: "1 critical", "2 high", or nil.
  def worst_severe(counts)
    severity = %w[critical high].find { |s| counts[s].positive? }
    "#{counts[severity]} #{severity}" if severity
  end

  # The fleet list's CIS pass rate cell (owner decision Q8): a link to the host's results.
  def fleet_cis_cell(host, row, rules_defined)
    return tag.span("Not tracked", class: "muted") unless row
    unless row.cis_evaluated?
      # A host outside the fleet profile says why in words (UB-DASH, approved mockup ubuntu/fleet.html), and so does one
      # being rebuilt (#430: never hidden); the others as before.
      return safe_join([ tag.span("Not evaluated", class: "not-eval"), tag.span(cis_reason_line(row, rules_defined), class: "reason-line") ]) if rules_defined && (row.reenrolled || (off_profile?(row.host) && row.config_report?))

      return tag.span(safe_join([ "Not evaluated", tag.span(": #{cis_reason_line(row, rules_defined).downcase_first}", class: "visually-hidden") ]), class: "not-eval")
    end

    pending = row.config_report_pending?
    none = pending ? "None failing when last evaluated" : tag.span("None failing", class: "none-open")
    detail = row.cis_failed.zero? ? none : [ "#{row.cis_failed} failing#{' when last evaluated' if pending}", worst_severe(row.cis) ].compact.join(", ")
    safe_join([ link_to(pass_percent(row.pass_rate), config_host_path(host, anchor: "results")), tag.span(detail, class: "rate-detail"), (config_report_pending_line if pending) ].compact)
  end

  # The fleet list panel's line of bucket totals (VT-SCORES #262, VT-D06; on the Compliance page until #335):
  # "412 fix available (61 work items) · 47 need attention · 11,280 low risk · 23,173 ignorable", each count a link
  # (with the hosts whose reboot state is not known: fleet_work_words; link: bucket => path, the fleet list's filter), the current filter marked. Findings, so they add up to the open count.
  BUCKET_WORDS = { "fix" => "fix available", "attention" => "need attention", "low_risk" => "low risk", "ignorable" => "ignorable" }.freeze
  def bucket_totals_line(totals, link, current: nil)
    parts = FleetCompliance::BUCKETS.keys.map do |bucket|
      words = "#{number_with_delimiter(totals.buckets[bucket])} #{BUCKET_WORDS.fetch(bucket)}"
      words = "#{totals.buckets[bucket] == 1 ? '1 needs' : "#{number_with_delimiter(totals.buckets[bucket])} need"} attention" if bucket == "attention"
      item = link_to(words, link.call(bucket), "aria-current": (current == bucket ? "true" : nil))
      bucket == "fix" ? safe_join([ item, " (#{fleet_work_words(totals, "#{totals.hosts_scored} scored #{'host'.pluralize(totals.hosts_scored)}")})" ]) : item
    end
    # Which hosts each number covers (review of #305, S6): the findings are every active host's open ones, kept findings
    # of hosts not evaluated now included, as the severity counts above; the work items only scored hosts'.
    safe_join([ safe_join(parts, " · "), ": open findings of the #{pluralize(totals.hosts, 'active host')}, #{totals.vulns_evaluated} evaluated now." ])
  end
end
