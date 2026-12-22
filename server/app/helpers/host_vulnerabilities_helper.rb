# Display helpers for the Vulnerabilities tab and one package's findings (P2-D04, approved mockups host-vulns.html,
# host-vuln-package.html, states-packages-vulns.html). Advisory text comes from an outside source and package data
# from an agent: both pass through Rails' escaping. A link to the source advisory is drawn only for an http or https
# URL with a host, and always opens with rel="noopener noreferrer".
module HostVulnerabilitiesHelper
  RESOLUTIONS = {
    "fixed" => "Fixed: the installed version is outside the affected ranges", "removed" => "Removed: package no longer installed",
    "withdrawn" => "Withdrawn: the advisory was withdrawn by its source", "not_affected" => "Not affected: the advisory no longer names this package"
  }.freeze
  # What each reason for not evaluating means for the operator, after the server's own sentence (HostContext).
  NEXT_STEPS = {
    "reenrolled" => "It is evaluated as soon as the new machine's agent sends its inventory and package reports.",
    "no_inventory" => "It is evaluated as soon as the agent sends its first inventory and package reports.",
    "unmapped_distribution" => "Adding a distribution needs a new decision; until then its packages are listed but not matched.",
    "no_package_report" => :request_packages,
    "unsupported_package_manager" => "Packages and vulnerabilities cannot be shown for this host.",
    "unreadable_packages" => "Its findings are matched again after the next package report that can be read; request one on the Packages tab.",
    "no_advisory_data" => :failed_jobs
  }.freeze

  def finding_state_lamp(finding)
    case finding.state
    when "resolved" then tag.span("Resolved", class: "lamp online")
    when "reopened" then tag.span("Reopened", class: "lamp fail")
    else tag.span("Open", class: "lamp fail")
    end
  end

  # The advisory id, linked to the source advisory when it has a web address, with its summary.
  def advisory_cell(advisory)
    url = web_url(advisory.reference_url)
    id = url ? link_to(advisory.advisory_id, url, rel: "noopener noreferrer", target: "_blank") : tag.span(advisory.advisory_id, class: "mono")
    safe_join([ id, (tag.span("No link recorded", class: "state-note") unless url), (tag.span(advisory.summary, class: "state-note") if advisory.summary.present?),
                (tag.span("The source gave no severity.", class: "state-note") if advisory.severity == "unknown") ].compact)
  end

  # The URL when it is http or https with a host and no whitespace or control characters; nil otherwise.
  def web_url(url)
    return nil unless url.is_a?(String) && !url.match?(/[[:space:][:cntrl:]]/)

    uri = URI.parse(url)
    url if %w[http https].include?(uri.scheme&.downcase) && uri.host.present?
  rescue URI::InvalidURIError
    nil
  end

  # A kept backport finding's Fixed in cell (#274; reworded for #304, review of #309 S3: true whichever release says
  # it is fixed and whichever has no data).
  KEPT_OPEN = "Kept open: no release's data says it is affected, but a release this backport can be built from has no data for its source".freeze

  # A backport's (#274): a fix only the release it is built from records is shown but is not a fix for this release,
  # unless a backport at or above it is installed (K1, as its reason says), and a kept finding says why it is open.
  # inputs: the finding's triage inputs, when the page has them, to mark a Ubuntu Pro fix (pro_mark).
  def fixed_in(finding, inputs = nil)
    if finding.fixed_version then safe_join([ "Fixed in ", tag.span(finding.fixed_version, class: "mono"), *pro_mark(inputs, finding.fixed_version) ])
    elsif finding.from_fixed_version && finding.bucket_rule == VulnerabilityTriage::RULE_IDS.fetch("K1")
      safe_join([ "Fixed in ", tag.span(finding.from_fixed_version, class: "mono"), ", which is installed (a backport at or above it)" ])
    elsif finding.from_fixed_version
      tag.span(safe_join([ "Fixed in ", tag.span(finding.from_fixed_version, class: "mono"), " in the release this backport is built from; no backport of it known yet" ]),
               class: "unavailable")
    elsif finding.kept then tag.span(KEPT_OPEN, class: "unavailable")
    else tag.span("No fix available", class: "unavailable")
    end
  end

  # " (Pro)" after a fix that comes from an ESM pocket of a host with that service (UB-PRO #389; approved mockup
  # ubuntu/reports-vulns.html, O12), as an array for safe_join: [] for a fix of the standard archive, or with no inputs.
  def pro_mark(inputs, version) = inputs && VulnerabilityTriage.pro_fix_pocket(inputs, version) ? [ " ", tag.span("(Pro)", class: "pro-mark") ] : []

  # The package page's Fixed in cell. A Ubuntu finding with no fix of its own names the Ubuntu Pro one on its own line, so it
  # is seen without counting as the host's (UB-PRO; approved mockup ubuntu/app-vuln-package.html).
  def package_fixed_in(finding, inputs)
    return safe_join([ tag.span(finding.fixed_version, class: "mono"), *pro_mark(inputs, finding.fixed_version) ]) if finding.fixed_version
    return fixed_in(finding) unless inputs&.ubuntu? && VulnerabilityTriage.f2_version(inputs).nil? # F2's reason names a fix

    where = Ecosystems::POCKETS.include?(inputs.pro_pocket) ? "Ubuntu Pro (#{inputs.pro_pocket}): " : "Ubuntu Pro: "
    safe_join([ tag.span("No fix for #{Ecosystems.distribution_name(finding.ecosystem)}", class: "unavailable"),
                (tag.span(safe_join([ where, tag.span(inputs.pro_fixed_version, class: "mono") ]), class: "state-note") if inputs.pro_fixed_version) ].compact)
  end

  # The Pro state line of a host on a Pro profile (UB-PRO; approved mockup ubuntu/reports-vulns.html#pro_state and
  # words.html, "Pro state"): the services its fixes are counted from, and the contract's date when its status file gave one.
  def pro_state_words(services, contract_expires)
    both = (Ecosystems::POCKETS - services).empty?
    [ "Ubuntu Pro: attached, #{both ? services.to_sentence : "#{services.first} only"}.", ("Fixes from both ESM services count as this host's fixes." if both),
      contract_expires ? "Contract expires #{contract_expires.iso8601}." : "Contract expiry is not checked yet." ].compact.join(" ")
  end

  # A package row's fix count (HostFindingGroups::Group): how many of its findings have a known fixed version for the
  # host's release, never "N findings" alone (owner request). Whether that version is in the host's repositories yet
  # is not known to the server.
  def fixable_count(group)
    fixable, total = group.fixable, group.total
    if fixable.zero? then tag.span(total == 1 ? "No fix available" : "No fix for any of #{total}", class: "unavailable")
    elsif fixable == total then total == 1 ? "Fix available" : "Fix for all #{total}"
    else "Fix for #{fixable} of #{total}"
    end
  end

  # Under a versioned kernel package with an open finding that has a fix (VT-FIXABLE #256, the spec's intro): such a
  # package is never upgraded in place. In Debian and Ubuntu each kernel update is a new binary package, which apt-get
  # upgrade and the update task (apply_package_updates, DEC-16: Upgrade-Allow-New=false) never install; apt upgrade
  # does, as a dependency of the flavour metapackage, and apt full-upgrade also may remove packages. It fixes nothing
  # until the host boots it, and the old package keeps its findings until it is removed. Which packages these are is
  # the host's family's applicability table (server/config/triage_applicability.yml; UB-KERNEL #384, review of #394):
  # its kernel images, and its companions (Ubuntu's linux-modules-<release>), worded for a modules package (approved
  # mockup ubuntu/app-vulns.html#fix). Never a flavour metapackage (linux-image-amd64, linux-image-cloud-amd64): once
  # it carries findings (#272), apt upgrade clears them, so "remove this old image" would be wrong advice (review of
  # #272, item 3). The signed images are matched as linux since #270, so they get the note too. nil for any other
  # package, with no fix, or for a host with no profile or a family with no table.
  # A versioned package (the table's kernel.versioned: Ubuntu's linux-tools-<abi>, review of #463) is not kernel code,
  # but is built anew for each kernel, so the same holds: the update task, which installs no new package (DEC-16),
  # never clears it.
  def kernel_fix_note(package, fixable, ecosystem)
    table = fixable.positive? && ecosystem && VulnerabilityTriage::Applicability.for(ecosystem)
    kernel = table && table.image_for(package, table.kernel_source, nil)
    abi = table && !kernel && table.versioned_abi(package, table.kernel_source)
    return tag.span(versioned_words(abi), class: "state-note kernel-fix") if abi
    return nil unless kernel

    if kernel.companion
      release = kernel.release.delete_suffix("-#{kernel.flavour}")
      return tag.span("This modules package belongs to kernel #{release}; its findings clear when that kernel's packages are removed after the reboot.", class: "state-note kernel-fix")
    end

    tag.span(safe_join([ "A kernel fix comes in a new package, which ", tag.code("apt-get upgrade"), " and the update task don't install: install it with ",
                         tag.code("apt upgrade"), " (or ", tag.code("apt full-upgrade"), " where that holds it back; it can also remove packages), reboot into it, ",
                         "then remove this old image (", tag.code("apt autoremove"), "): it keeps its findings until then." ]), class: "state-note kernel-fix")
  end

  # What clears a versioned package's findings (kernel_fix_note), for the package of kernel abi ("7.0.0-22").
  def versioned_words(abi)
    safe_join([ "This package belongs to kernel #{abi}, and each kernel has its own, so no upgrade replaces it: ", tag.code("apt-get upgrade"),
                " and the update task never clear its findings. The fix comes in the new kernel's package (", tag.code("apt full-upgrade"),
                " installs it where its metapackage is installed), then remove this one (", tag.code("apt autoremove"), "): it keeps its findings until then." ])
  end

  # The sentence after Work remaining's package upgrades: what installs them, and which of them no upgrade clears (a
  # versioned package of the host's family's table, review of #463), named, with what does. upgrades: the listed ones.
  def upgrades_install_words(upgrades, ecosystem)
    table = ecosystem && VulnerabilityTriage::Applicability.for(ecosystem)
    versioned = table ? upgrades.flat_map { |u| u.packages.select { |package| table.versioned_abi(package, u.source) } } : []
    upgrade = safe_join([ tag.code("apt upgrade"), " or the update task installs them." ])
    return upgrade if versioned.empty?

    names = safe_join(versioned.map { |package| tag.span(package, class: "mono") }, ", ")
    except = safe_join([ "Not ", names, ": each belongs to one kernel, so no upgrade replaces it, and the update task installs no new package. ",
                         "Install the new kernel's package (", tag.code("apt full-upgrade"), "), then remove the old one (", tag.code("apt autoremove"), ")." ])
    all = upgrades.all? { |u| u.packages.all? { |package| versioned.include?(package) } }
    all ? except : safe_join([ upgrade, " ", except ])
  end

  # ", and on its modules package" after a kernel step's "on the running kernel" when the step's findings are on a
  # companion of the image too (UB-KERNEL #384, approved mockup ubuntu/app-vulns.html: one work item for both), else "".
  def kernel_modules_words(step, ecosystem)
    table = ecosystem && VulnerabilityTriage::Applicability.for(ecosystem)
    companion = table && step.packages.any? { |package| table.image_for(package, table.kernel_source, nil)&.companion }
    companion ? ", and on its modules package" : ""
  end

  # How a resolved package row's findings resolved, in the order RESOLUTIONS lists them: "2 fixed, 1 removed".
  def group_resolutions(group) = group.resolutions.sort_by { |resolution, _| RESOLUTIONS.keys.index(resolution) }.map { |resolution, count| "#{count} #{resolution.tr('_', ' ')}" }.join(", ")

  # "2 high, 18 medium" for a package row, worst first.
  def finding_severity_breakdown(group) = severity_counts(group.counts.select { |_, count| count.positive? })

  # "45 open, 2 reopened" or "3 resolved" for a package row.
  def group_states(group) = group.states.sort_by { |state, _| VulnerabilityFinding::STATES.index(state) }.map { |state, count| "#{count} #{state}" }.join(", ")

  # "2026-11-03 06:12 UTC → —", "... → 2026-11-05 18:30 UTC", or with a resolution and a reopening.
  def finding_dates(finding)
    after = case finding.state
    when "resolved" then utc(finding.resolved_at)
    when "reopened" then tag.span("Resolved #{utc(finding.resolved_at)}, reopened #{utc(finding.reopened_at)}", class: "muted")
    else tag.span("—", class: "muted")
    end
    safe_join([ utc(finding.first_seen_at), " → ", after ])
  end

  # When the finding was first seen, last resolved, and last reopened, oldest first. A finding keeps only its latest
  # resolution and reopening, so earlier rounds are not listed.
  def finding_history(finding)
    events = [ [ finding.first_seen_at, "first seen" ] ]
    events << [ finding.resolved_at, finding.resolution ? "resolved: #{RESOLUTIONS.fetch(finding.resolution).downcase_first}" : "resolved" ] if finding.resolved_at
    events << [ finding.reopened_at, "reopened" ] if finding.reopened_at
    tag.ul(safe_join(events.sort_by(&:first).map { |at, what| tag.li("#{utc(at)} #{what}") }), class: "change-list")
  end

  # The step after a not-evaluated reason, as text or a link.
  def not_evaluated_next_step(host, reason)
    case NEXT_STEPS[reason]
    when :request_packages then safe_join([ link_to("Request a package report", packages_host_path(host, anchor: "request")), " or wait for the next scheduled one." ])
    when :failed_jobs then safe_join([ link_to("Check the failed jobs", failed_jobs_path), ": the first refresh may have failed or not run yet." ])
    else NEXT_STEPS.fetch(reason, "")
    end
  end

  # Triage on the tab (VT-HOST-TAB #260, approved mockup host-vulns.html). Every reason, unit name, and address is
  # plain text that Rails escapes: the listener's unit and sockets are agent data (VulnerabilityTriage::Reasons cleans
  # and cuts them too).
  # Said where a stored rule no longer matches the data as it reads now (review of #281, B1).
  RETRIAGE_PENDING = "Re-triage pending: the data changed since this finding was triaged.".freeze
  # Why rule N5 cannot escalate this host's findings now (HostFacts.listener_coverage, #268's data), said in the Needs
  # attention section so the absence of evidence is never read as "nothing listens". Each ends with the same reassurance:
  # nothing is made less urgent for lack of it (owner decision 2026-11-21).
  # One row per coverage that is not :known (HostApplicability::ListenerSource.coverage, and :unread with no source),
  # with both of its phrasings, so the two never fall out of step (review of #356, N2): note, the Needs attention
  # section's note on why N5 cannot apply; filter, the reason the "Listening on the network" filter (#280) cannot be
  # applied, which ends a sentence.
  LISTENER_COVERAGE = {
    unread: { note: "Listening services are not read yet, so rule N5 (a package a listening process loads stays here) applies to no finding.",
              filter: "this server does not read listening data" },
    not_reported: { note: "This host's agent doesn't report listening data yet (it predates that report, or its last package report carried none), so rule N5 cannot apply here.",
                    filter: "this host's agent doesn't report listening data yet (it predates that report, or its last package report carried none)" },
    scan_off: { note: "The library scan is off on this host, so which packages listening processes load is not known, and rule N5 cannot apply here. It is enabled on the VM itself (library_scan = true in the agent's config).",
                filter: "the library scan is off on this host (library_scan = true in the agent's config turns it on)" },
    scan_failed: { note: "This host's last library scan failed, so which packages listening processes load is not known, and rule N5 cannot apply here until a scan succeeds.",
                   filter: "this host's last library scan failed" },
    kernel_too_old: { note: "This host's kernel can't tell which processes listen: Linux 5.14 or later is needed. So rule N5 cannot apply here.",
                      filter: "this host's kernel can't tell which processes listen (Linux 5.14 or later is needed)" },
    expired: { note: "This host's last library scan is more than 24 hours old, so its listener evidence is no longer used; rule N5 applies again after the next scan.",
               filter: "this host's last library scan is more than 24 hours old" }
  }.freeze
  LISTENER_NOTE_TAIL = "Nothing is made less urgent for lack of it: medium or worse findings reachable over the network without a login stay here by rule N4.".freeze

  # The note for a coverage, or nil when the evidence is current (:known).
  def listeners_note(coverage) = (row = LISTENER_COVERAGE[coverage]) && "#{row[:note]} #{LISTENER_NOTE_TAIL}"

  # Why the "Listening on the network" filter (#280) cannot be applied to this host. It lists no finding then, and the
  # page says so, so an empty list is never read as "nothing listens".
  def listening_unknown_text(coverage)
    "It is not known which packages the processes listening on the network load: #{LISTENER_COVERAGE.fetch(coverage).fetch(:filter)}. " \
      "No findings are listed, but that does not mean no listener loads them."
  end

  # What the filter lists when the host's evidence is current, and its limit: a scan sees only what runs when it runs.
  def listening_filter_text(evidence)
    "Listening on the network: findings in packages that a process listening on the network loads, from the library scan " \
      "received #{seen_ago(evidence.received_at)} (#{utc(evidence.received_at)}). A finding not listed may still be reachable: " \
      "the scan sees only the programs running when it runs, and skips those in a container."
  end

  # Source packages named in Work remaining; the rest are counted.
  UPGRADES_LISTED = 8
  BUCKET_CLASSES = { "fix" => "fix", "attention" => "attn", "low_risk" => "low", "ignorable" => "ign" }.freeze
  BUCKET_IDS = { "fix" => "fix", "attention" => "attn", "low_risk" => "low", "ignorable" => "ign", "untriaged" => "untriaged" }.freeze
  # What the Ignorable rules leave to do (mockup: "What you can do").
  IGNORABLE_NEXT = {
    "I1" => "Reboot into a newer image (see Work remaining). Removing an older one is a tidy-up: it changes no exposure.",
    "I5" => "Nothing. It moves out of here if CISA lists it or EPSS rises."
  }.freeze

  def bucket_name(bucket) = VulnerabilityTriage::BUCKET_NAMES.fetch(bucket)

  # The bucket's word with its shape (never colour alone).
  def bucket_tag(bucket) = tag.span(bucket_name(bucket), class: [ "bk", BUCKET_CLASSES.fetch(bucket) ])

  # The sentence for a finding's rule, with the rule id. It is built from the finding's inputs as they read now
  # (Explain) only while they still give the stored rule. When they no longer do (an input changed and the host's
  # re-triage has not run yet: for N5, listener evidence that expired before TriageListenerExpiryJob reached the
  # host), it reads "When triaged: <the rule's summary> Re-triage pending: ...", in the past, so it never states the
  # old rule's evidence as today's fact (reviews of #281, B1 and N5). On a host that is not evaluated now, whose inputs
  # cannot be read, the rule's summary with its KEV and EPSS qualifiers (VT-M1). pro_counted: the page draws the Pro-only
  # fix line above it (pro_fix_note). companion_note: false leaves out that a modules package takes the image's fix and
  # reboot, on a row that shows it does not (kernel_verdicts).
  def triage_reason(finding, sections, signals, pro_counted: false, companion_note: true)
    rule = VulnerabilityTriage.rule_for(finding.bucket_rule)
    return tag.span("Not triaged yet.", class: "reason") unless rule

    inputs = sections.inputs[finding.id]
    kev, epss = signal_statuses(signals)
    text = if rule == "O1" && inputs && VulnerabilityTriage.classify(inputs).rule == rule && (decision = sections.decisions&.in_force(finding.advisory_id))
      control_reason(decision, inputs)
    elsif inputs && VulnerabilityTriage.classify(inputs).rule == rule
      # "No EPSS score yet" only once EPSS data exists; before, the "none has been imported" qualifier says it.
      details = { kev_dates: sections.kev_dates, epss_scores: (sections.epss_scores unless epss.nil? || epss.never?) }.compact
      inputs = inputs.with(image: inputs.image.with(companion: false)) if !companion_note && inputs.image
      VulnerabilityTriage::Reasons.sentence(rule, inputs, kev:, epss:, details:)
    elsif inputs
      "When triaged: #{VulnerabilityTriage::Reasons.summary(rule, finding_ecosystem(finding))} #{RETRIAGE_PENDING}"
    else
      [ VulnerabilityTriage::Reasons.summary(rule, finding_ecosystem(finding)), *rule_qualifiers(rule, signals) ].join(" ")
    end
    reason = tag.span(safe_join([ text, tag.span(rule, class: "rule-id") ]), class: [ "reason", BUCKET_CLASSES.fetch(VulnerabilityTriage::RULES.fetch(rule)) ])
    if rule == "O1" && decision
      safe_join([ tag.span("Control in place", class: "override-tag"), reason, " ", link_to("Change or end", vulnerability_decision_host_path(finding.host_id, decision)) ])
    elsif VulnerabilityTriage::RULES.fetch(rule) == "low_risk" && (other = sections.decisions&.for(finding.advisory_id))
      safe_join([ reason, decision_note(finding.host_id, other, sections.decisions) ].compact)
    else
      safe_join([ reason, pro_fix_note(finding, inputs, counted: pro_counted) ].compact)
    end
  end

  # ESM services and what they carry, for the Pro-only fix note (approved mockup ubuntu/app-vulns.html#pro_only).
  ESM_CARRIES = { "esm-apps" => "universe's fixes", "esm-infra" => "main's fixes" }.freeze

  # Under a finding the Pro-only fix line counts (pro_fix, in Needs attention): that it is counted above, only where that
  # line is drawn (counted: the tab's open list, not its "All" view or the package page), and which ESM service carries its
  # fix when that is known. nil with neither to say.
  def pro_fix_note(finding, inputs, counted:)
    return unless finding.pro_fix && finding.bucket == VulnerabilityTriage::BUCKETS.fetch("attention")

    pocket = inputs&.pro_pocket
    where = ("Ubuntu's fix is in #{pocket}, the ESM service that carries #{ESM_CARRIES.fetch(pocket)}." if ESM_CARRIES.key?(pocket))
    words = [ ("Pro-only fix: counted above." if counted), where ].compact
    tag.span(words.join(" "), class: "state-note") if words.any?
  end

  # The profile a finding was matched on, for its reason's words: the detail column when the finding was read with its
  # details, else the one stored at its last transition.
  def finding_ecosystem(finding) = finding.attributes["ecosystem"] || finding.attributes["last_ecosystem"]

  # The Pro-only fix line's sentence (approved words table, "Pro-only fix count"): count of the attention Needs attention
  # findings have a fix in Ubuntu Pro the host cannot install. On the standard profile it has no Pro; on a Pro profile
  # (UB-PRO) the fix is in the ESM service it lacks, or, with both, outside the ESM services (A1).
  # Worded from the profile alone: a fix outside the ESM services (A1) on a standard profile would read as "only in
  # Ubuntu Pro" here, but no such fix reaches a host today (UB-SPIKE: only Livepatch notices have one, and they are
  # skipped); each finding's own reason names it correctly.
  def pro_fix_words(count, attention, ecosystem)
    missing = Ecosystems::POCKETS - Ecosystems.pockets(ecosystem)
    where = if missing == Ecosystems::POCKETS then "a security fix only in Ubuntu Pro, which this host does not have"
    elsif missing.any? then "a security fix in #{missing.to_sentence}, which this host does not have enabled"
    else "a security fix only outside the ESM services this fleet allows"
    end
    "#{number_with_delimiter(count)} of the #{number_with_delimiter(attention)} Needs attention findings #{count == 1 ? 'has' : 'have'} #{where}. " \
      "They are counted in Needs attention, never as fixable."
  end

  # The [rule, kind] pairs of a Needs attention finding, for its suggested controls (VulnerabilityTriage::Controls): its
  # kind from its inputs as they read now (n3_kind; on N1 and N2 only a Pro fix's kinds have a control: owner,
  # 2026-12-21). When they cannot be read (a host not evaluated now), from what its last transition stored: every Pro kind
  # when it is flagged pro_fix, since which one is not known, else its distribution's own N3, so no two controls
  # contradict each other.
  def triage_control_pairs(finding, sections)
    rule = VulnerabilityTriage.rule_for(finding.bucket_rule)
    return [ [ rule, nil ] ] if VulnerabilityTriage::Controls::KIND_RULES.exclude?(rule)

    inputs = sections.inputs[finding.id]
    kinds = if inputs then [ VulnerabilityTriage.n3_kind(inputs) ]
    elsif finding.pro_fix then VulnerabilityTriage::Controls::PRO_KINDS
    else [ Ecosystems.family(finding_ecosystem(finding)) == "Ubuntu" ? "ignored" : "end_of_life" ]
    end
    kinds.map { |kind| [ rule, kind ] }
  end

  # A decision on a Low risk finding that is not O1 (an acceptance, or a control no longer in force), on its nested
  # row: its tag and its link (review of #299, S3). nil when it ended for good (fixed, resolved, by an operator).
  def decision_note(host_id, decision, decisions)
    link = ->(text) { link_to(text, vulnerability_decision_host_path(host_id, decision)) }
    tag_for = if decision.in_force?(decisions.today) then [ decision.kind_name, ("accepted" if decision.accepted?), "Until #{decision.expires_on.iso8601}." ]
    elsif decision.active? then [ "Decision expired", "suspended", "Its last day was #{decision.expires_on.iso8601}." ]
    elsif decision.suspended? then [ "Decision suspended", "suspended", "The evidence got worse (#{FindingDecisions.changes_words(decision.ended_evidence.to_h)})." ]
    end
    return nil unless tag_for

    name, css, note = tag_for
    tag.span(safe_join([ tag.span(name, class: [ "override-tag", css ].compact), " ", note, " ", link.("Change or end") ]), class: "state-note decision-note")
  end

  # Rule O1's reason (VT-OVERRIDES #261, mockup override.html): who recorded the control and when, until when, its text
  # (operator text, escaped where it is rendered), and the bucket the rules give without it.
  def control_reason(decision, inputs)
    without = VulnerabilityTriage.classify(inputs.with(control: false)).rule
    "#{decision.created_by.display_name} recorded on #{decision.created_at.utc.to_date.iso8601}, until #{decision.expires_on.iso8601}: " \
      "\u201C#{decision.reason}\u201D Without it: #{bucket_name(VulnerabilityTriage::RULES.fetch(without))} (#{without})."
  end

  # The Needs attention row's decision cell (VT-OVERRIDES #261, VT-D04; mockups host-vulns.html and override.html): the
  # decision in force (an accepted risk stays here, marked, and is not due; a control here means its re-triage has not
  # run yet), one past its last day that the hourly job has not ended, a suspended one with what got worse, or the link
  # to record one. Operator text is escaped.
  def decision_cell(host, advisory, decisions)
    decision = decisions.for(advisory.id)
    record = safe_join([ link_to("Record a control\u2026", new_vulnerability_decision_host_path(host, advisory_id: advisory.id, kind: "control")),
                         link_to("Accept the risk\u2026", new_vulnerability_decision_host_path(host, advisory_id: advisory.id, kind: "accepted")) ], tag.br)
    return record if decision.nil?

    change = link_to("Change or end", vulnerability_decision_host_path(host, decision))
    by = "#{decision.kind == 'control' ? 'Recorded' : 'Accepted'} by #{decision.created_by.display_name} on #{decision.created_at.utc.to_date.iso8601}: \u201C#{decision.reason}\u201D"
    if decision.in_force?(decisions.today)
      soon = decisions.ending_soon?(decision) ? " It ends within #{FindingDecisions::EXPIRING_WITHIN} days, so it is listed as due." : ""
      note = decision.accepted? ? "Until #{decision.expires_on.iso8601}. Still counted here, with its points; not due.#{soon}" : "Until #{decision.expires_on.iso8601}. #{RETRIAGE_PENDING}#{soon}"
      safe_join([ tag.span(decision.kind_name, class: [ "override-tag", ("accepted" if decision.accepted?) ]), tag.span(note, class: "state-note"), tag.span(by, class: "state-note"), change ])
    elsif decision.active?
      safe_join([ tag.span("Decision expired", class: "override-tag suspended"), tag.span("Its last day was #{decision.expires_on.iso8601}; it ends within the hour and the finding is due a new decision.", class: "state-note") ])
    elsif decision.suspended?
      what = FindingDecisions.changes_words(decision.ended_evidence.to_h)
      text = "#{decision.kind_name} by #{decision.created_by.display_name} on #{decision.created_at.utc.to_date.iso8601} (\u201C#{decision.reason}\u201D), " \
             "but on #{decision.ended_at.utc.to_date.iso8601} the evidence got worse (#{what}). It no longer applies; the finding is due a new decision."
      safe_join([ tag.span("Decision suspended", class: "override-tag suspended"), tag.span(text, class: "state-note"), link_to("Record a new decision\u2026", new_vulnerability_decision_host_path(host, advisory_id: advisory.id)) ])
    else
      safe_join([ record, tag.span("The last decision #{DECISION_ENDINGS.fetch(decision.ended_why)} on #{decision.ended_at.utc.to_date.iso8601}.", class: "state-note") ])
    end
  end

  # One host's evidence on the decision form (N8): its bucket and rule, listening, and firewall.
  def decision_candidate_evidence(candidate)
    firewall = { true => "firewall enabled", false => "firewall disabled" }.fetch(candidate.firewall, "firewall not reported")
    safe_join([
      (safe_join([ bucket_tag(candidate.bucket), " (", tag.span(candidate.rule, class: "mono"), ")" ]) if candidate.bucket),
      (tag.span(candidate.listening == "network" ? "Listening: network" : "Listening: loopback only", class: "sig use") unless candidate.listening == "none"),
      (candidate.listening == "none" ? "no listener reported" : nil), firewall
    ].compact, " \u00B7 ")
  end

  # The evidence panel's Fix row (mockup override.html, "None for trixie"). A backport's finding (#274) says what
  # fixed_in says on the tab: a fix in the release the backport is built from is shown but is no fix for this release,
  # and a kept finding says what holds it open, as the tab's Fixed in cell does (KEPT_OPEN, review of #309 S3).
  def decision_fix_words(candidate)
    return "Not known" unless candidate&.bucket

    from = candidate.findings.filter_map(&:from_fixed_version).uniq
    notes = []
    notes << "fixed in #{from.join(', ')} in the release this backport is built from; no backport of it known yet" if from.any?
    notes << KEPT_OPEN.sub("Kept open", "kept open") if candidate.findings.any?(&:kept)
    notes.empty? ? "None for this release" : "None for this release (#{notes.join('; ')})"
  end

  DECISION_ENDINGS = { "operator" => "was ended by an operator", "expired" => "expired", "fixed" => "ended when a fix appeared", "resolved" => "ended when its findings resolved" }.freeze

  # A rule's row in the Low risk and Ignorable tables: its summary in the words of the host's distribution (ecosystem:
  # its profile; UB-TRIAGE-RULES #386) and the KEV and EPSS qualifiers that rule takes (they depend on the rule alone;
  # review of #281, S2).
  def rule_summary(rule, signals, ecosystem = nil)
    text = [ VulnerabilityTriage::Reasons.summary(rule, ecosystem), *rule_qualifiers(rule, signals) ].join(" ")
    tag.span(safe_join([ text, tag.span(rule, class: "rule-id") ]), class: [ "reason", BUCKET_CLASSES.fetch(VulnerabilityTriage::RULES.fetch(rule)) ])
  end

  # "Not checked against CISA's KEV list: none has been imported." and the like, for a rule KEV or EPSS could change.
  def rule_qualifiers(rule, signals)
    kev, epss = signal_statuses(signals)
    VulnerabilityTriage::Reasons.qualifiers(rule, nil, kev, epss, {})
  end

  def signal_statuses(signals) = %w[kev epss].map { |name| signals.find { |status| status.signal == name } }

  # The signals beside a Needs attention advisory: known exploited, its EPSS score, its attack vector in words, and,
  # when VT-APPLICABILITY reports one, the listener that loads the package (N5's evidence).
  def advisory_signals(group, sections)
    advisory = group.advisory
    inputs = group.findings.filter_map { |finding| sections.inputs[finding.id] }
    cves = inputs.flat_map(&:cve_ids).uniq
    epss = sections.epss_scores.values_at(*cves).compact.max
    words = VulnerabilityTriage::Reasons.vector_words(advisory.cvss_av, advisory.cvss_pr, advisory.cvss_ui)
    listener = inputs.filter_map(&:listener).max_by { |l| l.network ? 1 : 0 }
    safe_join([
      (tag.span("Known exploited", class: "sig kev") if group.kev?),
      (tag.span("EPSS #{(epss.to_d * 100).round}%", class: "sig epss") if epss),
      (tag.span(safe_join([ words.upcase_first, tag.span(VulnerabilityTriage::Reasons.vector_text(advisory.cvss_av, advisory.cvss_pr, advisory.cvss_ui), class: "vecraw") ]), class: "sig vec") if words),
      (tag.span(listener.network ? "Listening: network" : "Listening: loopback only", class: "sig use") if listener)
    ].compact)
  end

  # A Fix available package row's action: the highest fix among its findings (F1's version, or F2's from Debian's
  # tracker when its inputs can be read).
  def upgrade_action(group, sections)
    # Every finding the row loads, not only those drawn: past NESTED_MAX, its witnesses, which hold each fixed version
    # of the row and every finding with none (HostFindingGroups, #318), so the highest is the highest of all its
    # findings. Their inputs are all loaded (HostTriageSections).
    versions = group.loaded.filter_map { |f| (inputs = sections.inputs[f.id]) ? VulnerabilityTriage.fix_for(inputs) : f.fixed_version }.uniq
    inputs = group.loaded.filter_map { |f| sections.inputs[f.id] }
    scheme = inputs.first&.scheme
    best = scheme ? versions.max { |a, b| VulnerabilityTriage.compare(a, b, scheme) || 0 } : versions.max
    mark = inputs.lazy.map { |i| pro_mark(i, best) }.find(&:any?) # any of the row's findings that this version fixes
    best ? safe_join([ "Upgrade to ", tag.span(best, class: "mono"), *mark ]) : "Upgrade"
  end

  # A kernel row's action: reboot into the installed newer image (K1), or install the new kernel package, then reboot
  # (K2). The update task does neither (DEC-16). The image to reboot into is named only while today's data still gives
  # K1; once it no longer does (the host rebooted, or the newer image was purged, and its re-triage has not run), the
  # row says "the newer kernel" with the pending note, never a kernel that is running or gone (re-check of #281, S1).
  # A merged row names it from its first K1 finding, which need not be its worst (review of #507).
  def kernel_action(group, sections)
    shown = group.shown + group.witnesses # a merged row's witnesses: a step only findings past the drawn ones need
    rules = shown.map { |f| VulnerabilityTriage.rule_for(f.bucket_rule) }
    stale = shown.any? { |f| (inputs = sections.inputs[f.id]) && VulnerabilityTriage.classify(inputs).rule != VulnerabilityTriage.rule_for(f.bucket_rule) }
    named = group.merged? ? shown.select { |f| VulnerabilityTriage.rule_for(f.bucket_rule) == "K1" } : shown
    inputs = named.filter_map { |f| sections.inputs[f.id] }.first
    target = kernel_target(inputs) if !stale && inputs && VulnerabilityTriage.classify(inputs).rule == "K1"
    reboot = target ? safe_join([ tag.strong("Reboot"), " into ", tag.span(target, class: "mono"), " (installed)" ]) : safe_join([ tag.strong("Reboot"), " into the newer kernel" ])
    install = safe_join([ tag.strong("Install the new kernel package"), " (", tag.code("apt full-upgrade"), "), then reboot" ])
    parts = [ (reboot if rules.include?("K1")), (install if rules.include?("K2")) ].compact
    parts << tag.span(RETRIAGE_PENDING, class: "state-note") if stale
    safe_join(parts, tag.br)
  end

  # What a kernel row is, before its version: the running kernel's image (or images), its modules package, or both
  # (#464, approved mockup ubuntu/app-vulns.html#fix).
  def kernel_row_words(group)
    return "the running kernel" if group.companions.empty?

    group.merged? && group.packages != group.companions.sort ? "the running kernel and its modules" : "the running kernel's modules"
  end

  # "84 findings, one work item" beside a merged kernel row's advisories: an item for each step it needs (K1, K2), as
  # Work remaining counts them.
  def kernel_row_counts(group)
    steps = group.loaded.map(&:bucket_rule).uniq.size
    "#{pluralize(group.finding_total, 'finding')}, #{steps == 1 ? 'one work item' : "#{steps} work items"}"
  end

  # One nested row of a merged kernel row: the finding it draws, the packages it names (nil when it speaks for every
  # package of the row), whether it also speaks for an image, and every finding it speaks for.
  KernelVerdict = Data.define(:finding, :packages, :image, :findings)

  # The nested rows of a kernel row (#464). One per advisory while its packages' findings say the same, which draws the
  # modules package's, whose reason speaks for both. Where they differ (another rule, fix, version, or state, or data
  # that changed for one), a row each, naming its packages, the one with more left to do first (K2, then K1); an
  # advisory on only some of the packages names them. A row of one package has one per finding.
  def kernel_verdicts(group, sections)
    return group.shown.map { |finding| KernelVerdict.new(finding:, packages: nil, image: true, findings: [ finding ]) } unless group.merged?

    group.shown.group_by(&:advisory_id).values.flat_map do |findings|
      same = findings.group_by { |finding| kernel_verdict_key(finding, sections.inputs[finding.id]) }.values
      same.sort_by { |list| [ -list.first.bucket_rule, list.first.package ] }.map do |list|
        companions, images = list.partition { |finding| group.companions.include?(finding.package) }
        packages = list.map(&:package)
        KernelVerdict.new(finding: (companions + images).first, packages: (packages unless packages.size == group.packages.size), image: images.any?, findings: list)
      end
    end
  end

  # "Reopened <time>" on a nested row; where its packages' findings were reopened at different times, one for each,
  # naming them (review of #507).
  def reopened_notes(verdict, group)
    times = verdict.findings.select { |finding| finding.state == "reopened" }.group_by { |finding| utc(finding.reopened_at) }
    safe_join(times.map do |time, findings|
      names = tag.span(findings.map { |finding| group.key(finding.package) }.join(", "), class: "mono") if times.many?
      tag.span(safe_join([ "Reopened #{time}", names ].compact, ": "), class: "state-note")
    end)
  end

  # Everything a nested row says of a finding besides its advisory, and when it was reopened (reopened_notes).
  def kernel_verdict_key(finding, inputs)
    [ finding.bucket_rule, finding.state, finding.fixed_version, finding.from_fixed_version, finding.installed_version, finding.kept, inputs && VulnerabilityTriage.classify(inputs).rule ]
  end

  # The image K1 reboots into: the newest installed image of the running image's flavour, or nil.
  def kernel_target(inputs)
    kernel = inputs.kernel
    flavour = inputs.image&.flavour
    return nil unless kernel && flavour

    # The newest image of the flavour: under K1 an image at or above the fix is installed, so it is never the running
    # one (which has the finding).
    kernel.images.select { |image| image.flavour == flavour }.max { |a, b| VulnerabilityTriage.compare(a.version, b.version, inputs.scheme) || 0 }&.release
  end

  # The proportion bar: an SVG whose geometry is in attributes (no inline style, the app's CSP), with its text
  # equivalent as its label. counts: { bucket => findings }, open: their sum.
  def bucket_bar(counts, open)
    x = 0
    rects = VulnerabilityTriage::BUCKETS.keys.filter_map do |bucket|
      width = open.zero? ? 0 : (counts[bucket] * 1000.0 / open).round
      next if width.zero?

      tag.rect(class: "f-#{BUCKET_CLASSES.fetch(bucket)}", x:, y: 0, width:, height: 12).tap { x += width }
    end
    tag.svg(safe_join(rects), class: "propbar", viewBox: "0 0 1000 12", preserveAspectRatio: "none", role: "img", "aria-label": "Share of the #{number_with_delimiter(open)} open findings: #{bucket_shares(counts, open)}")
  end

  # "fix available 2% · needs attention under 1% · low risk 33% · ignorable 65%".
  def bucket_shares(counts, open)
    VulnerabilityTriage::BUCKETS.keys.map do |bucket|
      n = counts[bucket]
      share = if n.zero? then "none"
      elsif n * 100 < open then "under 1%"
      else "#{(n * 100.0 / open).round}%"
      end
      "#{bucket_name(bucket).downcase} #{share}"
    end.join(" · ")
  end

  # Why progress is not shown (VT-M5 rule 2: no meter on a host that is not evaluated, or whose package report is older
  # than max_age, the vulnerabilities.badge_report_max_age_days setting since VT-SCORES #262), or nil.
  def progress_withheld(summary, max_age:, now: Time.current)
    return "this host is not evaluated now, so its work cannot be counted." unless summary.vulnerabilities_evaluated?

    received = summary.received["packages"]
    return nil if received && received >= now - max_age

    "its last package report is older than #{human_duration(max_age)}, so work done since may not show yet."
  end

  # "7 upgrades, a new kernel installed, a reboot".
  def work_done_words(by_kind)
    words = { "upgrade" => [ "an upgrade", "upgrades" ], "kernel_installed" => [ "a new kernel installed", "new kernels installed" ], "reboot" => [ "a reboot", "reboots" ] }
    words.filter_map { |kind, (one, many)| (n = by_kind[kind].to_i).positive? && (n == 1 ? one : "#{n} #{many}") }.to_sentence
  end

  # --- The package page's filters and buckets (#283) ---

  PACKAGE_SECTION_WORDS = {
    "kernel" => "Fix available, the kernel's steps (K1, K2)", "fix" => "Fix available, package upgrades (F1, F2)", "untriaged" => "not triaged yet"
  }.freeze
  PACKAGE_STATE_WORDS = { "open" => "open and reopened", "resolved" => "resolved" }.freeze
  PACKAGE_SIGNAL_WORDS = { "kev" => "known exploited (KEV)", "epss" => "EPSS high", "network" => "network, no login, no user action", "listening" => "listening on the network" }.freeze

  # The tab's "N more" link under a package row: the package page with the tab's filters and the row's section and
  # architecture, starting after the last finding the row drew, so it opens on exactly the findings it counts. section:
  # one of HostTriageSections::PACKAGE_SECTIONS, required so that an open row's link never lists the whole package;
  # rule: the rule shown, for "rule". state: "resolved" for a row of the resolved list (#303), which passes section: nil
  # and keeps the filters the tab applies to it: severity, text, and, under "All", the signal (the Debian chip is the
  # open list's only, as Ubuntu's chip is).
  def package_more_path(host, group, link_params:, section:, rule: nil, state: "open")
    filters = state == "resolved" ? %i[severity signal q] : %i[severity signal q debian triage pro_fix]
    params = { package: group.package, arch: group.architecture, state:, section: (section unless state == "resolved"), rule: (rule if section == "rule"),
               **link_params.slice(*filters), after: HostPackageFindings.cursor_of(group.shown.last), from: "tab" }
    package_vulnerabilities_host_path(host, params.compact)
  end

  # The "N more" links of a merged kernel row (#464), one per package: its package page with the tab's filters, from its
  # first finding. Not from after the last one drawn: the row's order is its advisories', which a package's own can
  # differ from (each package's findings have their own first seen), so a cursor could skip a finding never drawn.
  def kernel_more_links(host, group, link_params:)
    safe_join(group.packages.map do |package|
      params = { package:, arch: group.architecture, state: "open", section: "kernel", **link_params.slice(:severity, :signal, :q, :debian, :triage, :pro_fix) }
      link_to group.key(package), package_vulnerabilities_host_path(host, params), class: "mono"
    end, ", ")
  end

  # "open and reopened, severity high, rule L2 (Low risk)": the package page's filters in words, the text search
  # escaped as any text is.
  def package_filter_words(filters)
    words = []
    words << PACKAGE_STATE_WORDS.fetch(filters[:state]) if filters[:state]
    words << (filters[:section] == "rule" ? "rule #{filters[:rule]} (#{bucket_name(VulnerabilityTriage::RULES.fetch(filters[:rule]))})" : PACKAGE_SECTION_WORDS.fetch(filters[:section])) if filters[:section]
    words << "architecture #{filters[:arch]}" if filters[:arch]
    words << "severity #{filters[:severity]}" if filters[:severity]
    words << "signal: #{PACKAGE_SIGNAL_WORDS.fetch(filters[:signal])}" if filters[:signal]
    words << "Debian: no security update planned" if filters[:debian]
    words << "Ubuntu: fix deferred or not planned" if filters[:triage]
    words << "only fix in Ubuntu Pro, which this host cannot install" if filters[:pro_fix]
    words << "matching \u201c#{filters[:q]}\u201d" if filters[:q]
    words.join(", ")
  end

  # A finding's bucket and reason on the package page, as on the tab; a resolved finding is in no bucket. triage_reason
  # draws O1's control and a Low risk finding's decision as on the tab; a Needs attention finding's decision, which the
  # tab draws in its Decision column, is tagged here the same way (VT-OVERRIDES #261).
  def package_finding_bucket(finding, details, signals)
    return tag.span("Resolved: in no bucket", class: "muted") if finding.state == "resolved"

    bucket = VulnerabilityTriage.bucket_for(finding.bucket)
    decision = bucket == "attention" && details.decisions&.for(finding.advisory_id)
    safe_join([ (bucket_tag(bucket) if bucket), " ", triage_reason(finding, details, signals), (decision_note(finding.host_id, decision, details.decisions) if decision) ].compact)
  end
end
