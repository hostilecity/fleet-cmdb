# Display helpers for audit entries: the audit log page (P1-AUDIT-PAGE) and the host page's audit section
# (P1-D03). Every recorded value is operator or agent input, so all of it goes through Rails' escaping;
# nothing here marks a recorded value as safe.
module AuditEntriesHelper
  AUDIT_LABELS = {
    Audit::Actions::HOST_CREATED => "Host created",
    Audit::Actions::HOST_EDITED => "Host edited",
    Audit::Actions::HOST_ENROLLED => "Enrolled",
    Audit::Actions::HOST_CREDENTIAL_REVOKED => "Credential revoked",
    Audit::Actions::HOST_REENROLLMENT_STARTED => "Re-enrollment started",
    Audit::Actions::HOST_RETIRED => "Retired",
    Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED => "Enrollment token issued",
    Audit::Actions::HOST_FIRST_INVENTORY => "First inventory received",
    Audit::Actions::HOST_MACHINE_ID_MISMATCH => "Credential used from another machine",
    Audit::Actions::HOST_REPORT_REQUESTED => "Fresh reports requested",
    Audit::Actions::ONBOARDING_APPROVED => "Onboarding approved",
    Audit::Actions::ONBOARDING_REJECTED => "Onboarding rejected",
    Audit::Actions::OPERATOR_ALLOWED => "Operator allowed",
    Audit::Actions::OPERATOR_DISALLOWED => "Operator removed",
    Audit::Actions::OPERATOR_SIGNED_IN => "Operator signed in",
    Audit::Actions::RELEASE_IMPORTED => "Release imported",
    Audit::Actions::RELEASE_IMPORT_REFUSED => "Release refused",
    Audit::Actions::RELEASE_IMPORT_FAILED => "Release import failed",
    Audit::Actions::ROLLOUT_STARTED => "Rollout started",
    Audit::Actions::ROLLOUT_ADVANCED => "Rollout advanced",
    Audit::Actions::ROLLOUT_HALTED => "Rollout halted",
    Audit::Actions::ROLLOUT_RESUMED => "Rollout resumed",
    Audit::Actions::ROLLOUT_CANCELLED => "Rollout cancelled",
    Audit::Actions::ROLLOUT_COMPLETED => "Rollout completed",
    Audit::Actions::UPDATE_REQUESTED => "Agent update requested",
    Audit::Actions::UPDATE_SUCCEEDED => "Agent update succeeded",
    Audit::Actions::UPDATE_FAILED => "Agent update failed",
    Audit::Actions::UPDATE_ROLLED_BACK => "Agent update rolled back",
    Audit::Actions::UPDATE_UNCONFIRMED => "Agent update unconfirmed",
    Audit::Actions::UPDATE_RESTART_LOOP => "Agent restarted too often after an update", # #251
    Audit::Actions::SETTING_CHANGED => "Setting changed",
    Audit::Actions::RULE_CREATED => "Rule created",
    Audit::Actions::RULE_EDITED => "Rule edited",
    Audit::Actions::RULE_ENABLED => "Rule enabled",
    Audit::Actions::RULE_DISABLED => "Rule disabled",
    Audit::Actions::ADVISORY_IMPORTED => "Advisories imported",
    Audit::Actions::ADVISORY_IMPORT_FAILED => "Advisory import failed",
    Audit::Actions::ADVISORY_IMPORT_HELD_BACK => "Advisory import held back (would withdraw too many)",
    Audit::Actions::ADVISORY_REFRESH_REQUESTED => "Advisory refresh started",
    Audit::Actions::ADVISORY_REFRESH_REFUSED => "Advisory refresh refused (cool-down)",
    Audit::Actions::ADVISORY_UPLOADED => "Advisory file uploaded",
    Audit::Actions::ADVISORY_WITHDRAWALS_CONFIRMED => "Advisory withdrawals confirmed (full import)",
    # The filter's labels name no distribution (UB-TRIAGE-SOURCE): each covers Debian's and Ubuntu's imports, and an entry's
    # own label names its tracker (audit_entry_label).
    Audit::Actions::ADVISORY_TRIAGE_IMPORTED => "Distribution triage imported",
    Audit::Actions::ADVISORY_TRIAGE_IMPORT_FAILED => "Distribution triage import failed",
    Audit::Actions::ADVISORY_TRIAGE_IMPORT_HELD_BACK => "Distribution triage import held back (would drop too many entries)",
    # Exploitation signals (VT-SIGNALS, #257).
    Audit::Actions::SIGNAL_KEV_IMPORTED => "Known exploited list (CISA KEV) imported",
    Audit::Actions::SIGNAL_KEV_IMPORT_FAILED => "Known exploited list (CISA KEV) import failed",
    Audit::Actions::SIGNAL_KEV_IMPORT_HELD_BACK => "Known exploited list (CISA KEV) import held back (would drop too many entries)",
    Audit::Actions::SIGNAL_KEV_CLEARED => "Known exploited list (CISA KEV) data cleared",
    Audit::Actions::SIGNAL_EPSS_IMPORTED => "Exploit prediction (FIRST EPSS) imported",
    Audit::Actions::SIGNAL_EPSS_IMPORT_FAILED => "Exploit prediction (FIRST EPSS) import failed",
    Audit::Actions::SIGNAL_EPSS_IMPORT_HELD_BACK => "Exploit prediction (FIRST EPSS) import held back (would drop too many scores)",
    Audit::Actions::SIGNAL_EPSS_CLEARED => "Exploit prediction (FIRST EPSS) scores reset",
    Audit::Actions::TASK_BATCH_CREATED => "Task batch created",
    Audit::Actions::TASK_CREATED => "Task created",
    Audit::Actions::TASK_CREATION_REFUSED => "Task creation refused", # create-task flow (P3-S08, #32)
    Audit::Actions::TASK_CLAIMED => "Task claimed",
    Audit::Actions::TASK_REQUEUED => "Task returned to the queue (lease lapsed before start)",
    Audit::Actions::TASK_STARTED => "Task started",
    Audit::Actions::TASK_SUCCEEDED => "Task succeeded",
    Audit::Actions::TASK_FAILED => "Task failed",
    Audit::Actions::TASK_TIMED_OUT => "Task timed out",
    Audit::Actions::TASK_CANCELLED => "Task cancelled",
    Audit::Actions::TASK_REFUSED => "Task refused",
    Audit::Actions::TASK_EXPIRED => "Task expired",
    Audit::Actions::TASK_LATE_RESULT => "Late task result kept (task had already ended)",
    Audit::Actions::TASK_RESULT_CONFLICT => "Task result refused (conflicting)",
    Audit::Actions::TASK_CANCEL_REQUESTED => "Cancel requested",
    Audit::Actions::TASK_SETTING_SERVICE_ADDED => "Service added to the allowlist",
    Audit::Actions::TASK_SETTING_SERVICE_REMOVED => "Service removed from the allowlist",
    Audit::Actions::TASK_SETTING_LIMITS_CHANGED => "Task limits changed",
    Audit::Actions::SECOND_FACTOR_ENROLLED => "Second factor set up",
    Audit::Actions::SECOND_FACTOR_REPLACED => "Moved to a new phone",
    Audit::Actions::SECOND_FACTOR_RECOVERY_CODES_REPLACED => "Recovery codes replaced",
    Audit::Actions::SECOND_FACTOR_STEP_UP_PASSED => "Code accepted",
    Audit::Actions::SECOND_FACTOR_STEP_UP_FAILED => "Code refused",
    Audit::Actions::SECOND_FACTOR_LOCKED => "Locked after wrong codes",
    Audit::Actions::SECOND_FACTOR_RECOVERY_CODE_USED => "Recovery code used",
    Audit::Actions::SECOND_FACTOR_RESET => "Reset from the console",
    # Finding decisions (VT-OVERRIDES #261).
    Audit::Actions::VULNERABILITY_DECISION_RECORDED => "Finding decision recorded",
    Audit::Actions::VULNERABILITY_DECISION_CHANGED => "Finding decision changed",
    Audit::Actions::VULNERABILITY_DECISION_ENDED => "Finding decision ended",
    Audit::Actions::VULNERABILITY_DECISION_EXPIRED => "Finding decision expired",
    Audit::Actions::VULNERABILITY_DECISION_SUSPENDED => "Finding decision suspended (evidence got worse)",
    # Service credentials (OP-CREDS #346).
    Audit::Actions::SERVICE_CREDENTIAL_CREATED => "Service credential created",
    Audit::Actions::SERVICE_CREDENTIAL_REVOKED => "Service credential revoked",
    Audit::Actions::SERVICE_CREDENTIAL_REPLACED => "Service credential replaced",
    Audit::Actions::SERVICE_CREDENTIAL_PREREGISTRATION_REFUSED => "Pre-registration refused"
  }.freeze

  # Groups for the action filter, by the part before the dot. Actions added later group themselves.
  AUDIT_GROUPS = { "host" => "Hosts", "onboarding" => "Onboarding", "operator" => "Operators", "release" => "Agent releases", "rollout" => "Rollouts", "update" => "Agent updates", "setting" => "Settings", "rule" => "CIS-aligned rules", "advisory" => "Advisory data", "signal" => "Exploitation signals", "task" => "Tasks", "task_setting" => "Task settings", "second_factor" => "Second factor", "vulnerability" => "Vulnerability decisions", "service_credential" => "Service credentials" }.freeze

  SETTING_NAMES = { "liveness.online_threshold_minutes" => "Online threshold", "liveness.stale_threshold_minutes" => "Stale threshold" }.freeze
  INTERVAL_SETTING_NAMES = { "agent.heartbeat_seconds" => "Agent heartbeat interval", "agent.inventory_seconds" => "Agent inventory interval" }.freeze
  # Task limits (P3-S06), as the limits entry records them: key => [label, unit].
  TASK_LIMIT_NAMES = {
    "tasks.max_hosts_per_batch" => "Most hosts in one batch", "tasks.output_limit_kib" => "Output kept per task (KiB)",
    "tasks.poll_seconds" => "Task poll interval hint (seconds)",
    **TaskCatalog.current.types.to_h { |type| [ "tasks.expiry_hours.#{type}", "Expiry of #{type} (hours)" ] }
  }.freeze

  # Recorded field => [label, monospace]. Shown in this order; fields not listed follow, named as recorded.
  AUDIT_FIELDS = {
    "name" => [ "Name", false ],
    "hostname" => [ "Hostname", true ],
    "tags" => [ "Tags", true ],
    "description" => [ "Description", false ],
    "notes" => [ "Notes", false ],
    "enrollment_state" => [ "Enrollment state", true ],
    "key_id" => [ "Key", true ],
    "revoked_key_id" => [ "Revoked key", true ],
    "onboarding_request_id" => [ "Onboarding request", true ],
    "expires_at" => [ "Token expires", true ],
    "stable_hash" => [ "Inventory fingerprint", true ],
    "machine_id" => [ "Machine ID", true ],
    "state" => [ "State", true ],
    "reenroll" => [ "Re-enroll", true ],
    "report_types" => [ "Report types", true ],
    "host_id" => [ "Host", false ],
    "email" => [ "Email", false ],
    "version" => [ "Version", true ],
    "source" => [ "Source", false ],
    "reason" => [ "Reason", false ],
    "sha256" => [ "SHA-256", true ],
    "size" => [ "Size (bytes)", true ],
    "key_role" => [ "Release key", false ],
    "title" => [ "Title", false ],
    "reference" => [ "Reference", false ],
    "severity" => [ "Severity", true ],
    "applies_to" => [ "Applies to", true ],
    "fact" => [ "Fact", true ],
    "condition" => [ "Condition", true ],
    "remediation" => [ "Remediation", false ],
    "enabled" => [ "Enabled", true ],
    "origin" => [ "Origin", true ],
    "tracker" => [ "Tracker", true ],
    "full" => [ "Full data set", false ],
    # Service credentials (OP-CREDS #346): never the secret or its digest.
    "scopes" => [ "Scopes", true ],
    "expiry" => [ "Expiry chosen", true ],
    "expires" => [ "Expires", true ],
    "id" => [ "Credential", true ],
    "ecosystems" => [ "Ecosystems", true ],
    "counts" => [ "Counts", true ],
    "next_allowed_at" => [ "Next refresh allowed", true ],
    "purpose" => [ "For", false ],
    "method" => [ "Method", false ],
    "codes_issued" => [ "Recovery codes issued", true ],
    "codes_left" => [ "Recovery codes left", true ],
    "valid_until" => [ "Valid until", true ],
    "attempts_left" => [ "Attempts left", true ],
    "locked_until" => [ "Locked until", true ],
    "second_factor" => [ "Second factor", false ],
    "cancel_requested" => [ "Cancel requested", true ],
    "effect" => [ "Effect", true ],
    "service" => [ "Service", true ],
    "hosts" => [ "On which hosts", false ],
    "allowlist" => [ "Restartable services", true ],
    # Finding decisions (VT-OVERRIDES #261): operator text (the reason) is escaped like every other value.
    "advisory" => [ "Advisory", true ],
    "decision_id" => [ "Decision", true ],
    "decision_kind" => [ "Kind", false ],
    "until" => [ "Until", true ],
    "bucket" => [ "Bucket", false ],
    "evidence" => [ "Evidence", false ],
    "changed_evidence" => [ "What got worse", false ],
    "confirmed_for" => [ "Confirmed for", false ],
    "ended_why" => [ "Why it ended", false ],
    # Create-task flow (P3-S08, #32): a refused creation.
    "problems" => [ "Why refused", false ],
    **TASK_LIMIT_NAMES.transform_values { |label| [ label, true ] },
    **SETTING_NAMES.keys.index_with { [ "Minutes", true ] },
    **INTERVAL_SETTING_NAMES.keys.index_with { [ "Seconds", true ] }
  }.freeze

  # Recorded as ISO 8601 and shown like every other time on the page.
  TIME_FIELDS = %w[expires_at expires next_allowed_at valid_until locked_until].freeze

  # /audit with these query parameters. Built by hand because url_for treats an :action key as the route's
  # action, and the filter is called action.
  def audit_page_path(query = {})
    query = query.to_h.compact_blank
    query.empty? ? audit_path : "#{audit_path}?#{query.to_query}"
  end

  def audit_label(action) = AUDIT_LABELS.fetch(action) { action.to_s.tr("._", "  ").capitalize }

  # The triage imports' entries name their tracker (UB-TRACKERS): "Ubuntu triage imported". Each label is built from
  # the tracker and the action's own words here, not from AUDIT_LABELS, so renaming the filter's labels never stops an
  # entry naming its tracker (review of #428). An entry recorded before trackers were named is Debian's, the only
  # tracker then.
  TRIAGE_ACTIONS = { Audit::Actions::ADVISORY_TRIAGE_IMPORTED => "triage imported", Audit::Actions::ADVISORY_TRIAGE_IMPORT_FAILED => "triage import failed",
                     Audit::Actions::ADVISORY_TRIAGE_IMPORT_HELD_BACK => "triage import held back (would drop too many entries)" }.freeze

  # An entry's label: audit_label, with a triage import's own tracker named.
  def audit_entry_label(entry)
    words = TRIAGE_ACTIONS[entry.action]
    return feed_entry_label(entry) unless words

    tracker = entry.changeset.is_a?(Hash) ? entry.changeset["tracker"] : nil
    "#{DebianTriage::Trackers.label(tracker || DebianTriage::TRACKER)} #{words}"
  end

  # An advisory entry's label, naming the advisory feed when the entry records one (UB-OSV): "Ubuntu advisory data imported",
  # "Debian advisory refresh started". Entries from before the feeds (no "feed") keep the plain label.
  def feed_entry_label(entry)
    feed = Array(entry.changeset["feed"]).last if entry.action.to_s.start_with?("advisory.") && entry.changeset.is_a?(Hash)
    return audit_label(entry.action) unless Advisories::Feeds.key?(feed)

    name = Advisories::Feeds.for(feed).name
    entry.action == Audit::Actions::ADVISORY_IMPORTED ? "#{name} advisory data imported" : "#{name} #{audit_label(entry.action).sub(/\AAdvisory/, 'advisory')}"
  end

  def audit_action_options(selected)
    rank = ->(list, key) { [ list.index(key) || list.size, key ] }
    actions = Audit::Actions::ALL.sort_by { |action| rank.(AUDIT_LABELS.keys, action) }
    groups = actions.group_by { |action| action.split(".").first }.sort_by { |prefix, _| rank.(AUDIT_GROUPS.keys, prefix) }.map do |prefix, members|
      [ AUDIT_GROUPS.fetch(prefix) { prefix.humanize.pluralize }, members.map { |action| [ audit_label(action), action ] } ]
    end
    grouped_options_for_select(groups, selected)
  end

  def audit_time(time) = time.utc.strftime("%Y-%m-%d %H:%M:%S")

  def audit_actor(entry, records)
    case entry.actor_type
    when "operator"
      safe_join([ records.operators[entry.actor_id]&.email || "Operator #{entry.actor_id}", " ", tag.span("Operator", class: "kind") ])
    when "host"
      host = records.hosts[entry.actor_id]
      safe_join([ host ? link_to(host.name, host_path(host)) : "Host #{entry.actor_id}", " ", tag.span("Host", class: "kind") ])
    when "service_credential"
      # Shown with the operator who created it, or "command line" for one the rake task made (OP-CREDS #346).
      credential = records.service_credentials[entry.actor_id]
      return safe_join([ "Service credential #{entry.actor_id}", " ", tag.span("Service credential", class: "kind") ]) unless credential

      safe_join([ credential.name, " ", tag.span(credential.key_id, class: "kind mono"), " ",
                  tag.span("Service credential, created by #{credential.created_by_label}", class: "kind") ])
    else
      "System"
    end
  end

  def audit_target(entry, records)
    id = entry.target_id
    case entry.target_type
    when "Host"
      host = records.hosts[id]
      return "Host #{id}" unless host

      safe_join([ link_to(host.name, host_path(host)), (tag.span("Retired host", class: "kind") if host.retired?) ].compact, " ")
    when "OnboardingRequest"
      hostname = records.requests[id]&.hostname
      host = records.hosts[records.request_hosts[id]]
      safe_join([ "Onboarding request #{id}", (tag.span(hostname, class: "kind mono") if hostname),
                  (tag.span(safe_join([ "Host ", link_to(host.name, host_path(host)) ]), class: "kind") if host) ].compact, " ")
    when "Operator" then records.operators[id]&.email || "Operator #{id}"
    when "AgentRelease" then link_to("Agent release #{Array(entry.changeset['version']).compact.last || id}", agents_path)
    when "AdvisoryImport" then link_to("Advisory import #{id}", advisory_import_path(id))
    when "CisRule" then safe_join([ "Rule", tag.span(records.rules[id] || id.to_s, class: "kind mono") ], " ")
    when "SecondFactor" then "Second factor"
    when "ServiceCredential"
      credential = records.service_credentials[id]
      credential ? safe_join([ "Service credential", tag.span("#{credential.name} (#{credential.key_id})", class: "kind") ], " ") : "Service credential #{id}"
    # Tasks and batches are never deleted, so their pages always exist (P3-DASH-TASKS, #33).
    when "Task" then link_to("Task ##{id}", task_path(id))
    when "TaskBatch" then link_to("Batch #{id}", task_batch_path(id))
    when "TaskAllowedService" then safe_join([ "Restartable services", tag.span(entry.changeset.is_a?(Hash) ? entry.changeset["service"].to_s : id.to_s, class: "kind mono") ], " ")
    when "OperatorAllowlistEntry" then records.allowlist[id] || Array(entry.changeset["email"]).compact.first || "Allowlist entry #{id}"
    when "Setting"
      # A cleared interval deletes its row, so fall back to the key the entry recorded (it is the changeset's key).
      key = records.settings[id]
      key ||= (entry.changeset.keys & SETTING_NAMES.merge(INTERVAL_SETTING_NAMES).keys).first if entry.changeset.is_a?(Hash)
      key ? safe_join([ SETTING_NAMES.merge(INTERVAL_SETTING_NAMES).fetch(key, key), tag.span(key, class: "kind mono") ], " ") : "Setting #{id}"
    when nil
      case entry.action
      when Audit::Actions::TASK_SETTING_LIMITS_CHANGED then "Task limits"
      when Audit::Actions::TASK_CREATION_REFUSED then "New task (nothing created)"
      else tag.span("None", class: "muted")
      end
    else "#{entry.target_type} #{id}"
    end
  end

  # One line per recorded field: before struck out, after highlighted. A field recorded as a single value
  # (a revoked key, or a value the server filtered) is shown as recorded.
  def audit_changes(entry, records)
    changes = entry.changeset.is_a?(Hash) ? entry.changeset : {}
    changes = changes.reject { |_, value| value == [ nil, nil ] } # nothing to show (a new host's host_id)
    return tag.span("No values recorded", class: "muted") if changes.empty?

    order = AUDIT_FIELDS.keys
    items = changes.sort_by { |key, _| [ order.index(key) || order.size, key ] }.map do |key, value|
      label, mono = AUDIT_FIELDS.fetch(key) { [ key, true ] }
      tag.li(safe_join([ tag.span(label, class: [ "key", ("mono" unless AUDIT_FIELDS.key?(key)) ].compact), audit_change(key, value, mono, records) ], " "))
    end
    tag.ul(safe_join(items), class: "change-list")
  end

  # The filters in words, for the line above the results and the empty state.
  def audit_filter_summary(log)
    head = [ log.action ? tag.strong(audit_label(log.action)) : "All actions" ]
    head << safe_join([ " on ", tag.strong(log.target) ]) if log.target
    head << safe_join([ " on ", tag.strong(log.host ? log.host.name : "host #{log.host_id}"), (" (no such host)" unless log.host) ].compact) if log.host_id
    head << audit_actor_summary(log)
    tail = [ (tag.strong(audit_date_range(log.from, log.to)) if log.from || log.to), ("sign-ins hidden" if log.hide_sign_ins?) ].compact
    safe_join([ safe_join(head.compact), *tail.map { |part| safe_join([ ", ", part ]) } ])
  end

  # "1 to 28 Oct 2026", "28 Sep to 3 Oct 2026", "from 1 Oct 2026", "up to 28 Oct 2026". Whole UTC days.
  def audit_date_range(from, to)
    return "from #{from.strftime('%-d %b %Y')}" unless to
    return "up to #{to.strftime('%-d %b %Y')}" unless from

    start = if from.year != to.year then "%-d %b %Y"
    elsif from.month != to.month then "%-d %b"
    else "%-d"
    end
    "#{from.strftime(start)} to #{to.strftime('%-d %b %Y')}"
  end

  private

  def audit_actor_summary(log)
    kind = AuditLog::ACTOR_TYPES[log.actor_type]&.downcase
    if log.actor
      safe_join([ " by ", tag.strong(log.actor), (" (#{kind})" if kind) ].compact)
    elsif log.actor_type == "system"
      " by the system"
    elsif kind
      " by any #{kind}"
    end
  end

  def audit_change(key, value, mono, records)
    return audit_value(:span, key, value, mono, records) unless value.is_a?(Array) && value.size == 2

    before, after = value
    if before.nil?
      audit_value(:ins, key, after, mono, records)
    elsif after.nil?
      safe_join([ audit_value(:del, key, before, mono, records), " ", tag.span("none", class: "unavailable") ])
    else
      safe_join([ audit_value(:del, key, before, mono, records), " ", audit_value(:ins, key, after, mono, records) ])
    end
  end

  def audit_value(tag_name, key, value, mono, records)
    host = key == "host_id" && value.is_a?(Integer) ? records.hosts[value] : nil
    content = host ? link_to(host.name, host_path(host)) : audit_text(key, value)
    content_tag(tag_name, content, class: ("mono" if mono || !AUDIT_FIELDS.key?(key)))
  end

  def audit_text(key, value)
    case value
    when nil then "none"
    when true then "yes"
    when false then "no"
    when Array then value.map { |item| audit_text(key, item) }.join(", ")
    when Hash then value.to_json
    else
      if TIME_FIELDS.include?(key) then audit_recorded_time(value.to_s)
      elsif key == "purpose" then SecondFactors::PURPOSES.fetch(value.to_s, value.to_s)
      else value.to_s
      end
    end
  end

  def audit_recorded_time(text)
    audit_time(Time.iso8601(text))
  rescue ArgumentError
    text
  end
end
