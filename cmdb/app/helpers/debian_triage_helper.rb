# Debian's triage beside a finding (P2-D08, FR-2.4, FR-2.5, ADR 0022; approved mockups host-vulns.html,
# host-vuln-package.html, host-vuln-package-libc6.html, owner decisions T1 to T8 on #134), from FindingTriage.
#
# A line reads as Debian's note, never as a second severity or a state: it starts with "Debian:", the category is
# in our words, and Debian's own note text follows verbatim in quotation marks, at most TRIAGE_NOTE_MAX characters.
# Nothing here says a finding is fixed or not affected because of Debian's triage: an open finding stays open until
# the installed version is outside the advisory data's affected range. Every tracker value is text, escaped by
# Rails; the only link is DebianTriage.tracker_url_for, built from a validated CVE id.
#
# Per tracker since UB-TRACKERS (ADR 0036 honesty rules 3 and 8): every line, legend, reason and freshness text names the
# host's own tracker (DebianTriage::Trackers), and a host whose tracker this server has no source for says its triage is
# not available. Ubuntu's lines (UB-TRIAGE-SOURCE; approved mockups ubuntu/app-vulns.html, app-vuln-package.html and
# words.html) name Ubuntu's status in its words, the priority, the pocket of a row from an ESM pocket with "Fix needs
# Ubuntu Pro." on a fix there, and an ignored row's reason, quoted; their link is Ubuntu's CVE page.
#
# Every method is prefixed triage_, since Rails includes every helper in every view.
module DebianTriageHelper
  TRIAGE_NOTE_MAX = 200
  # The no-DSA reason in our words (T7); a reason the tracker adds later reads as a plain no-DSA.
  TRIAGE_NO_DSA = { nil => "no security update planned", "postponed" => "postponed to a later update or point release",
                    "ignored" => "ignored, no fix planned for this release" }.freeze

  # Whether the triage has a no-DSA note of any reason (none, postponed, or ignored) on an entry Debian has not
  # resolved: the "Debian: no security update planned" chip (T3). A resolved entry has a fix, whatever its note says.
  def triage_no_dsa?(triage) = triage.available? && triage.entries.any? { |entry| entry.no_dsa && entry.status != "resolved" }

  # Debian's note text as the tracker gives it, cut at TRIAGE_NOTE_MAX characters with an ellipsis (T7).
  def triage_note(note) = note.length > TRIAGE_NOTE_MAX ? "#{note[0, TRIAGE_NOTE_MAX]}…" : note

  # "Debian 13" for an inventory's os hash, as the host reports it.
  def triage_os_name(os)
    return "unknown" unless os.is_a?(Hash)

    [ os["id"].to_s.capitalize, os["version_id"] ].compact_blank.join(" ").presence || "unknown"
  end

  # The triage lines for one finding. page: :tab (under the advisory, T1) or :package (its own column, with the
  # explanation, the CVE's scope (T6), and the tracker's page). status: the host release's
  # DebianTriage::Freshness::Status, for the stale date (T8). os: the host's inventory os hash.
  def triage_lines(finding, triage, page:, status:, os:)
    return triage_unavailable(triage_unavailable_why(finding, triage, page:, status:, os:), triage.tracker) unless triage.available?

    found = triage.entries.map(&:cve_id)
    lines = triage.entries.map { |entry| triage_line(finding, entry, triage, page:) }
    lines += (triage.cve_ids - found).map { |cve_id| triage_unavailable("#{cve_id}: #{triage_tracker_name(triage.tracker)} has no entry for it in #{triage.release}.", triage.tracker) }
    safe_join(lines)
  end

  # What one tracker entry says, in our words with Debian's note quoted (T7). A no-DSA note on an entry that is not
  # open follows its status (review of #136): "not yet determined for trixie; ignored, no fix planned ...".
  def triage_summary(entry, release)
    summary = if entry.no_dsa
      category = TRIAGE_NO_DSA.fetch(entry.no_dsa_reason, TRIAGE_NO_DSA[nil])
      note = entry.no_dsa_note.presence
      no_dsa = safe_join([ category, (safe_join([ " (", tag.q(triage_note(note), class: "note"), ")" ]) if note), (", urgency #{entry.urgency}" if entry.urgency) ].compact)
      entry.status == "open" ? no_dsa : safe_join([ triage_status(entry, release), "; ", no_dsa ])
    else
      triage_status(entry, release)
    end
    entry.next_point_update && entry.status != "resolved" ? safe_join([ summary, "; fix planned for the next point release" ]) : summary
  end

  # Ubuntu's status in Ubuntu's words (words.html, "Triage line"): "needed · priority high", "released in X", "released for
  # Ubuntu Pro (esm-apps) in X", "ignored, will not fix in resolute". A row of an ESM pocket names it.
  TRIAGE_UBUNTU_STATUS = { "needed" => "needed", "needs_triage" => "needs triage", "pending" => "being worked on", "deferred" => "deferred",
                           "ignored" => "ignored, will not fix in %s", "not_affected" => "not affected in %s", "dne" => "does not exist in %s" }.freeze

  def triage_ubuntu_summary(entry, release)
    pro = entry.pro_pocket
    status = if entry.status == "released" && entry.fixed_version.present?
      safe_join([ "released#{" for Ubuntu Pro (#{pro})" if pro} in ", tag.span(entry.fixed_version, class: "mono") ])
    elsif entry.status == "released" then "released#{" for Ubuntu Pro (#{pro})" if pro}"
    elsif pro
      # An ESM row's scope is its pocket, not the release (review of #460): "not affected in esm-apps/resolute (Ubuntu Pro)".
      words = TRIAGE_UBUNTU_STATUS.fetch(entry.status, entry.status.tr("_", " "))
      "#{words.include?('%s') ? format(words, entry.release) : "#{words} in #{entry.release}"} (Ubuntu Pro)"
    else
      format(TRIAGE_UBUNTU_STATUS.fetch(entry.status, entry.status.tr("_", " ")), release)
    end
    entry.priority ? safe_join([ status, " · priority #{entry.priority}" ]) : status
  end

  # An entry's status in our words, without its no-DSA note.
  def triage_status(entry, release)
    if entry.status == "resolved" && triage_fixed_version(entry)
      safe_join([ "fixed for #{release} in ", tag.span(entry.fixed_version, class: "mono") ])
    elsif entry.status == "resolved" then "marked resolved for #{release}"
    elsif entry.status == "undetermined" then "not yet determined for #{release}"
    elsif entry.urgency == "unimportant" then "unimportant"
    elsif entry.urgency then "urgency #{entry.urgency}"
    else "not triaged yet"
    end
  end

  # The host's release and its freshness for the line under the tab bar and on the data sources page, naming its tracker:
  # "Debian's triage for trixie: about 3 hours ago.", "Ubuntu's triage: not available." nil when the host has no release
  # in the release table.
  def triage_freshness_text(release, status)
    return nil unless release && status

    name = DebianTriage::Trackers.label(status.tracker)
    if triage_not_available?(status) then tag.span("#{name}'s triage: not available.", class: "muted")
    elsif DebianTriage::Trackers.url(status.tracker).nil? && status.stale then tag.span("#{name}'s triage: turned off on this server.", class: "muted")
    elsif status.never? then "#{name}'s triage for #{release}: not imported yet."
    else "#{name}'s triage for #{release}: #{seen_ago(status.updated_at)}."
    end
  end

  # Stale on the tab (T8): data was imported once but is older than the limit, and the source is on.
  def triage_stale?(status) = status.present? && status.stale && !status.never? && !DebianTriage::Trackers.url(status.tracker).nil?

  # The host's tracker has no source on this server and no current data (UB-TRACKERS; option B of owner decision 2: none since UB-TRIAGE-SOURCE),
  # so no line of it is shown and the rules that need it do not apply.
  def triage_not_available?(status) = status.present? && status.stale && !DebianTriage::Trackers.sourced?(status.tracker)

  # "The rules that need it (F2, I3, I4, N3 for "ignored", L4) do not apply, which is more cautious." (states.html#no-triage)
  def triage_rules_sentence(tracker) = safe_join([ triage_rules_clause(tracker, "The"), "." ])

  # "the rules that need it (F2, I3, I4, N3 for "ignored", L4) do not apply, which is more cautious" (states.html,
  # data-sources-states.html#s-tnot).
  def triage_rules_clause(tracker, article = "the")
    safe_join([ "#{article} rules that need it (", *DebianTriage::Trackers.words(tracker)[:rules].map { |part| part.is_a?(Array) ? tag.q(part.first) : part },
                ") do not apply, which is more cautious" ])
  end

  # Ubuntu's statuses as Data sources names them (words.html, "Triage statuses").
  TRIAGE_UBUNTU_STATUS_NAMES = { "not_affected" => "not affected", "released" => "released", "needed" => "needed", "pending" => "being worked on",
                                 "needs_triage" => "needs triage", "ignored" => "ignored", "dne" => "does not exist", "deferred" => "deferred" }.freeze

  def triage_ubuntu_status_name(status) = TRIAGE_UBUNTU_STATUS_NAMES.fetch(status, status)

  # Why a pocket was held back, by its cause (second review of #460): "removed 100% of resolute's entries", "grown
  # esm-infra/resolute from 0 to 999,600 entries".
  def triage_ubuntu_held_words(pocket, outcome)
    if outcome["cause"] == "growth"
      "grown #{pocket} from #{number_with_delimiter(outcome['stored'].to_i)} to #{number_with_delimiter(outcome['in_file'].to_i)} entries"
    else
      "removed #{triage_share(outcome['dropped'], outcome['stored'])} of #{pocket}'s entries"
    end
  end

  # A Ubuntu import's file date (its Last-Modified), or nil.
  def ubuntu_triage_file_date(import) = triage_http_time(import&.last_modified)

  # The Ubuntu advisory feed's last full import's file date, or nil.
  def ubuntu_advisory_file_date(feed) = triage_http_time(feed&.last_full&.last_modified)

  def triage_http_time(value)
    Time.httpdate(value).utc if value.present?
  rescue ArgumentError
    nil
  end

  # A Ubuntu import in one line: "resolute: 318,685 kept; esm-apps/resolute: 3,351 kept; 46,058 documents read; 0
  # malformed", with what was held back, or why nothing was imported.
  def triage_ubuntu_import_summary(import)
    counts = import.counts
    return "Nothing imported: #{import.reason}" if import.state == "failed"
    return "Not modified since the last download; nothing imported" if counts["not_modified"]
    return "#{import.origin == 'file' ? 'Nothing imported' : 'Nothing downloaded'}: no active host uses a Ubuntu release in the release table" if counts["no_hosts"]

    pockets = counts["releases"].to_h.sort.select { |_, o| o.is_a?(Hash) && (o["outcome"] == "held_back" || o["stored"].to_i.positive? || o["in_file"].to_i.positive?) }
    parts = pockets.map do |pocket, o|
      dropped = number_with_delimiter(o["dropped"].to_i)
      if o["outcome"] == "held_back" then "#{pocket}: held back (#{dropped} of #{number_with_delimiter(o['stored'].to_i)} would be removed)"
      else "#{pocket}: #{number_with_delimiter(o['in_file'].to_i)} kept#{", #{dropped} removed" if o['dropped'].to_i.positive?}"
      end
    end
    parts << "#{number_with_delimiter(counts['documents'].to_i)} #{'document'.pluralize(counts['documents'].to_i)} read"
    parts << "#{number_with_delimiter(counts['malformed'].to_i)} malformed" if counts["malformed"].to_i.positive?
    parts.join("; ")
  end

  # The Data sources anchor of a tracker's panel.
  def triage_anchor(tracker) = DebianTriage::Trackers.words(tracker)[:anchor]

  def triage_hours = pluralize((Advisories.config.max_age / 1.hour).round, "hour")


  # The data sources page's tracker panel (P2-D08; data-sources.html#tracker, data-sources-held.html), trimmed to
  # status, problems, and the latest activity (#148). How it works is in docs/operations/health-and-jobs.md.

  def triage_import_how(import)
    if import.origin == "file" then "File import on the server"
    elsif import.operator_id then "Refresh now, after the advisory feed"
    else "Scheduled refresh"
    end
  end

  def triage_import_by(import) = import.operator&.display_name || "System"

  TRIAGE_IMPORT_LAMPS = { "succeeded" => [ "Succeeded", "online" ], "held_back" => [ "Held back", "stale" ], "failed" => [ "Failed", "fail" ] }.freeze

  def triage_import_lamp(import)
    word, lamp = TRIAGE_IMPORT_LAMPS.fetch(import.state, [ import.state.humanize, "pending" ])
    tag.span(word, class: [ "lamp", lamp ])
  end

  # A short summary of what an import did: "trixie: 41,250 kept, 3 removed; 79,646 entries read", with what was
  # held back, the malformed entries when there were any, or why nothing was imported. The full counts per release
  # are in the import's audit entry.
  def triage_import_summary(import)
    counts = import.counts
    return "Nothing imported: #{import.reason}" if import.state == "failed"
    return "Not modified since the last download; nothing imported" if counts["not_modified"]
    return "#{import.origin == 'file' ? 'Nothing imported' : 'Nothing downloaded'}: no active host uses a release in the release table" if counts["no_hosts"]

    releases = (counts["releases"].is_a?(Hash) ? counts["releases"] : {}).sort.select do |_, o|
      o.is_a?(Hash) && (o["outcome"] == "held_back" || o["stored"].to_i.positive? || o["in_file"].to_i.positive?)
    end
    parts = releases.map do |release, o|
      dropped = number_with_delimiter(o["dropped"].to_i)
      if o["outcome"] == "held_back" then "#{release}: held back (#{dropped} of #{number_with_delimiter(o['stored'].to_i)} would be removed)"
      else "#{release}: #{number_with_delimiter(o['in_file'].to_i)} kept#{", #{dropped} removed" if o['dropped'].to_i.positive?}"
      end
    end
    parts << "#{number_with_delimiter(counts['entries'].to_i)} #{'entry'.pluralize(counts['entries'].to_i)} read"
    parts << "#{number_with_delimiter(counts['malformed'].to_i)} malformed" if counts["malformed"].to_i.positive?
    parts.join("; ")
  end

  # "90%" of a release's stored entries.
  def triage_share(part, whole) = whole.to_i.positive? ? "#{(100.0 * part.to_i / whole.to_i).round}%" : "all"

  # "Next refresh in about 4 hours (every 6 hours, after the advisory feed)". schedule: TriageDataSources.schedule;
  # next_at: TriageDataSources.next_refresh.
  def triage_refresh_text(schedule, next_at, now = Time.current)
    return "Not scheduled in this environment" unless schedule && next_at

    interval, after = schedule
    "Next refresh in #{distance_of_time_in_words(now, next_at)} (every #{human_duration(interval)}#{', after the advisory feed' if after})"
  end

  private

  def triage_line(finding, entry, triage, page:)
    ubuntu = triage.tracker == UbuntuTriage::TRACKER
    why = if ubuntu then triage_ubuntu_why(finding, entry, triage, page:)
    elsif page == :package then triage_package_why(finding, entry, triage)
    else triage_tab_why(finding, entry, triage)
    end
    summary = ubuntu ? triage_ubuntu_summary(entry, triage.release) : triage_summary(entry, triage.release)
    tag.span(class: "triage") do
      safe_join([ tag.span("#{DebianTriage::Trackers.label(triage.tracker)}:", class: "who"), " ", summary,
                  (tag.span(safe_join(why, " "), class: "why") if why.any?) ].compact)
    end
  end

  def triage_unavailable(why, tracker = DebianTriage::TRACKER)
    tag.span(safe_join([ "#{DebianTriage::Trackers.label(tracker)} triage not available", tag.span(why, class: "why") ]), class: "triage na")
  end

  def triage_unavailable_why(finding, triage, page:, status:, os:)
    case triage.reason
    when "unmapped_release" then "This host's release (#{triage_os_name(os)}) is not mapped to a tracker release yet."
    when "not_available" then "This server has no triage source for #{DebianTriage::Trackers.label(triage.tracker)} yet."
    when "source_off" then "The #{DebianTriage::Trackers.words(triage.tracker)[:heading]} import is turned off on this server."
    when "never_imported" then "#{triage_data_name(triage.tracker)} has not been imported yet."
    when "stale" then "#{triage_data_name(triage.tracker)} is older than #{triage_hours} (last imported #{utc(status&.updated_at) || 'never'})."
    when "no_cve" then "#{page == :package ? finding.advisory.advisory_id : 'This advisory'} names no CVE, so there is nothing to look up."
    when "backport" then triage.detail # #274: the release's triage is about its own package, not a backport
    else "#{triage_tracker_name(triage.tracker).upcase_first} has no entry for #{triage.cve_ids.to_sentence(two_words_connector: ' or ', last_word_connector: ', or ')} in #{triage.release}."
    end
  end

  # "The tracker data" (Debian's words, unchanged), "Ubuntu's triage data".
  def triage_data_name(tracker) = tracker == UbuntuTriage::TRACKER ? "Ubuntu's triage data" : "The tracker data"

  # "the tracker" (Debian's words, unchanged), "Ubuntu's triage".
  def triage_tracker_name(tracker) = tracker == UbuntuTriage::TRACKER ? "Ubuntu's triage" : "the tracker"

  # Under a Ubuntu line: which CVE it is for, "Fix needs Ubuntu Pro." on a fix in an ESM pocket, an ignored row's reason
  # (VEX's free text, quoted and cut at TRIAGE_NOTE_MAX), and on the package page Ubuntu's CVE page.
  def triage_ubuntu_why(finding, entry, triage, page:)
    why = []
    why << (page == :package ? "#{entry.cve_id}." : "For #{entry.cve_id}.") if triage_cve_named?(finding, entry)
    note = triage_pro_note(entry, triage)
    why << note if note
    why << safe_join([ "Ubuntu's reason: ", tag.q(triage_note(entry.reason), class: "note") ]) if entry.status == "ignored" && entry.reason.present?
    url = UbuntuTriage.cve_url_for(entry.cve_id) if page == :package
    why << link_to("Ubuntu's page for #{entry.cve_id}", url, rel: "noopener noreferrer", target: "_blank") if url
    why
  end

  # What a fix in an ESM pocket the host does not read needs: Ubuntu Pro on a host without it, the service on a Pro host
  # that lacks it (review of #460; words.html: "No security fix for this host without esm-apps"). None when the host
  # reads the pocket.
  def triage_pro_note(entry, triage)
    service = entry.pro_pocket
    return nil unless entry.status == "released" && service && !triage.pockets.include?(entry.release)

    triage.pockets.any? { |pocket| UbuntuTriage.pro_pocket(pocket) } ? "Fix needs #{service}." : "Fix needs Ubuntu Pro."
  end

  # Which CVE a line is for, when the advisory is not that CVE's own record (a DSA, DLA or USN; AdvisoryCves).
  def triage_cve_named?(finding, entry) = !AdvisoryCves.own_record?(finding.advisory.advisory_id, entry.cve_id)

  def triage_fixed_version(entry) = entry.fixed_version.presence && entry.fixed_version != "0" ? entry.fixed_version : nil

  def triage_active?(finding) = finding.state != "resolved"

  # Under the advisory on the tab, which shows open and reopened rows only (T5).
  def triage_tab_why(finding, entry, triage)
    why = []
    why << "For #{entry.cve_id}." if triage_cve_named?(finding, entry)
    if !entry.no_dsa && entry.status == "open" && entry.urgency == "unimportant"
      why << "Debian's urgency for this release. The installed version is still in the affected range."
    end
    why << triage_version_why(finding, entry) if entry.status == "resolved"
    why.compact
  end

  # The package page's column: the explanation, the scope (T6), and the tracker's page. Shown on every row as
  # today's note (T5); on a resolved row it never explains why the finding resolved.
  def triage_package_why(finding, entry, triage)
    release = triage.release
    why = []
    why << "#{entry.cve_id}." if triage_cve_named?(finding, entry)
    if entry.status == "resolved"
      why << triage_version_why(finding, entry)
    elsif entry.no_dsa
      why << case entry.no_dsa_reason
      when "postponed" then "Debian's security team has postponed the fix for this in #{release} to a later update or point release."
      when "ignored" then "Debian's security team does not plan to fix this in #{release}."
      else "Debian's security team plans no security update (DSA) for this in #{release}#{" and expects the fix in the next #{release} point release" if entry.next_point_update}."
      end
      if triage_active?(finding)
        why << (entry.next_point_update ? "Until then the installed version is still in the affected range." : "The installed version is still in the affected range.")
      end
    elsif entry.urgency == "unimportant"
      why << "Debian's urgency for #{release}; it does not say the package is unaffected."
    end
    why << "Scope: #{entry.scope}." if entry.scope.present?
    url = DebianTriage.tracker_url_for(entry.cve_id) if triage.tracker == DebianTriage::TRACKER # Debian's page, for Debian's lines only
    why << link_to("Debian's page for #{entry.cve_id}", url, rel: "noopener noreferrer", target: "_blank") if url
    why.compact
  end

  # Why a finding Debian lists as resolved is still open: only for open and reopened findings.
  def triage_version_why(finding, entry)
    return nil unless triage_active?(finding)

    installed = tag.span(finding.installed_version, class: "mono")
    fixed = triage_fixed_version(entry)
    # As matching compares it: bpftool 7.5.0+6.12.48-1 as linux 6.12.48-1 (#465). The page shows it as dpkg reports it.
    compared = fixed && SignedSources.compared_version(finding.ecosystem, finding.package, finding.source, finding.installed_version)
    older = compared && PackageVersions::SCHEMES.key?(Ecosystems::MANAGERS[finding.ecosystem]) &&
            PackageVersions.for(Ecosystems::MANAGERS[finding.ecosystem]).compare(compared, fixed) == -1
    if older
      safe_join([ "This host has ", installed, ", so the finding stays open." ])
    else
      safe_join([ "This host has ", installed, "; the finding stays open while the advisory data's affected range includes it." ])
    end
  end
end
