# Display helpers for the Advisory data sources page and the import result (P2-D06, approved mockups
# data-sources.html and data-sources-import.html).
module DataSourcesHelper
  # "5 minutes": the manual refresh cool-down (P2-S15).
  def cooldown_words = human_duration(Advisories.config.refresh_cooldown.to_i)

  # "Available again in 4 minutes (last refresh 2026-11-07 08:01 UTC)." beside the disabled button.
  def refresh_available_text(at, last_attempt, now = Time.current)
    minutes = ((at - now) / 60.0).ceil
    left = minutes <= 1 ? "in less than a minute" : "in #{minutes} minutes"
    last = last_attempt ? " (last refresh #{utc(last_attempt.started_at)})" : ""
    "Available again #{left}#{last}."
  end

  # "Every 6 hours, up to 5 attempts with backoff".
  def feed_schedule_text(feed)
    return "Not scheduled in this environment; run bin/rails advisories:refresh" unless feed.schedule

    "Every #{human_duration(feed.schedule)}, up to #{feed.attempts} attempts with backoff"
  end

  def import_how(import) = import.origin == "file" ? "File upload" : "Feed refresh"

  # UB-OSV: Debian's panel keeps its ids ("feed", "refresh"), Ubuntu's are suffixed ("feed_ubuntu", "refresh_ubuntu").
  def feed_anchor(key, base = "feed") = key.to_s == "debian" ? base : "#{base}_#{key}"

  # "Debian", "Ubuntu", or a dash for an upload with no record of either feed (or one still queued).
  def import_feed_name(import) = import.feed ? Advisories::Feeds.for(import.feed).name : "—"

  # What a feed's refresh chains after it, in the words of the approved mockup.
  def feed_chain_text(feed)
    then_what = [ (DebianTriage::Trackers.words(feed.key)[:qualifier] if Advisories::ManualRefresh.chains_triage?(feed.key)), ("KEV" if Signals.url_for(Signals::KEV)),
                  ("EPSS" if Signals.url_for(Signals::EPSS)) ].compact
    "Refreshes #{feed.info.name}'s advisories#{", then #{then_what.to_sentence(last_word_connector: ' and ')}" if then_what.any?}."
  end

  # The last full import of a feed in one line: "2026-12-08 09:12 UTC: 24,251 advisories (22,057 Ubuntu 26.04 LTS,
  # 2,487 Ubuntu Pro (ESM) fixes for Ubuntu 26.04 LTS); 54,634 records for other releases skipped; 3 Livepatch notices
  # (LSN) skipped; 0 malformed; 0 oversized".
  def feed_last_full_text(import)
    return "None yet" unless import

    counts = import.counts
    by = counts["by_ecosystem"].to_h.map { |ecosystem, n| "#{number_with_delimiter(n)} #{Ecosystems.display_name(ecosystem) || ecosystem}" }
    parts = [ "#{utc(import.finished_at)}: #{number_with_delimiter(import_imported(import))} #{'advisory'.pluralize(import_imported(import))}#{" (#{by.join(', ')})" if by.size > 1}",
              "#{number_with_delimiter(counts['skipped'].to_i)} records for other releases skipped" ]
    parts << "#{number_with_delimiter(counts['skipped_lsn'].to_i)} Livepatch #{'notice'.pluralize(counts['skipped_lsn'].to_i)} (LSN) skipped" if counts.key?("skipped_lsn")
    oversized = counts["oversized"].to_i
    parts << "#{number_with_delimiter(counts['malformed'].to_i - oversized)} malformed" << "#{number_with_delimiter(oversized)} oversized"
    if (largest = counts["largest_values"].to_i).positive?
      near = largest > Advisories::Import::VALUES_WATCH ? ", near the reader's cap of 1,000,000" : ""
      parts << "largest record about #{number_with_delimiter(largest)} JSON values#{near}"
    end
    parts << import_all_changed_text(import) if import_all_changed_text(import)
    parts.join("; ")
  end

  # An import that changed more than Advisories::Import::Changed::LIMIT sources of an ecosystem (third review of #423):
  # "all packages of Ubuntu 26.04 LTS (resolute) treated as changed (more than 10,000 changed names exceeded the
  # limit)", or nil. Uploads and feed refreshes alike.
  def import_all_changed_text(import)
    all = Array(import.counts["all_changed"])
    return nil if all.empty?

    names = all.map { |ecosystem| Ecosystems.display_name(ecosystem) || ecosystem }.to_sentence
    "all packages of #{names} treated as changed (more than #{number_with_delimiter(Advisories::Import::Changed::LIMIT)} changed names exceeded the limit)"
  end

  # The refused-records error (ADR 0036 honesty rule 9) for one ecosystem, or nil: [heading, detail]. import: the one that
  # refused them; last: whether it is also the feed's last full one. When it is not, the notice names it by its time alone:
  # it may have had no record for the ecosystem either, which is counted for its stored advisories (review of #495).
  def refused_records_notice(ecosystem, refused, import, last: true)
    return nil unless refused.to_i.positive? && import

    own = import.problems.select { |p| Array(p["ecosystems"]).include?(ecosystem) } # only records naming this ecosystem (review of #423)
    # Those that may name any release of the feed (#485) are counted for this one, but not said to name it.
    unreadable = import.counts.dig("unreadable_by_ecosystem", ecosystem).to_i
    full = "full #{import_feed_name(import)} import"
    at = utc(import.finished_at)
    naming = refused - unreadable
    parts = []
    if naming.positive?
      names = own.filter_map { |p| p["id"] || File.basename(p["location"].to_s, ".json").presence }.first(2)
      more = naming - names.size
      listed = names.any? ? " (#{[ *names, ("#{more} more" if more.positive?) ].compact.to_sentence})" : ""
      parts << "#{last ? "The last #{full} (#{at})" : "The #{full} on #{at}"} refused #{pluralize(number_with_delimiter(naming), 'record')} naming " \
               "#{ecosystem}#{listed}, as malformed or over the feed's limits."
    else
      parts << (last ? "The last #{full} was on #{at}." : "This count is from the #{full} on #{at}.")
    end
    parts << "#{pluralize(number_with_delimiter(unreadable), 'record')} could not be read, and may be about any release this feed covers." if unreadable.positive?
    [ "#{pluralize(number_with_delimiter(refused), "#{Ecosystems.display_name(ecosystem) || ecosystem} record")} could not be read; findings may be missing.",
      "#{parts.join(' ')} Hosts' findings for them are missing until a full import reads them. The feed's limits are in docs/operations/configuration.md." ]
  end

  def import_by(import) = import.operator&.display_name || "System"

  IMPORT_LAMPS = { "queued" => [ "Queued", "pending" ], "importing" => [ "Importing", "awaiting" ], "succeeded" => [ "Succeeded", "online" ], "held_back" => [ "Held back", "stale" ],
                   "failed" => [ "Failed", "fail" ] }.freeze

  def import_result_lamp(import)
    word, lamp = IMPORT_LAMPS.fetch(import.state)
    tag.span(word, class: [ "lamp", lamp ])
  end

  # When an import finished, or, while it is in progress, when it was uploaded.
  def import_time(import) = import.finished_at || import.started_at

  # The counts that matter in one line: "38,412 records read: 6 new, 22 changed, 0 withdrawn", with a link to the
  # skipped records when some were malformed.
  def import_summary(import)
    counts = import.counts
    return link_to("Waiting to be imported", advisory_import_path(import)) if import.state == "queued"
    return link_to("Importing now", advisory_import_path(import)) if import.state == "importing"
    if import.state == "held_back"
      withdraw = import.counts["would_withdraw"].values.sum { |w| w["withdraw"].to_i }
      return link_to("Held back: would withdraw #{number_with_delimiter(withdraw)} #{'advisory'.pluralize(withdraw)}; nothing imported", advisory_import_path(import))
    end
    return "Nothing imported: #{import.reason}" if import.state == "failed"
    return "Not modified since the last download; nothing imported" if counts["not_modified"]

    read = "#{number_with_delimiter(counts['records'].to_i)} #{'record'.pluralize(counts['records'].to_i)} read: "
    malformed = counts["malformed"].to_i
    all = ("; #{import_all_changed_text(import)}" if import_all_changed_text(import))
    if malformed.positive?
      safe_join([ read, "#{number_with_delimiter(import_imported(import))} imported, ",
                  link_to("#{number_with_delimiter(malformed)} malformed and skipped", advisory_import_path(import, anchor: "skipped")), all ].compact)
    else
      read + "#{number_with_delimiter(counts['created'].to_i)} new, #{number_with_delimiter(counts['updated'].to_i)} changed, " \
             "#{number_with_delimiter(import_withdrawn(import))} withdrawn#{all}"
    end
  end

  # Records stored or already current: new, changed, and unchanged. Not records for other ecosystems, older than
  # the stored version, repeated, or malformed (review of #129).
  def import_imported(import) = import.counts.values_at("created", "updated", "unchanged").sum(&:to_i)

  # Records of an advisory the file lists more than once: only the newest version of each is counted above.
  def import_repeated(import)
    counts = import.counts
    [ counts["records"].to_i - import_imported(import) - counts.values_at("older", "skipped", "malformed", "skipped_lsn", "other_feed").sum(&:to_i), 0 ].max
  end

  # What re-matching an upload's import does (AdvisoryUploadImportJob#matching): the ecosystems every package of which
  # changed, by name, and the named packages of the others, with the hosts on them (third review of #423).
  def import_matching_text(matching)
    hosts = pluralize(matching["hosts"].to_i, "host")
    packages = matching["packages"].to_i
    all = Array(matching["all"]).map { |ecosystem| Ecosystems.display_name(ecosystem) || ecosystem }
    if all.any?
      named = packages.positive? ? ", and for the #{pluralize(packages, 'changed package')} of the other releases" : ""
      "Findings are matched again for every package of #{all.to_sentence}#{named}, on the #{hosts} in the fleet reading them when the import finished."
    elsif packages.zero? then "No package's advisories changed."
    else "Findings are matched again for the #{pluralize(packages, 'changed package')}, installed on #{hosts} in the fleet when the import finished."
    end
  end

  def import_withdrawn(import) = import.counts["withdrawn"].to_i + import.counts["absent"].to_i

  def import_type_text(import)
    import.full ? "Full import (advisories of its ecosystems that are not in the file are marked withdrawn)" : "Partial import (advisories not in the file are left alone)"
  end
end
