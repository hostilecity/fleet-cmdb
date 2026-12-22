# Advisory data (P2-VULNS, DEC-11): import OSV files by hand, run the scheduled refresh now, and show how
# fresh the data is. Imports are audited with the system actor.
namespace :advisories do
  # FILE, not PATH: shells use PATH.
  # A full import that would withdraw too many advisories is refused with the counts (review of #129), until
  # ALLOW_WITHDRAWALS names them: ALLOW_WITHDRAWALS=Debian:13:41 (ecosystem, colon, count; several separated by commas).
  # FEED (UB-OSV): debian (the default) or ubuntu. A tar.xz archive (Canonical's osv-all.tar.xz) is read by the bounded
  # tar.xz reader with the Ubuntu feed's limits and its 30-minute time limit; only the feed's ecosystems are kept.
  desc "Import OSV advisories from a .json file, a directory of them, a .zip archive, or a .tar.xz archive: [FEED=debian|ubuntu] FILE=... [FULL=1 for a complete data set] [ALLOW_WITHDRAWALS=ecosystem:count,...]"
  task import: :environment do
    path = ENV["FILE"].presence or abort "Usage: bin/rails advisories:import [FEED=ubuntu] FILE=path/to/all.zip [FULL=1] [ALLOW_WITHDRAWALS=Debian:13:41]"
    feed = AdvisoriesTask.feed(ENV["FEED"])
    full = ENV["FULL"] == "1"
    allowed = AdvisoriesTask.allowance(ENV["ALLOW_WITHDRAWALS"])
    source = File.basename(path)
    begin
      reader = Advisories::Feeds.reader(feed, path)
      result = Advisories::Import.new(origin: "file", source:, full:, allowed_withdrawals: allowed, feed: feed.key).call(reader, time_limit: feed.time_limit)
    rescue Advisories::Unreadable => e
      Advisories::Import.record_failure(origin: "file", source:, full:, reason: e.message, feed: feed.key)
      abort "Nothing imported: #{e.message}"
    rescue Advisories::Import::WithdrawalsRefused => e
      Advisories::Import.record_held_back(e, origin: "file", source:, full:, feed: feed.key)
      abort AdvisoriesTask.refusal(e.withdrawals, "bin/rails advisories:import FEED=#{feed.key} FILE=#{path} FULL=1")
    end
    AdvisoriesTask.print(result.import)
  end

  desc "Refresh advisory data from a configured feed now: [FEED=debian|ubuntu] (FLEET_ADVISORY_FEED_URL, FLEET_UBUNTU_ADVISORY_FEED_URL)"
  # Runs once, without the job's retries; a failure is recorded and audited as the job's last attempt would be.
  task refresh: :environment do
    feed = AdvisoriesTask.feed(ENV["FEED"])
    job = AdvisoryFeedRefreshJob.new
    allowed = AdvisoriesTask.allowance(ENV["ALLOW_WITHDRAWALS"])
    begin
      result = job.perform(kind: "task", allowed_withdrawals: allowed, feed: feed.key) # not limited by the manual refresh cool-down, but starts it (P2-S15)
    rescue StandardError => e
      import = job.give_up(e)
      abort "Refresh failed: #{import.reason}"
    end
    next puts("The #{feed.name} advisory feed is not configured (#{feed.setting} is empty).") unless result

    if (withdrawals = result.import.counts["would_withdraw"])
      abort AdvisoriesTask.refusal(withdrawals, "bin/rails advisories:refresh FEED=#{feed.key}")
    end
    AdvisoriesTask.print(result.import)
  end

  # Debian's triage beside each finding (P2-S16, ADR 0022). An import that would drop more than
  # FLEET_ADVISORY_WITHDRAW_SHARE of a release's stored entries keeps that release's data and prints the counts,
  # until ALLOW_DROPS names them: ALLOW_DROPS=trixie:120 (release, colon, count; several separated by commas).
  # TRACKER= names the tracker (UB-TRACKERS): debian (the default), or ubuntu (UB-TRIAGE-SOURCE: Canonical's vex-all.tar.xz,
  # read by the bounded tar.xz reader with the VEX caps and its 30-minute limit; ALLOW_DROPS names pockets,
  # esm-apps/resolute:40).
  desc "Import a distribution's triage from a file: FILE=... [TRACKER=debian|ubuntu] [ALLOW_DROPS=release:count,...]"
  task triage_import: :environment do
    tracker = AdvisoriesTask.tracker!(ENV["TRACKER"])
    path = ENV["FILE"].presence or abort "Usage: bin/rails advisories:triage_import FILE=path/to/json [TRACKER=debian|ubuntu] [ALLOW_DROPS=trixie:120]"
    source = File.basename(path)
    importer = tracker == UbuntuTriage::TRACKER ? UbuntuTriage::Import : DebianTriage::Import
    begin
      reader = tracker == UbuntuTriage::TRACKER ? UbuntuTriage.reader(path) : DebianTriage::Reader.new(path)
      import = importer.new(origin: "file", source:, allowed_drops: AdvisoriesTask.allowance(ENV["ALLOW_DROPS"], "ALLOW_DROPS", "trixie:120"),
                            **AdvisoriesTask.growth(tracker)).call(reader)
    rescue Advisories::Unreadable => e
      importer.record_failure(origin: "file", source:, reason: e.message)
      abort "Nothing imported: #{e.message}"
    end
    AdvisoriesTask.print_triage(import, "bin/rails advisories:triage_import#{" TRACKER=#{tracker}" unless tracker == DebianTriage::TRACKER} FILE=#{path}")
  end

  desc "Refresh a distribution's triage now (FLEET_DEBIAN_TRACKER_URL, FLEET_UBUNTU_TRIAGE_URL) [TRACKER=debian|ubuntu] [ALLOW_DROPS=release:count,...]"
  # Runs once, without the job's retries; a failure is recorded and audited as the job's last attempt would be.
  task triage_refresh: :environment do
    tracker = AdvisoriesTask.tracker!(ENV["TRACKER"])
    job = Advisories::ManualRefresh.triage_job(tracker).new
    begin
      import = job.perform(allowed_drops: AdvisoriesTask.allowance(ENV["ALLOW_DROPS"], "ALLOW_DROPS", "trixie:120"), **AdvisoriesTask.growth(tracker))
    rescue StandardError => e
      abort "Refresh failed: #{job.give_up(e).reason}"
    end
    next puts("No #{tracker == UbuntuTriage::TRACKER ? 'Ubuntu triage source' : 'Debian Security Tracker'} is configured (#{DebianTriage::Trackers.words(tracker)[:setting]} is empty).") unless import

    AdvisoriesTask.print_triage(import, "bin/rails advisories:triage_refresh#{" TRACKER=#{tracker}" unless tracker == DebianTriage::TRACKER}")
  end

  desc "Show how fresh each ecosystem's advisory data and each tracker's triage of each release is"
  task status: :environment do
    max_age = Advisories.config.max_age
    Advisories::Freshness.statuses.each do |status|
      updated = status.never? ? "never refreshed" : "last updated #{status.updated_at.utc.iso8601}"
      puts "#{status.ecosystem}: #{updated}#{' (older than ' + (max_age / 1.hour).round.to_s + ' hours)' if status.stale}, " \
           "#{AdvisoryPackage.where(ecosystem: status.ecosystem).distinct.count(:advisory_id)} advisories"
    end
    Advisories::Feeds.all.each do |feed|
      last = AdvisoryImport.finished.of_feed(feed.key).order(finished_at: :desc, id: :desc).first
      state = feed.configured? ? "from #{feed.source}" : "turned off (#{feed.setting} is empty)"
      puts "#{feed.name} feed, #{state}: #{last ? "last import #{last.state} #{last.finished_at.utc.iso8601} from #{last.source}#{": #{last.reason}" if last.reason}" : 'never imported'}"
    end
    # Each tracker's (UB-TRACKERS): one this server has no source for says so rather than "never imported".
    DebianTriage::Freshness.statuses.each do |status|
      name = DebianTriage::Trackers.label(status.tracker)
      next puts("#{name} triage, #{status.release}: not available (this server has no triage source for #{name})") if status.stale && !DebianTriage::Trackers.sourced?(status.tracker)

      updated = status.never? ? "never imported" : "last updated #{status.updated_at.utc.iso8601}"
      puts "#{name} triage, #{status.release}: #{updated}#{' (older than ' + (max_age / 1.hour).round.to_s + ' hours)' if status.stale}, " \
           "#{TriageEntry.where(tracker: status.tracker, release: DebianTriage::Freshness.pockets(status.tracker, status.release)).count} entries"
    end
  end
end

module AdvisoriesTask
  module_function

  # TRACKER= of the triage tasks (UB-TRACKERS): empty is Debian's. A tracker the release table may name but this server
  # has no source for (none since UB-TRIAGE-SOURCE), or an unknown one, stops the task saying so.
  def tracker!(value)
    tracker = value.presence || DebianTriage::TRACKER
    abort "TRACKER must be one of #{DebianTriage::Releases::TRACKERS.join(', ')} (got #{tracker.inspect})" unless DebianTriage::Releases::TRACKERS.include?(tracker)
    abort "#{DebianTriage::Trackers.label(tracker)}'s triage is not available: this server has no triage source for it yet" unless DebianTriage::Trackers.sourced?(tracker)

    tracker
  end

  # FEED=debian (the default) or ubuntu.
  def feed(value)
    key = value.presence || "debian"
    abort "FEED must be one of #{Advisories::Feeds::KEYS.join(', ')} (got #{key.inspect})" unless Advisories::Feeds.key?(key)

    Advisories::Feeds.for(key)
  end

  # ALLOW_WITHDRAWALS=Debian:13:41,Other:1:3 => { "Debian:13" => 41, "Other:1" => 3 }. The count follows the last
  # colon, since ecosystem names contain colons.
  # ALLOW_DROPS=trixie:120 => { "trixie" => 120 } in the same way.
  def allowance(value, name = "ALLOW_WITHDRAWALS", example = "Debian:13:41")
    return {} if value.blank?

    value.split(",").to_h do |pair|
      key, _, count = pair.strip.rpartition(":")
      abort "#{name} must be #{name == 'ALLOW_WITHDRAWALS' ? 'ecosystem' : 'release'}:count pairs separated by commas, such as #{example} (got #{pair.strip.inspect})" unless key.present? && count.match?(/\A\d+\z/)

      [ key, Integer(count, 10) ]
    end
  end

  # ALLOW_GROWTH=resolute:40000, Ubuntu's growth guard's confirmation (UbuntuTriage::Import); Debian's import has none.
  def growth(tracker)
    return {} unless tracker == UbuntuTriage::TRACKER

    { allowed_growth: allowance(ENV["ALLOW_GROWTH"], "ALLOW_GROWTH", "resolute:40000") }
  end

  # A triage import's counts; for one held back, the releases that kept their data and the exact allowance.
  def print_triage(import, command)
    counts = import.counts
    return puts("#{import.source}: not modified since the last refresh.") if counts["not_modified"]

    summary = if counts["no_hosts"] then "#{import.source}: #{import.reason}."
    elsif import.tracker == UbuntuTriage::TRACKER
      "#{import.source}: #{counts['documents']} CVE documents (#{counts['skipped_other_releases']} for no kept release, #{counts['skipped_usn']} USN documents skipped), " \
        "#{counts['rows']} rows, #{counts['binary_only']} statements about single binary packages skipped, #{counts['malformed']} malformed."
    else
      "#{import.source}: #{counts['packages']} source packages, #{counts['entries']} entries (#{counts['other_ids']} not CVE ids), " \
        "#{counts['malformed']} malformed, #{counts['other_releases']} for releases no active host reports."
    end
    puts summary
    counts["releases"].each do |release, c|
      puts "  #{release}: #{c['in_file']} entries in the file, #{c['stored']} stored before, #{c['dropped']} dropped, #{c['outcome'].tr('_', ' ')}"
    end
    known = DebianTriage::Releases.trackers.fetch(import.tracker, {}).values
    counts["removed_releases"].each { |release, n| puts "  #{release}: not imported (#{known.include?(UbuntuTriage.release_of(release)) ? 'no active host reports it' : 'no longer in the release table'}), #{n} entries deleted" }
    import.problems.each { |p| puts "  malformed: #{p['package'] || p['location']}#{" #{p['id']}" if p['id']} #{p['problem']}" }
    return unless import.state == "held_back"

    held = counts["releases"].select { |_, c| c["outcome"] == "held_back" }
    drops = held.select { |_, c| c["dropped"].to_i.positive? }.map { |r, c| "#{r}:#{c['dropped']}" }
    growth = held.select { |_, c| c["in_file"].to_i > c["stored"].to_i }.map { |r, c| "#{r}:#{c['in_file'].to_i - c['stored'].to_i}" }
    allow = [ ("ALLOW_DROPS=#{drops.join(',')}" if drops.any?), ("ALLOW_GROWTH=#{growth.join(',')}" if growth.any? && import.tracker == UbuntuTriage::TRACKER) ].compact
    abort "Held back: #{import.reason}.\nIf that is right, run it again with #{allow.join(' ')} #{command}"
  end

  # The refusal with the counts, and the command that allows exactly them.
  def refusal(withdrawals, command)
    lines = withdrawals.map { |ecosystem, w| "  #{ecosystem}: #{w['withdraw']} of #{w['current']} current advisories (#{w['records']} records in the import)" }
    allow = withdrawals.map { |ecosystem, w| "#{ecosystem}:#{w['withdraw']}" }.join(",")
    "Nothing imported: this full import would mark advisories withdrawn, which resolves the findings they produced:\n#{lines.join("\n")}\n" \
      "If that is right, run it again with ALLOW_WITHDRAWALS=#{allow} #{command}"
  end

  def print(import)
    counts = import.counts
    return puts("#{import.source}: not modified since the last refresh.") if counts["not_modified"]

    puts "#{import.source}: #{counts['records']} records, #{counts['created']} added, #{counts['updated']} updated, " \
         "#{counts['unchanged']} unchanged, #{counts['older']} older than stored, #{counts['skipped']} for other ecosystems, " \
         "#{counts['withdrawn'] + counts['absent']} withdrawn, #{counts['malformed']} malformed (#{counts['oversized'].to_i} oversized)" \
         "#{", #{counts['skipped_lsn']} Livepatch notices skipped" if counts['skipped_lsn'].to_i.positive?}."
    puts "#{counts['rejected_urls']} reference URLs were not http or https and were dropped." if counts["rejected_urls"].positive?
    import.problems.each { |p| puts "  malformed: #{p['location']}#{" (#{p['id']})" if p['id']} #{p['problem']}" }
    puts "  (only the first #{Advisories::Import::PROBLEM_LIMIT} are listed)" if counts["malformed"] > import.problems.size
  end
end

namespace :vulnerabilities do
  # After a row is added to config/signed_sources.yml (#270): chunk verdicts are kept until an import changes their
  # sources' advisories, so the new row has no effect until the chunks holding its sources are matched again. PROFILE=
  # (UB-MATCH) limits it to one profile; otherwise each profile gets the sources its family's rows map, and a source no
  # row maps goes to every profile (EvaluationRun::Advisories.matching_scope). A re-match naming both families is
  # superseded only by a later re-match, never by an import (imports are per feed).
  desc "Queue a background re-match of the chunks and hosts holding packages built from SOURCES (comma-separated advisory source names, e.g. SOURCES=linux; " \
       "optionally PROFILE=Debian:13 or Ubuntu:26.04:LTS)"
  task rematch: :environment do
    items = ENV["SOURCES"].to_s.split(",", -1).map(&:strip)
    usage = "Usage: bin/rails vulnerabilities:rematch SOURCES=linux[,shim] [PROFILE=#{Ecosystems.supported.join('|')}] " \
            "(the source package names the advisories use; without PROFILE, every profile whose family's signed-source rows map them, " \
            "and every profile for a source no row maps)"
    abort usage if items.all?(&:empty?)
    abort "SOURCES has an empty name (#{ENV['SOURCES'].inspect}): separate source names with single commas" if items.any?(&:empty?)
    abort "Not a source package name: #{items.grep_v(SignedSources::NAME).join(', ')}" if items.grep_v(SignedSources::NAME).any?
    profile = ENV["PROFILE"].presence
    abort "PROFILE=#{profile} is not a profile of the fleet: use one of #{Ecosystems.supported.join(', ')}" if profile && !Ecosystems.supported.include?(profile)

    sources = items.uniq
    held = PackageChunkEntry.where("COALESCE(source, name) IN (?)", SignedSources.reported(sources, profile)).distinct.pluck(Arel.sql("COALESCE(source, name)"))
    unknown = sources.reject { |source| held.include?(source) || SignedSources.reported([ source ], profile).intersect?(held) }
    warn "Warning: no stored package is built from #{unknown.join(', ')}; check the spelling (the re-match finds nothing to do for it)." if unknown.any?

    scope = EvaluationRun::Advisories.matching_scope(sources, profile:)
    run = EvaluationRun.start!("advisories", scope)
    families = scope["packages"].keys.map { |each| Ecosystems.family(each) }.uniq
    puts "Queued re-match #{run.id} for #{scope['packages'].map { |each, list| "#{list.join(', ')} in #{each}" }.join('; ')}: its progress is on the Data sources page."
    puts "It names more than one distribution, so only a later re-match, never an advisory import, supersedes it." if families.size > 1
  end

  # #274: after a rollback and roll forward, or a change to Ecosystems::BACKPORTS. Only the chunks holding a backport
  # and the hosts on sets holding them, for every backport's source, through the partial index on backports.
  desc "Queue a background re-match of the chunks and hosts holding a backport (trixie-backports packages), and nothing else"
  task rematch_backports: :environment do
    scope = EvaluationRun::Advisories.backports_scope
    abort "No backport is stored: nothing to re-match." if scope.nil?

    run = EvaluationRun.start!("advisories", scope)
    puts "Queued re-match #{run.id} of the backports of #{scope['packages'].values.flatten.uniq.size} sources: its progress is on the Data sources page."
  end

  # VT-BUCKETS #259: the way to re-triage everything by hand, for example after a failed triage run's retry also failed,
  # or after config/triage_applicability.yml changed. Its progress is on the Data sources page.
  desc "Queue a background re-triage of every chunk verdict and every host's findings (normally done when a signal or Debian's triage changes)"
  task triage: :environment do
    run = EvaluationRun.start!("triage", { "reason" => "all" })
    puts "Queued re-triage #{run.id} of every host: its progress is on the Data sources page."
  end

  desc "Validate the triage and Ubuntu Pro fix checks on chunk_matches, vulnerability_findings and advisory_packages (after an upgrade left them NOT VALID on a large database)"
  task validate_triage_checks: :environment do
    puts VulnerabilityTriage::Checks.validate!
  end

  # VT-RISK-PAGE #263 (review of #331, S2): the quick wins' partial index, which 20261202263002 leaves for this task on a
  # findings heap over 2 GB, so its build never runs while the container is not serving. CONCURRENTLY: the server and
  # agents carry on meanwhile.
  desc "Build the quick wins' index on the open Fix available findings, concurrently, with the server up (after an upgrade left it for later)"
  task index_quick_wins: :environment do
    puts VulnerabilityQuickWins.build_index!
  end

  desc "Match every package chunk and host in the fleet against the advisory data again (normally done after each package report and import)"
  task match: :environment do
    outcome = VulnerabilityMatcher.match_again!
    puts "#{outcome.evaluated} hosts evaluated, #{outcome.not_evaluated} not evaluated; " \
         "#{outcome.opened} findings opened, #{outcome.reopened} reopened, #{outcome.resolved} resolved."
  end

  desc "Make the next retention run read every finding of a removed package again from the oldest (after a restore, or findings copied in with old resolution times)"
  task removed_findings_reset: :environment do
    Retention::RemovedFindings.reset!
    puts "The next retention run reads every finding of a removed package from the oldest."
  end
end
