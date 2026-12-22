# CIS-aligned rules (P2-S04, FR-2.2). Imports are audited with the system actor; the dashboard upload (P2-D06)
# uses the same import with the operator as actor.
namespace :rules do
  desc "Import CIS-aligned rules from a YAML or JSON file: FILE=rules.yml [DISABLE_MISSING=1]"
  task import: :environment do
    path = ENV.fetch("FILE") { abort "Usage: bin/rails rules:import FILE=rules.yml [DISABLE_MISSING=1]" }
    text = begin
      # Only one byte past the limit, so an oversized file is refused without reading it all (review of #101).
      File.open(path, "rb") { |file| file.read(CisRules::RuleFile::MAX_BYTES + 1) || "" }.force_encoding(Encoding::UTF_8)
    rescue SystemCallError => e
      abort "Cannot read #{path}: #{e.message}"
    end
    result = CisRules::Import.call(text, actor: Audit::SYSTEM, disable_missing: ENV["DISABLE_MISSING"] == "1", source: "rules_import")
    abort "#{path} was not imported; nothing changed. #{result.errors.size} problem(s):\n  #{result.errors.join("\n  ")}" unless result.ok?

    %i[created versioned unchanged enabled disabled].each do |name|
      keys = result.public_send(name)
      puts "#{name.to_s.capitalize}: #{keys.size}#{": #{keys.join(', ')}" if keys.any? && name != :unchanged}"
    end
  end

  desc "List rules: key, current version, enabled, severity, and fact"
  task list: :environment do
    rules = CisRule.includes(:current_version).order(:key)
    puts "No rules. Import some with rules:import FILE=..." if rules.none?
    rules.each do |rule|
      version = rule.current_version
      puts [ rule.key, "v#{version.version}", rule.enabled ? "enabled" : "disabled", version.severity, version.fact ].join("  ")
    end
  end

  desc "Delete stored CIS results of rules that cannot apply to their host (UB-CIS-SKIP, after the upgrade): [AFTER=host id]"
  task prune_stale_results: :environment do
    result = CisEvaluation::StaleRows.run!(after: ENV.fetch("AFTER", "0").to_i)
    puts "Deleted #{result.deleted} stale results in #{result.batches} batches#{"; #{result.skipped} busy hosts skipped, run again" if result.skipped.positive?}."
  end

  # UB-CIS-COUNTS (#415, docs/operations/cis-rules.md): the rules list's per-rule fleet counts.
  desc "Count again every rule's fleet counts from the CIS results (after a restore or bulk load with triggers off)"
  task rebuild_counts: :environment do
    result = begin
      CisRuleCounts.rebuild!
    rescue CisRuleCounts::Busy => e
      abort "Not rebuilt: #{e.message}."
    end
    puts "Counted the CIS results of #{result.hosts} hosts in #{result.batches} batches#{"; busy hosts left, run rules:backfill_counts" unless result.done}."
  end

  desc "Finish counting the hosts the upgrade's backfill has not reached yet"
  task backfill_counts: :environment do
    result = CisRuleCounts.backfill!
    puts result.done ? "Every host is counted (#{result.hosts} now)." : "Counted #{result.hosts} hosts; busy hosts left, run it again."
  end

  desc "Heal the rules list's fleet counts from the CIS results now, as the daily job does (reads every result)"
  task reconcile_counts: :environment do
    result = CisRuleCounts.reconcile!
    abort "The counts are being backfilled; nothing to reconcile until it ends (CisRuleCountsBackfillJob enqueued)." if result.skipped
    puts "Synced #{result.synced} host keys; corrected #{result.corrected.size} counts.#{" #{result.busy} busy hosts left for the next run." if result.busy.positive?}"
  end

  desc "Compare the rules list's fleet counts with a count from the CIS results (reads every result)"
  task check_counts: :environment do
    differences = CisRuleCounts.differences
    abort "The counts are being backfilled; the rules list counts from the CIS results until it ends." if differences.nil?
    abort "#{differences.size} counts differ ([rule, version, result, os, version, reported] => [kept, counted]); run rules:reconcile_counts:\n  " \
          "#{differences.first(20).map { |key, values| "#{key.inspect} => #{values.inspect}" }.join("\n  ")}" if differences.any?
    puts "The fleet counts match the CIS results."
  end
end
