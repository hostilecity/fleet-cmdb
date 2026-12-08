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
    before = CisEvaluation::StaleRows.count
    result = CisEvaluation::StaleRows.run!(after: ENV.fetch("AFTER", "0").to_i)
    puts "Deleted #{result.deleted} of #{before} stale results in #{result.batches} batches#{"; #{result.skipped} busy hosts skipped, run again" if result.skipped.positive?}."
  end
end
