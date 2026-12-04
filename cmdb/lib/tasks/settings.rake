# Settings an operator can change before the dashboard settings page exists (P1-S09). Changes are audited
# with the system actor.
namespace :settings do
  desc "Show the current settings"
  task show: :environment do
    Setting::DEFINITIONS.each_key { |key| puts "#{key} = #{Setting.get(key)}" }
  end

  desc "Set the liveness thresholds in minutes: ONLINE_MINUTES=3 STALE_MINUTES=15"
  task liveness: :environment do
    Setting.update_liveness_thresholds!(online_minutes: ENV.fetch("ONLINE_MINUTES"), stale_minutes: ENV.fetch("STALE_MINUTES"), actor: Audit::SYSTEM)
    thresholds = Setting.liveness_thresholds
    puts "Online under #{thresholds[:online].in_minutes.to_i} minutes, stale under #{thresholds[:stale].in_minutes.to_i}, offline after that."
  rescue KeyError
    abort "Usage: bin/rails settings:liveness ONLINE_MINUTES=3 STALE_MINUTES=15"
  rescue Setting::Invalid => e
    abort "Not changed: #{e.message}"
  end

  desc "Set after how many days offline a host is flagged Likely terminated (#343): DAYS=7, or DAYS=0 to turn the flag off"
  task likely_terminated: :environment do
    Setting.update_likely_terminated_days!(ENV.fetch("DAYS"), actor: Audit::SYSTEM)
    after = Setting.likely_terminated_after
    puts after ? "An offline host is flagged Likely terminated after #{after.in_days.to_i} days without a heartbeat. Nothing is retired automatically." : "The Likely terminated flag is off."
  rescue KeyError
    abort "Usage: bin/rails settings:likely_terminated DAYS=7 (or DAYS=0 to turn the flag off)"
  rescue Setting::Invalid => e
    abort "Not changed: #{e.message}"
  end

  desc "Set how many days snapshots, report ids, and status events are kept: DAYS=90"
  task retention: :environment do
    Setting.update_retention_days!(ENV.fetch("DAYS"), actor: Audit::SYSTEM)
    puts "Snapshots and status events are kept for at least #{Setting.get('retention.days')} days, report ids for at least 7. Audit entries are never pruned."
  rescue KeyError
    abort "Usage: bin/rails settings:retention DAYS=90"
  rescue Setting::Invalid => e
    abort "Not changed: #{e.message}"
  end

  desc "Set how many days findings of removed packages are kept after they were resolved: DAYS=90, or DAYS= to follow retention.days"
  task removed_findings_retention: :environment do
    Setting.update_removed_retention_days!(ENV.fetch("DAYS"), actor: Audit::SYSTEM)
    own = Setting.get("vulnerabilities.removed_retention_days")
    puts "Findings of removed packages are deleted #{Setting.removed_findings_retention.in_days.to_i} days after they were resolved " \
         "(#{own ? 'their own setting' : 'following retention.days'}), unless an operator decision names their host and advisory."
  rescue KeyError
    abort "Usage: bin/rails settings:removed_findings_retention DAYS=90 (or DAYS= to follow retention.days)"
  rescue Setting::Invalid => e
    abort "Not changed: #{e.message}"
  end

  desc "Set the vulnerability badge settings in days: REPORT_DAYS=3 (package report age) GRACE_DAYS=7 (a run's grace); either may be left out"
  task vulnerability_badges: :environment do
    days = { report_max_age: ENV["REPORT_DAYS"], run_grace: ENV["GRACE_DAYS"] }.compact
    abort "Usage: bin/rails settings:vulnerability_badges REPORT_DAYS=3 GRACE_DAYS=7" if days.empty?

    Setting.update_vulnerability_badges!(actor: Audit::SYSTEM, **days)
    badges = Setting.vulnerability_badges
    puts "Badges and runs are withheld when the last package report is older than #{badges[:report_max_age].in_days.to_i} days; " \
         "a run is kept through a new fixable critical for #{badges[:run_grace].in_days.to_i} days."
  rescue Setting::Invalid => e
    abort "Not changed: #{e.message}"
  end
end
