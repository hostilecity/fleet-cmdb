# UB-TRIAGE-SOURCE (#385, ADR 0036 section 4, DEC-22): triage_entries and triage_signal_changes take Ubuntu's VEX data
# beside Debian's tracker, with no Debian row rewritten.
#
# - triage_entries gains priority (Ubuntu's, critical to negligible) and reason (VEX's free text after "CVE Notes /
#   justification:"): nullable, no default, so PostgreSQL adds them in the catalog only. Whether a fix needs Ubuntu Pro,
#   and its pocket, are not columns: they are read from release, which holds the pocket ("esm-apps/resolute").
# - triage_entries_status_valid and triage_entries_urgency_valid become per-tracker checks: Debian keeps its statuses and
#   urgencies; Ubuntu has its own statuses, no urgency (its priority has its own column, so Debian's urgency rules never
#   read one), and only Ubuntu has a priority. Each is added NOT VALID, then validated (a scan of the table under the lock
#   this transaction already holds, no rewrite), and the old one dropped.
# - triage_signal_changes gains tracker, set for kind tracker only: the queued tracker rows are Debian's (the only tracker
#   until now), backfilled first, then the check is added NOT VALID and validated. The unique index on (kind, cve_id)
#   becomes (kind, tracker, cve_id) in 20261214385002, built concurrently.
#
# triage_entries holds one Debian release's entries (about 60,000 rows) and triage_signal_changes a day's pending
# changes, so the scans are short; it gives up if a lock is not granted within 3 s, as the other DDL migrations do.
class AddUbuntuToTriageEntries < ActiveRecord::Migration[8.1]
  DEBIAN_STATUSES = %w[open resolved undetermined].freeze
  DEBIAN_URGENCIES = %w[unimportant low medium high end-of-life].freeze
  UBUNTU_STATUSES = %w[needed needs_triage deferred ignored pending released not_affected dne].freeze
  UBUNTU_PRIORITIES = %w[critical high medium low negligible].freeze
  TRACKERS = %w[debian ubuntu].freeze

  CHECKS = {
    "triage_entries_status_by_tracker" =>
      "(tracker = 'debian' AND status IN (#{DEBIAN_STATUSES.map { |s| "'#{s}'" }.join(', ')})) OR " \
      "(tracker = 'ubuntu' AND status IN (#{UBUNTU_STATUSES.map { |s| "'#{s}'" }.join(', ')}))",
    "triage_entries_urgency_by_tracker" =>
      "urgency IS NULL OR (tracker = 'debian' AND urgency IN (#{DEBIAN_URGENCIES.map { |s| "'#{s}'" }.join(', ')}))",
    "triage_entries_priority_by_tracker" =>
      "priority IS NULL OR (tracker = 'ubuntu' AND priority IN (#{UBUNTU_PRIORITIES.map { |s| "'#{s}'" }.join(', ')}))"
  }.freeze
  OLD = {
    "triage_entries_status_valid" => "status IN (#{DEBIAN_STATUSES.map { |s| "'#{s}'" }.join(', ')})",
    "triage_entries_urgency_valid" => "urgency IN (#{DEBIAN_URGENCIES.map { |s| "'#{s}'" }.join(', ')})"
  }.freeze
  SIGNAL_TRACKER = "triage_signal_changes_tracker_valid".freeze

  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :triage_entries, :priority, :string, limit: 16
    add_column :triage_entries, :reason, :string, limit: 512
    CHECKS.each { |name, check| add_valid(:triage_entries, name, check) }
    OLD.each_key { |name| remove_check_constraint :triage_entries, name: }

    add_column :triage_signal_changes, :tracker, :string, limit: 16
    execute "UPDATE triage_signal_changes SET tracker = 'debian' WHERE kind = 'tracker'"
    add_valid(:triage_signal_changes, SIGNAL_TRACKER,
              "(kind = 'tracker') = (tracker IS NOT NULL) AND (tracker IS NULL OR tracker IN (#{TRACKERS.map { |t| "'#{t}'" }.join(', ')}))")
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    remove_check_constraint :triage_signal_changes, name: SIGNAL_TRACKER
    remove_column :triage_signal_changes, :tracker
    execute "DELETE FROM triage_entries WHERE tracker <> 'debian'"
    OLD.each { |name, check| add_check_constraint :triage_entries, check, name: }
    CHECKS.each_key { |name| remove_check_constraint :triage_entries, name: }
    remove_column :triage_entries, :reason
    remove_column :triage_entries, :priority
  end

  private

  def add_valid(table, name, check)
    add_check_constraint table, check, name:, validate: false
    validate_check_constraint table, name:
  end
end
