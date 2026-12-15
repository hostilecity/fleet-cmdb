# Validates the two checks 20261214383001 added NOT VALID (review of #461, S1), as 20261121259003 did for the triage
# checks: every row written before them has the new columns NULL, which passes, so this only proves it and makes the
# checks hold for every row. VALIDATE CONSTRAINT takes SHARE UPDATE EXCLUSIVE, so imports and matching keep writing
# while it scans; at container start it runs only on tables of at most VulnerabilityTriage::Checks::INLINE_BYTES of heap
# (chunk_matches grows with distinct chunks, not hosts, and advisory_packages is about 100 MB). A larger one is left
# NOT VALID, new rows checked all the same, and bin/rails vulnerabilities:validate_triage_checks validates it with the
# server up (docs/operations/upgrades.md).
#
# Only these two (verification of #461, S1): it never adds a missing check back, so it never runs the triage checks'
# whole-table cleanup of vulnerability_findings nor takes an ACCESS EXCLUSIVE lock at container start, even on a server
# whose #277 checks were dropped by hand for a rollback. The rake task looks after every check.
class ValidateProFixChecks < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up
    VulnerabilityTriage::Checks.validate!(inline: true, checks: VulnerabilityTriage::Checks::PRO, restore: false).each { |line| say(line, true) }
  end

  def down
    # Nothing to undo: 20261214383001's down drops the checks with their columns.
  end
end
