# UB-MATCH (#383, ADR 0036 section 3 and Amendment 1): a verdict on the standard Ubuntu profile keeps the Ubuntu Pro fix
# the same advisory names for its source, beside the verdict, never as its fix.
#
# - chunk_matches.pro_fixed_version: the fix of the Ubuntu:Pro:26.04:LTS entry for the verdict's source, or NULL when
#   there is none (every Debian verdict). It is never fixed_version, never counts as fixable and never resolves a
#   finding.
# - chunk_matches.pro_pocket: where that fix is published, read from the Pro entry's purl ("esm-infra", "esm-apps", or
#   "other" for any other pocket), NULL with no pro_fixed_version or when the entry has no distro qualifier. "other" and
#   NULL are never a host's fix on any profile (Amendment 1, A1).
# - advisory_packages.pocket: the same pocket for an entry of an ecosystem read for Pro fixes, as the importer reads it
#   from the record; NULL for every other ecosystem. Stored Pro rows read NULL until the next import of their record:
#   Advisories::Import refills a record whose stored pockets differ (docs/operations/upgrades.md).
#
# Nullable columns with no default rewrite no row. The checks are added NOT VALID, so adding them reads no row of
# chunk_matches, the largest table matching writes; every row written from now on is checked, and every row already
# there has both columns NULL, which passes; 20261214383003 validates them (review of #461, S1). Each ALTER takes a
# short ACCESS EXCLUSIVE lock and gives up after 3 s.
class AddProFixToChunkMatches < ActiveRecord::Migration[8.1]
  POCKETS = "('esm-infra', 'esm-apps', 'other')".freeze

  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :chunk_matches, :pro_fixed_version, :string, limit: 256
    add_column :chunk_matches, :pro_pocket, :string, limit: 16
    add_check_constraint :chunk_matches, "pro_pocket IS NULL OR (pro_fixed_version IS NOT NULL AND pro_pocket IN #{POCKETS})",
                         name: "chunk_matches_pro_pocket_valid", validate: false
    add_column :advisory_packages, :pocket, :string, limit: 16
    add_check_constraint :advisory_packages, "pocket IS NULL OR pocket IN #{POCKETS}", name: "advisory_packages_pocket_valid", validate: false
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    remove_column :advisory_packages, :pocket
    remove_column :chunk_matches, :pro_pocket
    remove_column :chunk_matches, :pro_fixed_version
  end
end
