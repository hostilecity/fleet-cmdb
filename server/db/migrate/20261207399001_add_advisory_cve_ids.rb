# The SQL side of the one CVE id rule (UB-CVE-IDS, ADR 0036 section 4): advisory_cve_ids(advisory_id, aliases), an
# IMMUTABLE function that removes the distribution prefixes in Ecosystems::ADVISORY_PREFIXES (DEBIAN-, UBUNTU-) from
# an advisory's id and every alias, as AdvisoryCves.of does in Ruby. The KEV and EPSS joins, the host tab's EPSS
# filter and the "no security update planned" count read it. It reads no table and writes no row, so the migration
# takes no lock on any table and needs no backfill.
class AddAdvisoryCveIds < ActiveRecord::Migration[8.1]
  def up
    execute Rails.root.join("db/functions/advisory_cve_ids_v01.sql").read
  end

  def down
    execute "DROP FUNCTION advisory_cve_ids(varchar, varchar[])"
  end
end
