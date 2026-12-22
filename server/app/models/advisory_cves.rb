# The one rule for an advisory's CVE ids (UB-CVE-IDS, ADR 0036 section 4, FR-2.4, FR-2.6): its id and every alias,
# each with a distribution prefix from Ecosystems::ADVISORY_PREFIXES removed (DEBIAN-, UBUNTU-), kept when what is
# left is a CVE id. So a Debian record (DEBIAN-CVE-…), a DSA or DLA (plain CVE aliases), an Ubuntu CVE record
# (UBUNTU-CVE-…) and a USN (whose upstream names UBUNTU-CVE-… ids, stored as aliases) all join KEV, EPSS, the
# distribution's triage and decisions by the same CVE ids. Every caller reads this module, in Ruby or through the SQL
# function advisory_cve_ids (db/functions/advisory_cve_ids_v01.sql), which applies the same rule; a spec checks that
# the two agree.
#
#   AdvisoryCves.of("USN-8477-1", ["UBUNTU-CVE-2026-5704", "LP-123"])  # => ["CVE-2026-5704"]
#   AdvisoryCves.forms("CVE-2026-5704")  # => ["CVE-2026-5704", "DEBIAN-CVE-2026-5704", "UBUNTU-CVE-2026-5704"]
module AdvisoryCves
  # The ids that join KEV, EPSS and the triage sources. The trackers' other ids ("TEMP-0000000-ABCDEF") are not CVEs.
  PATTERN = /\ACVE-\d{4}-\d{4,19}\z/

  PREFIX = /\A(?:#{Ecosystems::ADVISORY_PREFIXES.map { |p| Regexp.escape(p) }.join('|')})/

  # The SQL function applying this rule: advisory_cve_ids(advisory_id, aliases) returns the sorted, distinct CVE ids.
  FUNCTION = "advisory_cve_ids".freeze

  module_function

  # The sorted, distinct CVE ids of an advisory id and its aliases.
  def of(advisory_id, aliases) = [ advisory_id, *aliases ].filter_map { |id| cve(id) }.uniq.sort

  # The CVE id an advisory id or alias names, with its distribution prefix removed, or nil.
  def cve(id)
    stripped = id.to_s.sub(PREFIX, "")
    stripped if stripped.match?(PATTERN)
  end

  # Every id or alias that names the CVE: itself, and itself after each distribution prefix. The inverse of cve, for
  # finding the advisories that name a CVE by their unique advisory_id index and the GIN index on aliases.
  def forms(cve) = [ cve, *Ecosystems::ADVISORY_PREFIXES.map { |prefix| "#{prefix}#{cve}" } ]

  # Whether the advisory is the CVE's own record (DEBIAN-CVE-… or UBUNTU-CVE-… for that CVE), rather than a DSA, DLA
  # or USN naming it among others.
  def own_record?(advisory_id, cve) = Ecosystems::ADVISORY_PREFIXES.any? { |prefix| advisory_id == "#{prefix}#{cve}" }

  # SQL for the CVE ids of an advisory's columns, as a varchar[]: advisory_cve_ids(advisories.advisory_id, advisories.aliases).
  def sql(table = "advisories") = "#{FUNCTION}(#{table}.advisory_id, #{table}.aliases)"

  # SQL for the forms of a CVE id held in a SQL expression (a column or a parameter), as a varchar[]:
  # ARRAY[k.cve_id, 'DEBIAN-' || k.cve_id, ...]. The prefixes are constants of capital letters and "-".
  def forms_sql(expression)
    prefixes = Ecosystems::ADVISORY_PREFIXES.map do |prefix|
      raise ArgumentError, "unsafe advisory prefix #{prefix}" unless prefix.match?(/\A[A-Z]+-\z/)

      "'#{prefix}' || #{expression}"
    end
    "ARRAY[#{[ expression, *prefixes ].join(', ')}]::varchar[]"
  end

  # The fragments the SQL sites interpolate, as constants, so brakeman and a reader can see that nothing reaches them
  # from a request: advisory_cve_ids(advisories.advisory_id, advisories.aliases), and the same for the alias a.
  ADVISORIES_SQL = sql.freeze
  A_SQL = sql("a").freeze
end
