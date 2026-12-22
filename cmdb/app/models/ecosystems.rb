# Which advisory ecosystem a host's distribution belongs to (DEC-01, DEC-11, P2-S11, DEC-36). Advisories are scoped to
# a distribution release ("Debian:13", "Ubuntu:26.04:LTS" in OSV), and a host is matched only against its own release's
# data, from the os id and version_id its inventory reports. The table is the fleet profile: adding a distribution or
# release here needs a new decision (DEC-01; DEC-36 added Ubuntu 26.04 LTS on 2026-12-07). The importer keeps only the
# ecosystems some matching profile reads (PROFILES).
module Ecosystems
  # [os id, version_id] => the host's matching profile (DEC-01, DEC-36). version_id is matched exactly, never parsed as a
  # number, so "26.10" and "24.04" are not in the profile (HostContext's unmapped_distribution).
  TABLE = { [ "debian", "13" ] => "Debian:13", [ "ubuntu", "26.04" ] => "Ubuntu:26.04:LTS" }.freeze

  # Matching profiles (ADR 0036 section 3, Amendment 1). A host is matched against one profile; its key is stored as the
  # ecosystem of the host's evaluation and of chunk evaluations, verdicts and locks. Each profile reads these OSV
  # ecosystems, each in one role:
  # - verdicts: the advisories whose ranges give the profile's verdicts and fixes. Exactly one, listed first.
  # - backports: read only for the release's backports (BACKPORTS, #274, #304).
  # - pro_fix: read only for the Ubuntu Pro fix beside a verdict (UB-MATCH's pro_fixed_version and pro_pocket), never a
  #   verdict or a fix.
  # - pro: the Pro entry decides where it has one in an enabled pocket ("pockets"), otherwise the verdicts entry (UB-PRO,
  #   VulnerabilityMatcher::Chunks.pro_layer). A Pro fix in any other pocket is read as pro_fix: beside the verdict only.
  # Every place where a profile meets an ecosystem reads this table: VulnerabilityMatcher::Chunks.touches and restamp!,
  # AdvisoryImport.covering, HostContext's "no advisory data", Advisories::Freshness, HostComplianceRead's
  # advisory_data_stale, and SignedSources (by "family"). "feed" names the advisory feed the profile's data comes from.
  # A profile key is its verdicts ecosystem (the standard profiles, which coincide with their OSV name on purpose), or
  # "<verdicts ecosystem>+<suffix>", which is never an OSV ecosystem name and which no profile reads (check!, at boot). A
  # host has a +pro key only on its Ubuntu Pro evidence (ProEvidence, UB-PRO #389).
  PROFILES = {
    "Debian:13" => { "family" => "Debian", "feed" => "debian",
                     "reads" => { "Debian:13" => "verdicts", "Debian:14" => "backports", "Debian:15" => "backports" } },
    "Ubuntu:26.04:LTS" => { "family" => "Ubuntu", "feed" => "ubuntu",
                            "reads" => { "Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:Pro:26.04:LTS" => "pro_fix" } },
    "Ubuntu:26.04:LTS+pro" => { "family" => "Ubuntu", "feed" => "ubuntu", "pockets" => %w[esm-infra esm-apps],
                                "reads" => { "Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:Pro:26.04:LTS" => "pro" } },
    "Ubuntu:26.04:LTS+pro-infra" => { "family" => "Ubuntu", "feed" => "ubuntu", "pockets" => %w[esm-infra],
                                      "reads" => { "Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:Pro:26.04:LTS" => "pro" } },
    "Ubuntu:26.04:LTS+pro-apps" => { "family" => "Ubuntu", "feed" => "ubuntu", "pockets" => %w[esm-apps],
                                     "reads" => { "Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:Pro:26.04:LTS" => "pro" } }
  }.freeze

  ROLES = %w[verdicts backports pro_fix pro].freeze
  POCKETS = %w[esm-infra esm-apps].freeze
  # The values a profile's "family" (SignedSources' table key) and "feed" (Advisories::Freshness::FEEDS, a subset) may
  # take: a typo would otherwise drop a profile from freshness or from its signed sources without a word (check!).
  FAMILIES = %w[Debian Ubuntu].freeze
  FEEDS = %w[debian ubuntu].freeze

  # Backports (#274, ADR 0011; the owner chose matching them against the release they are built from on 2026-11-23). A
  # package from the release's backports suite (trixie-backports) is not the release's own: Debian builds it from the
  # next release's version (forky's) with "~bpo<release>+<n>" appended, the security tracker does not cover it for the
  # release, and the release's advisories follow the release's own series (6.12 for trixie's kernel). OSV lists the
  # ~bpo13 builds under Debian:14. A package whose version has the marker is also matched against that ecosystem's
  # advisories, at its own version, once its data is complete here (Backports.data?), and still against its own
  # release's; VulnerabilityMatcher::Chunks.backport_verdict and VulnerabilityMatcher#resolved say how. The marker is
  # the release's number, so a bookworm backport left on a trixie host (~bpo12, built from trixie's version) is matched
  # as trixie's own.
  #
  # Sloppy backports (#304). Once forky is released, Debian starts trixie-backports-sloppy: builds of the then testing
  # release's (Debian 15's) versions for trixie. They carry the same ~bpo13+ marker (Debian's backports name a build
  # "~bpo${release}+${build}" for the release it is built for, and buster-backports-sloppy's builds from bookworm were
  # ~bpo10+1, as buster-backports' builds from bullseye), and dpkg records no suite, so a version cannot tell the two
  # apart. The version order does (owner decision of 2026-11-23 on PR #309): once a new stable release is out, Debian
  # refuses uploads to the old backports suite "with versions greater than in new stable or new stable-security", and
  # newer builds go to sloppy (backports.debian.org/Contribute). So a backport whose version sorts above forky's
  # version of its source (BackportSourceVersion, from the security tracker) is a sloppy build, and is matched against
  # Debian:15 as well as Debian:14; one at or below it, against Debian:14 only. When forky's version of the source is not
  # known, it is matched against both, which only adds findings (Backports.releases_for). OSV has Debian:15 data only
  # once Debian 15 is testing, that is after forky's release, so until then this matches as before.
  #   ecosystem => { "marker" => what its backports' versions contain, "from" => the ecosystem they are built from,
  #                  "sloppy" => the one its backports-sloppy builds are built from after "from" is released,
  #                  "tracker" => the security tracker's name for each of those releases }
  BACKPORTS = { "Debian:13" => { "marker" => "~bpo13+", "from" => "Debian:14", "sloppy" => "Debian:15",
                                 "tracker" => { "Debian:14" => "forky", "Debian:15" => "duke" } } }.freeze


  # Ubuntu has no row (ADR 0036 section 5): its version convention cannot tell a backport from other updates, so a
  # package from resolute-backports is matched as the release's own, and the baseline keeps that suite off.

  # The package manager whose version order each ecosystem's ranges use (PackageVersions). A profile key that is not an
  # ecosystem uses its verdicts ecosystem's (manager).
  MANAGERS = { "Debian:13" => "dpkg", "Debian:14" => "dpkg", "Debian:15" => "dpkg",
               "Ubuntu:26.04:LTS" => "dpkg", "Ubuntu:Pro:26.04:LTS" => "dpkg" }.freeze

  # What the dashboard calls each ecosystem beside its OSV name (P2-D06). A profile key that is not an ecosystem reads as
  # its verdicts ecosystem's name (display_name; the pages add "(Pro)" to a fix, never to a distribution: UB-PRO).
  NAMES = { "Debian:13" => "Debian 13 (trixie)", "Debian:14" => "Debian 14 (forky)", "Debian:15" => "Debian 15 (duke)",
            "Ubuntu:26.04:LTS" => "Ubuntu 26.04 LTS (resolute)", "Ubuntu:Pro:26.04:LTS" => "Ubuntu Pro (ESM) fixes for Ubuntu 26.04 LTS" }.freeze

  # The fleet views' name for each distribution in the fleet profile (UB-DASH, review of #420; approved mockups
  # ubuntu/fleet.html and risk.html): codename-free, so every Ubuntu:26.04:LTS key, the +pro ones too, counts under one
  # name (distribution_name). The fleet list's Distribution column and filter, the Compliance page's, the per-distribution
  # totals, the freshness line and the quick wins use it; NAMES keeps the codename for Data sources and the triage words.
  DISTRIBUTION_NAMES = { "Debian:13" => "Debian 13", "Ubuntu:26.04:LTS" => "Ubuntu 26.04 LTS" }.freeze
  # A summary's distribution for a host whose release is outside the fleet profile (the SQL function host_distribution,
  # which says TABLE again: a spec checks that they agree). A host whose inventory names no os has none (NULL).
  DISTRIBUTION_OTHER = "other".freeze

  # The prefixes a distribution puts before a CVE id to name its own record of that CVE (DEBIAN-CVE-2026-1234,
  # UBUNTU-CVE-2026-1234), in advisory ids and in aliases (ADR 0036 section 4, UB-CVE-IDS). AdvisoryCves removes them
  # to find an advisory's CVE ids, and the SQL function advisory_cve_ids does the same (a spec checks they agree, so
  # a change here needs a new version of that function).
  ADVISORY_PREFIXES = %w[DEBIAN- UBUNTU-].freeze

  module_function

  # The profiles a host's os maps to (TABLE): the standard profile of each release in the fleet profile.
  def supported = TABLE.values

  # Not "name", which would hide Module#name (Rails and stub_const call it). A profile key reads as its distribution.
  def display_name(ecosystem) = NAMES.fetch(ecosystem) { NAMES[primary(ecosystem)] }

  # "Debian 13", "Ubuntu 26.04 LTS" for any profile key of the release (DISTRIBUTION_NAMES), or nil for none.
  def distribution_name(profile) = DISTRIBUTION_NAMES.fetch(profile) { DISTRIBUTION_NAMES[primary(profile)] }

  def profile?(key) = PROFILES.key?(key)

  # { ecosystem => role } a profile reads, or {} for none.
  def reads(profile) = PROFILES.dig(profile, "reads") || {}

  # The ecosystem whose advisories give a profile's verdicts ("Ubuntu:26.04:LTS+pro" -> "Ubuntu:26.04:LTS"), or nil.
  # A profile is covered by advisory data once an import had data for it (AdvisoryImport.covering, HostContext).
  def primary(profile) = reads(profile).key("verdicts")

  # The ecosystems whose entries can give a profile's verdict: its verdicts ecosystem, and the Pro one on a Pro profile.
  def deciding(profile) = reads(profile).select { |_, role| %w[verdicts pro].include?(role) }.keys

  # Whether a version is marked as built for an ESM pocket ("8.5.8-1ubuntu0.1~esm1", "1.9.14-1ubuntu2+esm1~24.04.1"). In
  # UB-SPIKE's archive every Pro fix for 26.04 is, and no version of the standard archive; older releases also have ESM fixes
  # that are not (their kernels, openjdk).
  def esm_build?(version) = version.to_s.match?(/[~+]esm\d+/)

  # The ESM services a profile installs from ("pockets"), [] for a profile without Ubuntu Pro.
  def pockets(profile) = PROFILES.dig(profile, "pockets") || []

  # The Pro profiles of a standard one, { key => its ESM services }: {} for a release without any (Debian's).
  def pro_profiles(standard) = PROFILES.select { |key, row| row["pockets"] && primary(key) == standard }.transform_values { |row| row["pockets"] }

  # The Pro profile of a standard one for exactly these ESM services (UB-PRO), or nil.
  def pro_profile(standard, services) = pro_profiles(standard).find { |_, pockets| pockets.sort == services.sort }&.first

  # The os ids ("ubuntu") with a Pro profile, whose hosts' Pro evidence is read (ProEvidence).
  def pro_distributions = TABLE.filter_map { |(id, _), profile| id if pro_profiles(profile).any? }.uniq

  # The distribution family a profile belongs to ("Debian", "Ubuntu"), or nil: SignedSources' table is keyed by it.
  def family(profile) = PROFILES.dig(profile, "family")

  # The advisory feed a profile's data comes from ("debian", "ubuntu"), or nil.
  def feed(profile) = PROFILES.dig(profile, "feed")

  # [profile, role] for every profile that reads an ecosystem, in the table's order: a change to its advisories touches
  # those profiles' evaluations (VulnerabilityMatcher::Chunks.touches).
  def readers(ecosystem) = PROFILES.filter_map { |profile, row| [ profile, row["reads"][ecosystem] ] if row["reads"].key?(ecosystem) }

  # How many active hosts (the set the Compliance page lists, owner decision on #129) report each supported
  # ecosystem's distribution, and how many the backfill after #392's upgrade has not copied yet, which may be on any
  # (SummaryDistributionBackfill::UNSYNCED, review of #437): { "Debian:13" => 4, "Ubuntu:26.04:LTS" => 1, "unsynced" => 0 }.
  # One count over the summaries' distribution copy (UB-DASH), never a read of the inventories.
  def host_counts
    unsynced = SummaryDistributionBackfill::UNSYNCED
    counts = HostComplianceSummary.where(enrollment_state: "active", distribution: supported + [ unsynced ]).group(:distribution).count
    [ *supported, unsynced ].index_with { |distribution| counts.fetch(distribution, 0) }
  end

  def supported?(ecosystem) = TABLE.value?(ecosystem)

  # The ecosystems the importer keeps: every ecosystem some profile reads.
  def imported = PROFILES.values.flat_map { |row| row["reads"].keys }.uniq

  # The ecosystems read only for backports (Debian:14, Debian:15): a full import keeps their stored rows when an archive
  # lacks them (Advisories::Import#held_ecosystems, #304).
  def backports_ecosystems = PROFILES.values.flat_map { |row| row["reads"].select { |_, role| role == "backports" }.keys }.uniq

  def imported?(ecosystem) = imported.include?(ecosystem)

  # The roles in which an ecosystem's entries are Ubuntu Pro fixes, published in a pocket (POCKETS).
  PRO_ROLES = %w[pro_fix pro].freeze

  # Whether some profile reads the ecosystem for Pro fixes (Ubuntu:Pro:26.04:LTS): the importer keeps each of its
  # entries' pocket (advisory_packages.pocket, UB-MATCH).
  def pocketed?(ecosystem) = readers(ecosystem).any? { |_, role| PRO_ROLES.include?(role) }

  # The ecosystems a profile reads for Pro fixes beside its verdicts ("Ubuntu:26.04:LTS" -> ["Ubuntu:Pro:26.04:LTS"]),
  # [] for none: matching stores their fix as chunk_matches.pro_fixed_version (UB-MATCH), and as the verdict's fix only on
  # a profile whose pockets have it (UB-PRO).
  def pro_fix_ecosystems(profile) = reads(profile).select { |_, role| PRO_ROLES.include?(role) }.keys

  # The release whose ESM pockets a Pro ecosystem's entries name (their purl's distro qualifier, "esm-apps/resolute"):
  # an entry naming another release's pocket reads as "other", never a fix (review of #461, N2; Amendment 1, A1).
  PRO_RELEASES = { "Ubuntu:Pro:26.04:LTS" => "resolute" }.freeze

  def pro_release(ecosystem) = PRO_RELEASES[ecosystem]

  # The ecosystem a host ecosystem's backports are built from ("Debian:13" -> "Debian:14"), or nil.
  def backports_from(ecosystem) = BACKPORTS.dig(ecosystem, "from")

  # Every ecosystem a host ecosystem's backports can be built from, that one first, then the one its backports-sloppy
  # builds are (#304): "Debian:13" -> ["Debian:14", "Debian:15"]; [] for none.
  def backports_releases(ecosystem) = BACKPORTS.fetch(ecosystem, {}).values_at("from", "sloppy").compact

  # The host ecosystems whose backports can be built from this one ("Debian:14" or "Debian:15" -> ["Debian:13"]).
  def backports_into(ecosystem) = readers(ecosystem).filter_map { |profile, role| profile if role == "backports" }

  # Whether the ecosystem is the one a host ecosystem's backports-sloppy builds are built from (#304).
  def sloppy?(ecosystem) = BACKPORTS.values.any? { |b| b["sloppy"] == ecosystem }

  # The security tracker's name for each release backports are built from: { "forky" => "Debian:14", "duke" => "Debian:15" }.
  def backports_tracker_releases = BACKPORTS.values.each_with_object({}) { |b, all| b.fetch("tracker", {}).each { |e, name| all[name] = e } }

  # What the ecosystem's backports' versions contain ("~bpo13+"), or nil.
  def backport_marker(ecosystem) = BACKPORTS.dig(ecosystem, "marker")

  # Whether a version, on a host of the ecosystem, is one of the release's backports.
  def backport?(ecosystem, version)
    marker = backport_marker(ecosystem)
    !marker.nil? && version.to_s.include?(marker)
  end

  # A SQL LIKE pattern for the ecosystem's backports' versions, as a literal ('%~bpo13+%'), or nil. A literal, so the
  # planner can use the partial index on package_chunk_entries for backports (version LIKE '%~bpo%').
  def backport_like_sql(ecosystem)
    marker = backport_marker(ecosystem)
    marker && "version LIKE '%~bpo%' AND version LIKE #{ActiveRecord::Base.connection.quote("%#{marker}%")}"
  end

  # The ecosystem for an inventory's os hash ({"id" => "debian", "version_id" => "13"}), or nil when the
  # fleet profile has none for it.
  def for_os(os)
    return nil unless os.is_a?(Hash)

    TABLE[[ os["id"].to_s.downcase, os["version_id"].to_s ]]
  end

  def manager(ecosystem) = MANAGERS.fetch(ecosystem) { MANAGERS.fetch(primary(ecosystem)) { raise KeyError, "no package manager for #{ecosystem}" } }

  # Refuses a malformed fleet profile, so the server does not start with one (config/initializers/ecosystems.rb). Raises
  # ArgumentError naming the first problem. The tables are arguments so specs can check broken ones.
  def check!(profiles: PROFILES, table: TABLE, backports: BACKPORTS, managers: MANAGERS, refreshed: Advisories::Freshness::FEEDS, names: DISTRIBUTION_NAMES,
             pro_releases: PRO_RELEASES)
    unknown = refreshed - FEEDS
    raise ArgumentError, "Advisories::Freshness::FEEDS: #{unknown.join(', ')} is not a feed in Ecosystems::FEEDS" if unknown.any?

    read = profiles.values.flat_map { |row| row.is_a?(Hash) && row["reads"].is_a?(Hash) ? row["reads"].keys : [] }
    profiles.each { |key, row| check_profile!(key, row, read, backports, managers) }
    table.each do |os, profile|
      problem = ("is not a profile" unless profiles.key?(profile)) || ("is not its own verdicts ecosystem" unless profiles.dig(profile, "reads")&.first == [ profile, "verdicts" ])
      raise ArgumentError, "Ecosystems::TABLE: #{os.inspect} maps to #{profile}, which #{problem}" if problem
    end
    backports.each_key { |key| raise ArgumentError, "Ecosystems::BACKPORTS: #{key} is not a profile" unless profiles.key?(key) }
    unnamed = table.values - names.keys
    raise ArgumentError, "Ecosystems::DISTRIBUTION_NAMES: #{unnamed.join(', ')} has no name for the fleet views" if unnamed.any?
    pocketed = profiles.values.flat_map { |row| row["reads"].select { |_, role| PRO_ROLES.include?(role) }.keys }.uniq
    released = pocketed - pro_releases.keys
    raise ArgumentError, "Ecosystems::PRO_RELEASES: #{released.join(', ')} is read for Pro fixes but names no release" if released.any?

    true
  end

  def check_profile!(key, row, read, backports, managers)
    fail = ->(problem) { raise ArgumentError, "Ecosystems::PROFILES: #{key.inspect} #{problem}" }
    fail.call("must be a { family, feed, reads } row") unless key.is_a?(String) && row.is_a?(Hash) && row["reads"].is_a?(Hash) && row["reads"].any? &&
                                                              [ row["family"], row["feed"] ].all? { |v| v.is_a?(String) && v.match?(/\A[A-Za-z][A-Za-z0-9-]{0,31}\z/) }
    fail.call("names an unknown family #{row['family']} (#{FAMILIES.join(', ')})") unless FAMILIES.include?(row["family"])
    fail.call("names an unknown feed #{row['feed']} (#{FEEDS.join(', ')})") unless FEEDS.include?(row["feed"])
    roles = row["reads"].values
    fail.call("reads in an unknown role: #{(roles - ROLES).join(', ')}") unless (roles - ROLES).empty?
    fail.call("must read exactly one verdicts ecosystem, listed first") unless roles.first == "verdicts" && roles.count("verdicts") == 1
    own = row["reads"].keys.first
    fail.call("must be its verdicts ecosystem #{own}, or #{own}+<suffix>") unless key == own || key.match?(/\A#{Regexp.escape(own)}\+[a-z0-9][a-z0-9-]{0,31}\z/)
    fail.call("is an OSV ecosystem that a profile reads, so it can be mistaken for one") if key != own && read.include?(key)
    missing = row["reads"].keys.reject { |ecosystem| managers.key?(ecosystem) }
    fail.call("reads #{missing.join(', ')}, which has no package manager") if missing.any?
    from = row["reads"].select { |_, role| role == "backports" }.keys
    fail.call("reads #{from.inspect} for backports, but BACKPORTS builds them from #{backports_releases_in(backports, key).inspect}") unless from == backports_releases_in(backports, key)
    pockets = row["pockets"]
    fail.call("must list pockets (#{POCKETS.join(', ')}) exactly when it reads in the pro role") unless pockets.nil? == !roles.include?("pro")
    fail.call("lists unknown pockets") unless pockets.nil? || (pockets.is_a?(Array) && pockets.any? && (pockets - POCKETS).empty?)
  end

  def backports_releases_in(backports, key) = backports.fetch(key, {}).values_at("from", "sloppy").compact

  private_class_method :check_profile!, :backports_releases_in
end
