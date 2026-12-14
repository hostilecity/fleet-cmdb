# Debian's triage beside a page of vulnerability findings (P2-S16, ADR 0022), for the host's vulnerabilities tab and
# the package page (P2-D08). Loaded for the whole page in a fixed number of queries, whatever its size: the
# findings' advisories (none when already loaded), the hosts' inventories, freshness, and one query for the
# triage entries. Nothing here changes a finding: it only reads.
#
# A finding is joined to triage_entries by its source package, its host's own tracker and release
# (DebianTriage::Releases.tracker_release, from the host's inventory; UB-TRACKERS), and its advisory's CVE ids
# (FindingTriage.cve_ids). When there is none to show, the reason says why, naming the host's tracker, and the views say
# its triage is not available rather than implying the distribution has no view. A tracker this server has no source
# for (DebianTriage::Trackers.sourced?; none since UB-TRIAGE-SOURCE) is "not_available" until it has current data.
#
# Ubuntu's rows are per pocket (UB-TRIAGE-SOURCE, ADR 0036 section 5): for each CVE the row that decides is picked from
# the pockets the finding's profile reads (UbuntuTriage::Pockets). When those have none, a fix released in another pocket
# of the release (an esm-apps fix on a host without it) is shown as that pocket's, and the views say what the host needs
# for it; any other status of another pocket is not shown (review of #460). It is shown only: the chip and the rules read
# the host's own pockets.
#
#   triage = FindingTriage.load(findings)
#   t = triage[finding]   # FindingTriage::Triage
#   t.available?          # entries to show
#   t.entries             # [TriageEntry], one per CVE the tracker has for it, by CVE id
#   t.reason, t.detail    # why not: "stale", and a sentence to show
class FindingTriage
  # Each names the host's tracker (DebianTriage::Trackers::WORDS: %{name}, %{source}, %{Source}, %{table}, %{setting}); the
  # release is %{release}.
  REASONS = {
    "unmapped_release" => "%{os} has no release in %{table}.",
    "not_available" => "%{name}'s triage is not available: this server has no triage source for %{name} yet.",
    "source_off" => "%{name} triage is turned off (%{setting} is empty) and no current data has been imported for %{release}.",
    "never_imported" => "%{name} triage for %{release} has not been imported yet; it is imported at the next refresh once an active host reports that release.",
    "stale" => "%{name} triage for %{release} is older than %{hours} hours.",
    "no_cve" => "The advisory names no CVE to look up in %{source}.",
    "backport" => "%{name}'s triage for %{release} is about its own package, not this backport, so it is not shown or used.",
    "no_entry" => "%{Source} has no entry for this package and CVE in %{release}."
  }.freeze

  # tracker: the host's tracker ("debian", "ubuntu"). release: the host's release, or nil. cve_ids: the advisory's CVE
  # ids. entries: the triage found (empty unless available). reason: nil, or a key of REASONS; detail: its sentence.
  # pockets: the pockets the host reads (Ubuntu's, UbuntuTriage::Pockets; [release] otherwise), so the views can say what a
  # row of another pocket means for this host.
  Triage = Data.define(:tracker, :release, :cve_ids, :entries, :reason, :detail, :pockets) do
    def initialize(tracker:, release:, cve_ids:, entries:, reason:, detail:, pockets: [ release ].compact) = super

    def available? = reason.nil?
  end

  # The CVE ids an advisory's triage is looked up by (AdvisoryCves, UB-CVE-IDS): its own id for a distribution's CVE
  # record, and its aliases and upstream ids (stored together as aliases) for DSA, DLA and USN records, each with a
  # distribution prefix removed.
  def self.cve_ids(advisory) = AdvisoryCves.of(advisory.advisory_id, advisory.aliases)

  # The findings of one host that the "Debian: no security update planned" chip counts (T3), in SQL, so the tab never
  # loads every open finding to count them (review of #253, S6): the same rule as DebianTriageHelper#triage_no_dsa?
  # over FindingTriage, for a relation of findings with details joined to advisories. The host's triage must be
  # available (its release mapped, imported, and not stale: status from DebianTriage::Freshness), else none match.
  # A finding matches when its source package has a tracker entry for the release, for one of the advisory's CVE ids
  # (advisory_cve_ids: its id and aliases with a distribution prefix removed, the CVE-shaped ones), with a
  # no-DSA note and a status other than resolved. A backport's finding never matches (#274): the release's triage is
  # about the release's own package (the "backport" reason).
  NO_DSA = <<~SQL.squish.freeze
    EXISTS (SELECT 1 FROM triage_entries t
            WHERE t.tracker = :tracker AND t.release = :release AND t.package = vulnerability_findings.source
              AND t.no_dsa AND t.status <> 'resolved'
              AND t.cve_id = ANY (#{AdvisoryCves::ADVISORIES_SQL}))
  SQL

  # Not one of the release's backports (Ecosystems::BACKPORTS): the finding's ecosystem has no marker, or its installed
  # version does not have it.
  # The table's names and markers are constants of letters, digits, ":", "~", and "+", so they are written as literals.
  NOT_BACKPORT = Ecosystems::BACKPORTS.map do |ecosystem, b|
    raise ArgumentError, "unsafe backports row #{ecosystem}" unless "#{ecosystem}#{b['marker']}".match?(/\A[A-Za-z0-9:~+]+\z/)

    "NOT COALESCE(vulnerability_findings.ecosystem = '#{ecosystem}' AND vulnerability_findings.installed_version LIKE '%#{b['marker']}%', false)"
  end.join(" AND ").presence || "true"

  # Ubuntu's chip (UB-S14, once-over default 2; approved mockup ubuntu/app-vulns.html): "Ubuntu: fix deferred or not
  # planned", the open and reopened findings whose deciding row (UbuntuTriage::Pockets::PICK_SQL, over the pockets the
  # host's profile reads) for one of the advisory's CVE ids is deferred or ignored. The host's triage must be available,
  # as for Debian's.
  DEFERRED_OR_IGNORED = <<~SQL.squish.freeze
    EXISTS (SELECT 1 FROM unnest(#{AdvisoryCves::ADVISORIES_SQL}) AS c(cve_id)
            CROSS JOIN LATERAL (SELECT t.status FROM triage_entries t
                                WHERE t.tracker = :tracker AND t.release IN (:pockets) AND t.package = vulnerability_findings.source
                                  AND t.cve_id = c.cve_id
                                ORDER BY #{UbuntuTriage::Pockets::PICK_SQL} LIMIT 1) p
            WHERE p.status IN ('deferred', 'ignored'))
  SQL

  # Ubuntu's chip only: a host of another tracker matches none. profile: the host's matching profile (its pockets).
  def self.deferred_or_ignored(scope, release:, status:, profile:)
    return scope.none if release.nil? || status.nil? || status.tracker != UbuntuTriage::TRACKER || status.never? || status.stale

    scope.where(DEFERRED_OR_IGNORED, tracker: UbuntuTriage::TRACKER, pockets: UbuntuTriage::Pockets.for_profile(profile, release))
  end

  # Debian's chip only (UB-TRACKERS): a host of another tracker matches none, so its tab sends no count for it.
  def self.no_dsa(scope, release:, status:)
    return scope.none if release.nil? || status.nil? || status.tracker != DebianTriage::TRACKER || status.never? || status.stale

    scope.where(NO_DSA, tracker: DebianTriage::TRACKER, release:).where(NOT_BACKPORT)
  end

  # findings: VulnerabilityFinding records (a relation or an array).
  def self.load(findings, now: Time.current, max_age: Advisories.config.max_age) = new(findings.to_a, now:, max_age:)

  def initialize(findings, now:, max_age:)
    @max_age = max_age
    ActiveRecord::Associations::Preloader.new(records: findings.reject { |f| f.association(:advisory).loaded? }, associations: :advisory).call
    os = HostInventory.where(host_id: findings.map(&:host_id).uniq).pluck(:host_id, Arel.sql("stable -> 'os'")).to_h
    @hosts = os.transform_values do |value|
      tracker, release = DebianTriage::Releases.tracker_release(value)
      [ release, value, tracker || DebianTriage::Trackers.for_os_id(value.is_a?(Hash) ? value["id"] : nil) ]
    end
    @freshness = DebianTriage::Freshness.statuses(now:, max_age:).index_by { |status| [ status.tracker, status.release ] }
    looked_up = findings.select { |finding| unavailable_reason(finding).nil? }
    @entries = entries_for(looked_up)
    @triage = findings.to_h { |finding| [ finding.id, build(finding) ] }
  end

  def [](finding) = @triage.fetch(finding.id)

  private

  def release_of(finding) = @hosts.dig(finding.host_id, 0)

  # The host's tracker: its release's, or the one its os id names (Trackers.for_os_id) when it has no release.
  def tracker_of(finding) = @hosts.dig(finding.host_id, 2) || DebianTriage::TRACKER

  # Why a finding cannot have triage before the entries are looked at, or nil.
  def unavailable_reason(finding)
    release = release_of(finding)
    tracker = tracker_of(finding)
    status = release && @freshness[[ tracker, release ]]
    if release.nil? then "unmapped_release"
    elsif status.stale && !DebianTriage::Trackers.sourced?(tracker) then "not_available"
    elsif status.stale && DebianTriage::Trackers.url(tracker).nil? then "source_off"
    elsif status.never? then "never_imported"
    elsif status.stale then "stale"
    elsif self.class.cve_ids(finding.advisory).empty? then "no_cve"
    elsif Ecosystems.backport?(finding.ecosystem, finding.installed_version) then "backport"
    end
  end

  def entries_for(findings)
    return {} if findings.empty?

    keys = findings.map { |f| [ tracker_of(f), release_of(f) ] }.uniq
    scope = keys.map { |tracker, release| TriageEntry.where(tracker:, release: DebianTriage::Freshness.pockets(tracker, release)) }.reduce(:or)
    scope.where(package: findings.map(&:source).uniq, cve_id: findings.flat_map { |f| self.class.cve_ids(f.advisory) }.uniq)
         .index_by { |entry| [ entry.tracker, entry.release, entry.package, entry.cve_id ] }
  end

  def build(finding)
    release = release_of(finding)
    tracker = tracker_of(finding)
    cve_ids = self.class.cve_ids(finding.advisory)
    reason = unavailable_reason(finding)
    # In cve_ids' order (sorted in Ruby, so the database's collation does not decide it).
    entries = if reason then []
    elsif tracker == UbuntuTriage::TRACKER then cve_ids.filter_map { |cve_id| ubuntu_entry(finding, release, cve_id) }
    else cve_ids.filter_map { |cve_id| @entries[[ tracker, release, finding.source, cve_id ]] }
    end
    reason ||= "no_entry" if entries.empty?
    pockets = tracker == UbuntuTriage::TRACKER && release ? UbuntuTriage::Pockets.for_profile(finding.ecosystem, release) : [ release ].compact
    Triage.new(tracker:, release:, cve_ids:, entries:, reason:, detail: reason && detail(reason, tracker, release, finding), pockets:)
  end

  # The row that decides for the finding's own pockets. With none, a fix released in another pocket of the release (an
  # esm-apps fix on a host without it) is shown as that pocket's, since it says a Pro fix exists (the approved mockups'
  # only such case); any other status of a pocket the host does not read describes another build, so the finding has
  # no entry (review of #460, ADR 0036 section 5).
  def ubuntu_entry(finding, release, cve_id)
    rows = UbuntuTriage.pockets(release).filter_map { |pocket| @entries[[ UbuntuTriage::TRACKER, pocket, finding.source, cve_id ]] }
    read = UbuntuTriage::Pockets.for_profile(finding.ecosystem, release)
    own, other = rows.partition { |row| read.include?(row.release) }
    UbuntuTriage::Pockets.pick(own.presence || other.select { |row| row.status == "released" }, finding.installed_version)
  end

  def detail(reason, tracker, release, finding)
    words = DebianTriage::Trackers.words(tracker)
    format(REASONS.fetch(reason), name: words[:name], source: words[:source], Source: words[:source].upcase_first, table: words[:table], setting: words[:setting],
                                  release:, hours: (@max_age / 1.hour).round, os: os_name(@hosts.dig(finding.host_id, 1)))
  end

  def os_name(os)
    return "The host's distribution" unless os.is_a?(Hash)

    [ os["id"], os["version_id"] ].compact.join(" ").presence || "The host's distribution"
  end
end
