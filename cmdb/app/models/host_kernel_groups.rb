# The kernel rows of Fix available on a host whose family's applicability table has companions (Ubuntu's
# linux-modules-<release>; #464, approved mockup ubuntu/app-vulns.html#fix): one row per kernel release and
# architecture, holding the release's images and its companions, in place of HostFindingGroups' row per package. A
# family with no companions (Debian) keeps HostFindingGroups' rows (HostTriageSections).
#
# Display only: the findings, their rules, and every stored count stay per package. So that no finding is hidden:
#
# - Two counts. total, counts and the sort key count distinct advisories, since one advisory is one thing to read
#   whichever of the packages it is on; finding_total counts the findings, which the bucket strip, the fleet list and
#   the Risk page count. finding_count, which the section adds up, is findings.
# - Findings loaded: every package's finding of the row's first drawn_max advisories (worst severity, first seen,
#   advisory id), and as witnesses one finding of each package and rule past them, so the row always names each of its
#   packages and every step it needs. The figures are window aggregates of that same statement (as in
#   HostFindingGroups: review of #321, S1).
# - Pages: HostFindingGroups' cursors, with the kernel release in the package's place. The release is computed from
#   the package name by the table's patterns, in SQL (Applicability::Table#release_sql), once for each package name of
#   the host's kernel section, and joined to the findings (releases).
class HostKernelGroups < HostFindingGroups
  Group = Data.define(:release, :architecture, :counts, :findings, :total, :finding_total, :witnesses, :companions, :drawn_max) do
    def worst = Advisory::SEVERITIES.find { |severity| counts.fetch(severity, 0).positive? }
    def shown = findings
    def more = [ total - drawn_max, 0 ].max
    def loaded = findings + witnesses
    # The row's binary packages, images first (linux-image-... sorts before linux-modules-...).
    def packages = loaded.map(&:package).uniq.sort
    def merged? = packages.many?
    # The only package of a row that is not merged, drawn as HostFindingGroups' rows are.
    def package = packages.first
    def installed_version(name = package) = loaded.find { |finding| finding.package == name }.installed_version
    def key(name = package) = "#{name}:#{architecture}"
  end

  # Over the aggregated rows (g): every finding, whatever the page.
  TOTALS = "#{HostFindingGroups::TOTALS}, sum(g.findings) OVER () AS total_findings".freeze
  FIGURES = Advisory::SEVERITIES.to_h { |severity| [ "row_#{severity}", severity ] }.freeze

  RULE_IDS = HostTriageSections::KERNEL_RULES.map { |rule| VulnerabilityTriage::RULE_IDS.fetch(rule) }.freeze
  # A finding's release; its package's own name when no pattern gives one, so it still has a row.
  RELEASE = "COALESCE(kernels.release, vulnerability_findings.package)".freeze

  # One advisory's findings in one row.
  ADVISORY = "PARTITION BY #{RELEASE}, vulnerability_findings.architecture, vulnerability_findings.advisory_id".freeze

  attr_reader :finding_count

  # table: the host's family's VulnerabilityTriage::Applicability::Table.
  def initialize(scope, table:, host_id:, **)
    @table = table
    kernels = Arel::Nodes::OuterJoin.new(releases(host_id), Arel::Nodes::On.new(Arel.sql("kernels.package = vulnerability_findings.package")))
    super(scope.joins(kernels), host_id:, **)
  end

  private

  # Each package name of the host's kernel section with its release, as "kernels". MATERIALIZED, so that it is computed
  # once whatever the statistics: when the planner underestimates the findings, as after a restore, a plain subquery
  # (OFFSET 0 included) is run again for every one of them (review of #507).
  def releases(host_id)
    names = VulnerabilityFinding.unscoped.active.where(host_id:, bucket_rule: RULE_IDS).select(:package).distinct
    named = Arel::SelectManager.new(names.arel.as("n")).project(Arel.sql("n.package"), Arel.sql(@table.release_sql("n.package")).as("release"))
    Arel::SelectManager.new(Arel::Table.new("k")).project(Arel.sql("k.package"), Arel.sql("k.release"))
                       .with(Arel::Nodes::Cte.new("k", named, materialized: true)).as("kernels")
  end

  def read(...) = super.tap { |rows| @finding_count = rows.first ? rows.first["total_findings"].to_i : 0 }

  def row_columns = [ RELEASE, "vulnerability_findings.architecture" ]
  def totals = TOTALS

  def aggregates
    advisories = "count(DISTINCT vulnerability_findings.advisory_id) FILTER"
    Advisory::SEVERITIES.map { |severity| Arel.sql(VulnerabilityFinding.sanitize_sql([ "#{advisories} (WHERE advisories.severity = ?) AS #{severity}", severity ])) } +
      [ Arel.sql("#{advisories} (WHERE #{VulnerabilityFinding::FIX_SQL}) AS fixable"), Arel.sql("count(*) AS findings"),
        Arel.sql("#{RELEASE} AS package"), Arel.sql("vulnerability_findings.architecture") ]
  end

  def build(rows)
    return [] if rows.empty?

    by_row = picked(rows, @drawn_max).group_by { |finding| [ finding["kernel_release"], finding.architecture ] }
    rows.filter_map do |row|
      list = by_row[[ row["package"], row["architecture"] ]] or next # its findings left the list since it was read

      list = list.sort_by { |finding| [ finding["row_rank"], finding.package ] }
      shown, witnesses = list.partition { |finding| finding["row_rank"] <= @drawn_max }
      counts = FIGURES.to_h { |name, severity| [ severity, list.first[name] ] }
      companions = list.map(&:package).uniq.select { |package| @table.image_for(package, @table.kernel_source, nil)&.companion }
      Group.new(release: row["package"], architecture: row["architecture"], findings: shown, witnesses:, companions:, drawn_max: @drawn_max,
                counts:, total: counts.values.sum, finding_total: list.first["row_findings"])
    end
  end

  # The findings build loads, in one statement: each finding with its row and its advisory's place in it, then the
  # advisories ranked and counted once each (advisory_copy), whichever of the packages they are on.
  def picked(rows, limit)
    pairs = rows.map { |row| Arel::Nodes::Grouping.new([ Arel::Nodes.build_quoted(row["package"]), Arel::Nodes.build_quoted(row["architecture"]) ]) }
    key = Arel::Nodes::Grouping.new([ Arel.sql(RELEASE), VulnerabilityFinding.arel_table[:architecture] ])
    placed = @scope.where(Arel::Nodes::In.new(key, pairs)).except(:order, :preload, :includes).select(
      *%w[id architecture package bucket_rule].map { |name| Arel.sql("vulnerability_findings.#{name}") }, Arel.sql("#{RELEASE} AS kernel_release"),
      Arel.sql("advisories.severity AS severity"), Arel.sql("#{HostPackageFindings::RANK_SQL} AS severity_rank"), Arel.sql("advisories.advisory_id AS advisory_key"),
      Arel.sql("min(vulnerability_findings.first_seen_at) OVER (#{ADVISORY}) AS advisory_seen"), Arel.sql("row_number() OVER (#{ADVISORY} ORDER BY vulnerability_findings.id) AS advisory_copy")
    )
    row = "PARTITION BY vulnerability_findings.kernel_release, vulnerability_findings.architecture"
    ranked = VulnerabilityFinding.unscoped.from(placed, :vulnerability_findings).select(
      Arel.sql("vulnerability_findings.id"), Arel.sql("vulnerability_findings.kernel_release"), Arel.sql("count(*) OVER (#{row}) AS row_findings"),
      Arel.sql("dense_rank() OVER (#{row} ORDER BY severity_rank, advisory_seen, advisory_key COLLATE \"C\") AS row_rank"),
      Arel.sql("row_number() OVER (#{row}, vulnerability_findings.package, vulnerability_findings.bucket_rule ORDER BY vulnerability_findings.id) = 1 AS witness"),
      *FIGURES.map { |name, severity| Arel.sql(VulnerabilityFinding.sanitize_sql([ "count(*) FILTER (WHERE advisory_copy = 1 AND severity = ?) OVER (#{row}) AS #{name}", severity ])) }
    )
    kept = VulnerabilityFinding.unscoped.from(ranked, :vulnerability_findings).where("vulnerability_findings.row_rank <= ? OR vulnerability_findings.witness", limit)
    VulnerabilityFinding.with_details_of(kept, host_id: @host_id, carry: [ "kernel_release", "row_rank", "row_findings", *FIGURES.keys ]).preload(:advisory).to_a
  end
end
