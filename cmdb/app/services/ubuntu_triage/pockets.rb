module UbuntuTriage
  # Which VEX rows a host reads (ADR 0036 section 5, "Which VEX rows a host reads"; Amendment 1): only the pockets its
  # profile installs from. Ubuntu:26.04:LTS reads resolute; +pro reads resolute, esm-infra/resolute and esm-apps/resolute;
  # +pro-infra resolute and esm-infra/resolute; +pro-apps resolute and esm-apps/resolute (Ecosystems::PROFILES "pockets").
  # A row of another pocket describes another build, so it never decides for the host.
  #
  # When two pockets the host reads have a row for the same source and CVE (none on 2026-12-08), the row of the pocket the
  # installed version comes from decides (a version with ~esm or +esm comes from an ESM pocket), otherwise the release's
  # own row; if that still leaves two, the less Ignorable one (Import::CAUTION's order). pick and PICK_SQL say the same,
  # in Ruby for the views and in SQL for the chip's count (a spec checks that they agree).
  module Pockets
    ESM_VERSION = /[~+]esm/

    module_function

    # The pockets a profile reads, for its release ("Ubuntu:26.04:LTS+pro-apps", "resolute" => ["resolute",
    # "esm-apps/resolute"]).
    def for_profile(profile, release)
      services = Ecosystems::PROFILES.dig(profile, "pockets") || []
      [ release, *services.map { |service| "#{service}/#{release}" } ]
    end

    # The row that decides among a host's rows for one source and CVE (all of pockets it reads), or nil for none.
    def pick(rows, installed_version)
      esm = installed_version.to_s.match?(ESM_VERSION)
      rows.min_by do |row|
        [ UbuntuTriage.pro_pocket(row.release).nil? == esm ? 1 : 0, UbuntuTriage.pro_pocket(row.release) ? 1 : 0,
          Import::CAUTION.index(row.status) || Import::CAUTION.size, row.release ]
      end
    end

    # The same order in SQL, for rows t of triage_entries and a finding f with installed_version (VulnerabilityFinding's
    # details).
    PICK_SQL = <<~SQL.squish.freeze
      ((t.release LIKE 'esm-%/%') <> (vulnerability_findings.installed_version ~ '[~+]esm')), (t.release LIKE 'esm-%/%'),
      COALESCE(#{Import.caution_sql('t.status')}, #{Import::CAUTION.size + 1}), t.release
    SQL
  end
end
