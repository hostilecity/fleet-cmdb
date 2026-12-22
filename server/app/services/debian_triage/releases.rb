module DebianTriage
  # The tracker's release for a host's distribution (P2-S16, ADR 0022, item 4), from the table in
  # config/triage_releases.yml (DebianTriage.config.releases), so adding a release is a data change. Nothing
  # here assumes one release: a host whose os-release has no VERSION_ID maps through a null version_id (sid).
  #
  # The file is keyed by tracker (DEC-36, ADR 0036 section 3): Debian's security tracker (debian) and Ubuntu's VEX data
  # (ubuntu). table is Debian's, which Debian's import and every reader of Debian's triage use, so a Ubuntu host maps to
  # no Debian release and its triage reads as not available; tracker_release names a host's tracker and release for
  # any tracker (UB-TRACKERS and UB-TRIAGE-SOURCE read it).
  module Releases
    # The ids the advisories can join on are AdvisoryCves::PATTERN's; the tracker's other ids ("TEMP-0000000-ABCDEF")
    # are counted, not stored.

    # The trackers the file may name. A tracker not listed here is refused at boot, so a misspelt one never maps nothing.
    TRACKERS = %w[debian ubuntu].freeze

    module_function

    def table = DebianTriage.config.releases

    # { tracker => { [os id, version_id] => release } }, every tracker in the file.
    def trackers = DebianTriage.config.trackers

    # [tracker, release] for an inventory's os hash ({"id" => "ubuntu", "version_id" => "26.04"} => ["ubuntu",
    # "resolute"]), from any tracker, or nil.
    def tracker_release(os)
      return nil unless os.is_a?(Hash)

      key = [ os["id"].to_s.downcase, os["version_id"].presence&.to_s ]
      trackers.each { |tracker, releases| return [ tracker, releases[key] ] if releases.key?(key) }
      nil
    end

    # [tracker, release] for a matching profile ("Ubuntu:26.04:LTS+pro" => ["ubuntu", "resolute"], "Debian:13" =>
    # ["debian", "trixie"]), or nil (UB-TRACKERS, review of #420). The profile's os comes from the fleet profile table
    # through its verdicts ecosystem, never from splitting the key: for_ecosystem splits on the first colon, which
    # cannot map "Ubuntu:26.04:LTS", and a +pro key would be worse.
    def for_profile(profile)
      id, version_id = Ecosystems::TABLE.key(Ecosystems.primary(profile))
      id && tracker_release("id" => id, "version_id" => version_id)
    end

    # Reads and checks the release table file: { tracker => { [id, version_id] => release } }. Raises with the file and
    # the row, so a malformed table stops the server from starting (config/initializers/debian_triage.rb). Debian's
    # tracker must be there; each tracker is a non-empty list of { id, version_id, release }, and no os is listed twice,
    # under one tracker or two.
    def load(file)
      data = YAML.safe_load_file(file)
      raise "#{file}: must map each tracker (#{TRACKERS.join(', ')}) to a list of { id, version_id, release }" unless data.is_a?(Hash) && data.key?(DebianTriage::TRACKER)

      seen = {}
      data.to_h do |tracker, rows|
        raise "#{file}: #{tracker.inspect} is not a tracker this server reads (#{TRACKERS.join(', ')})" unless TRACKERS.include?(tracker)
        raise "#{file}: #{tracker} must be a list of { id, version_id, release }" unless rows.is_a?(Array) && rows.any?

        [ tracker, rows.each_with_object({}) { |row, table| add_row(file, tracker, table, seen, row) }.freeze ]
      end.freeze
    end

    def add_row(file, tracker, table, seen, row)
      id, version_id, release = row.is_a?(Hash) ? row.values_at("id", "version_id", "release") : []
      unless row.is_a?(Hash) && (row.keys - %w[id version_id release]).empty? && id.is_a?(String) && id.match?(/\A[a-z0-9._-]{1,64}\z/) &&
             (version_id.nil? || version_id.is_a?(String)) && release.is_a?(String) && release.match?(/\A[a-z][a-z0-9-]{0,31}\z/)
        raise "#{file}: #{row.inspect} must have an id, a version_id (a string, or null), and a release name"
      end
      raise "#{file}: #{id} #{version_id.inspect} is listed twice (#{seen[[ id, version_id ]]} and #{tracker})" if seen.key?([ id, version_id ])

      seen[[ id, version_id ]] = tracker
      table[[ id, version_id ]] = release
    end

    private_class_method :add_row

    # Every release in the table, sorted.
    def names = table.values.uniq.sort

    # The releases a tracker's import keeps (owner decision on #135): those an active host's inventory maps to in that
    # tracker's table (Debian's by default, through table as before; Ubuntu's for UbuntuTriage::Import), sorted. A release
    # no active host reports is not imported, and its stored data is dropped.
    def in_use(tracker = DebianTriage::TRACKER)
      os_id = Arel.sql("lower(host_inventories.stable -> 'os' ->> 'id')")
      version = Arel.sql("host_inventories.stable -> 'os' ->> 'version_id'")
      rows = HostInventory.joins(:host).merge(Host.active).distinct.pluck(os_id, version)
      return rows.filter_map { |id, version_id| for_os("id" => id, "version_id" => version_id) }.uniq.sort if tracker.to_s == DebianTriage::TRACKER

      releases = trackers.fetch(tracker.to_s, {})
      rows.filter_map { |id, version_id| releases[[ id.to_s, version_id.presence&.to_s ]] }.uniq.sort
    end

    # The release for an ecosystem ("Debian:13" => "trixie"), or nil (VT-SCORES #262: the tier's tracker qualifier).
    def for_ecosystem(ecosystem)
      id, version = ecosystem.to_s.split(":", 2)
      for_os("id" => id, "version_id" => version)
    end

    # The release for an inventory's os hash ({"id" => "debian", "version_id" => "13"}), or nil.
    def for_os(os)
      return nil unless os.is_a?(Hash)

      table[[ os["id"].to_s.downcase, os["version_id"].presence&.to_s ]]
    end
  end
end
