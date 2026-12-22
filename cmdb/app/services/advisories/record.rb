module Advisories
  # One OSV record (https://ossf.github.io/osv-schema/), validated and cleaned for storage (P2-S10, DEC-11,
  # NFR-1). Only the fleet profile's ecosystems, and those their backports are built from, are kept
  # (Ecosystems.imported, #274); affected entries for others are ignored.
  #
  # A record is malformed, and Record.parse raises Malformed, when the fields this server uses are missing or
  # wrong: the id, modified, published and withdrawn times, and, for the fleet's ecosystems, package names and
  # ECOSYSTEM ranges. Everything kept is text with control characters removed and a length cap. A reference
  # is stored only when it is an http or https URL; others are counted as rejected and dropped. An entry of an
  # ecosystem kept only for backports (Debian:14, #274) that is malformed is skipped and counted (skipped_entries),
  # never the record: it cannot cost the fleet's own ecosystems their data.
  class Record
    class Malformed < StandardError; end
    # Malformed before it could be parsed (cut off, empty, or not text): what it does not name in the bytes there are, it
    # may have named (#485).
    class Unparsed < Malformed; end

    # A Livepatch notice (LSN-..., ADR 0036 decided here 4): never imported, and never counted as malformed, since its
    # entries name kernel sources with a module pattern rather than a fix any package installs. kept: whether it names
    # an ecosystem the import keeps (counted as skipped_lsn), or only other releases (counted as skipped).
    class Livepatch < StandardError
      attr_reader :kept

      def initialize(kept)
        @kept = kept
        super("is a Livepatch notice")
      end
    end

    LIVEPATCH = /\ALSN-/

    # pocket: where an entry of an ecosystem read for Ubuntu Pro fixes is published (pocket_of), nil for other ecosystems.
    Package = Data.define(:ecosystem, :package, :ranges, :fixed_version, :pocket) do
      def initialize(ecosystem:, package:, ranges:, fixed_version:, pocket: nil) = super
    end

    ID = /\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z/
    # Debian source package names, as dpkg allows them (lower case).
    PACKAGE = /\A[a-z0-9][a-z0-9+._-]{0,127}\z/
    # A version as published: printable ASCII, no spaces. Whether dpkg can parse it is matching's question
    # (an unparseable bound leaves the package not evaluated, P2-S11), not a reason to refuse the record.
    VERSION = /\A[!-~]{1,256}\z/
    EVENTS = %w[introduced fixed last_affected limit].freeze
    REFERENCE_ORDER = %w[ADVISORY WEB REPORT ARTICLE].freeze
    SUMMARY_LIMIT = 512
    # How much of details' first line is read for a summary (details_summary).
    DETAILS_READ = SUMMARY_LIMIT * 4
    # A character that ends a word: white space or a control character (read as a space).
    BREAK = /[[:space:]\u0000-\u001f\u007f-\u009f]/
    # The longest RFC 3339 time accepted (a fraction of nanoseconds and an offset fit in 40), so a huge fraction is never
    # converted (review of #423).
    TIME_LIMIT = 64
    URL_LIMIT = 2048
    ALIAS_LIMIT = 32
    CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/

    attr_reader :advisory_id, :summary, :aliases, :severity, :severity_raw, :reference_url, :rejected_urls,
                :published_at, :modified_at, :withdrawn_at, :packages, :cvss, :skipped_entries, :skipped_by_ecosystem

    # Parses the bytes of one JSON document. ecosystems: the ecosystems to keep (an import's feed's, UB-OSV), every
    # ecosystem some profile reads by default.
    def self.parse(bytes, ecosystems: Ecosystems.imported)
      text = bytes.dup.force_encoding(Encoding::UTF_8)
      raise Unparsed, "is not valid UTF-8" unless text.valid_encoding?

      data = JSON.parse(text)
      raise Malformed, "is not a JSON object" unless data.is_a?(Hash)
      raise Livepatch, names?(data, ecosystems) if data["id"].is_a?(String) && data["id"].match?(LIVEPATCH)

      new(data, ecosystems:)
    rescue JSON::ParserError
      raise Unparsed, "is not valid JSON"
    end

    # Whether a parsed document has an affected entry for one of the ecosystems, read leniently.
    def self.names?(data, ecosystems)
      Array(data["affected"]).any? { |entry| entry.is_a?(Hash) && entry["package"].is_a?(Hash) && ecosystems.include?(entry["package"]["ecosystem"]) }
    end

    # Control characters removed, white space squashed, at most limit characters; nil when nothing is left.
    #
    # A value longer than CLEAN_CHUNK characters is read CLEAN_CHUNK at a time, only until more than limit characters
    # are left (third review of #423): the result is the same as cleaning it whole, but a 48 MiB field of white space is
    # never copied whole nor matched by one regex, which took 938 MiB and passed Rails' Regexp.timeout (the record was
    # then refused). A value with invalid UTF-8 is cleaned whole, so it fails as it always did.
    def self.clean_text(value, limit)
      return nil unless value.is_a?(String)
      return value.gsub(CONTROL_CHARACTERS, " ").squish.truncate(limit, omission: "…").presence if value.length <= CLEAN_CHUNK || !value.valid_encoding?

      cleaned = +""
      space = false # a run of white space since the last word kept
      scanner = StringScanner.new(value)
      while cleaned.length <= limit && (piece = scanner.scan(CLEAN_PIECE))
        piece = piece.tr(CONTROL_RANGE, " ") # as the gsub above, one character at a time without a match each
        words = piece.squish
        if words.empty?
          space = true
        else
          cleaned << " " if !cleaned.empty? && (space || piece.match?(LEADING_SPACE))
          cleaned << words
          space = piece.match?(TRAILING_SPACE)
        end
      end
      cleaned.truncate(limit, omission: "…").presence
    end

    CONTROL_RANGE = "\u0000-\u001f\u007f-\u009f".freeze # CONTROL_CHARACTERS, for tr
    CLEAN_CHUNK = 65_536
    CLEAN_PIECE = /.{1,#{CLEAN_CHUNK}}/m
    LEADING_SPACE = /\A[[:space:]]/
    TRAILING_SPACE = /[[:space:]]\z/

    # The pocket of a Ubuntu Pro entry (UB-MATCH, ADR 0036 Amendment 1), from its purl's distro qualifier
    # ("esm-apps/resolute"): "esm-infra" or "esm-apps" (Ecosystems::POCKETS) for "<pocket>/<release>" of the ecosystem's
    # own release (Ecosystems.pro_release; review of #461, N2), "other" for any other value (the Livepatch entries'
    # "resolute", another release's "esm-apps/noble"), nil when no entry has a distro qualifier. When the entries naming
    # one source disagree, or only some have one, "other": never a host's fix on any profile (A1), the cautious reading.
    def self.pocket_of(entries, release)
      pockets = entries.map { |entry| distro_pocket(entry.dig("package", "purl"), release) }.uniq
      return pockets.first if pockets.size == 1

      "other"
    end

    # The pocket a purl's distro qualifier names, as pocket_of, or nil without one. Qualifiers are percent-decoded
    # (the purl specification allows "esm-apps%2Fresolute").
    def self.distro_pocket(purl, release)
      return nil unless purl.is_a?(String) && purl.length <= URL_LIMIT

      query = purl.split("#", 2).first.split("?", 2)[1] or return nil
      value = query.split("&").filter_map { |pair| pair.split("=", 2) }.find { |key, _| key == "distro" }&.last
      return nil if value.nil?

      pocket, named, extra = URI.decode_uri_component(value).split("/", 3)
      Ecosystems::POCKETS.include?(pocket) && !release.nil? && named == release && extra.nil? ? pocket : "other"
    rescue ArgumentError
      "other"
    end

    # The id from a parsed document, if it has a valid one, for reporting a malformed record.
    def self.id_of(data) = data.is_a?(Hash) && data["id"].is_a?(String) && data["id"].match?(ID) ? data["id"] : nil

    def initialize(data, ecosystems: Ecosystems.imported)
      @kept = ecosystems
      @advisory_id = data["id"]
      raise Malformed, "has no valid id" unless @advisory_id.is_a?(String) && @advisory_id.match?(ID)

      @modified_at = time(data, "modified", required: true)
      @published_at = time(data, "published")
      @withdrawn_at = time(data, "withdrawn")
      @skipped_entries = 0
      @skipped_by_ecosystem = Hash.new(0) # #304: per release, for Data sources and the host tab
      affected = fleet_affected(data["affected"])
      @packages = build_packages(affected)
      @summary = self.class.clean_text(data["summary"], SUMMARY_LIMIT) || self.class.details_summary(data["details"])
      @aliases = (list(data["aliases"]) + list(data["upstream"])).grep(ID).uniq.first(ALIAS_LIMIT)
      severity = Severity.of(data, affected)
      @severity = severity.level
      @severity_raw = severity.raw
      # The v3 vector's attack vector, privileges, and user interaction (VT-S04), or nil: { av:, pr:, ui: }.
      @cvss = Cvss3.parts(@severity_raw)
      @reference_url, @rejected_urls = pick_reference(data["references"])
    end

    def withdrawn? = !withdrawn_at.nil?

    # The summary taken from details when a record has none: its first line, control characters removed and white
    # space squashed, at most SUMMARY_LIMIT characters. Only the first DETAILS_READ characters of that line are read
    # (reviews of #423: `lines.first` split all of a 48 MiB field into lines first, and a field that long is never copied
    # whole). White space is squashed on that prefix first, so a run of it inside costs nothing visible; then a line too
    # long, or read only in part, is cut on a word boundary and ends with "…", so a cut summary never reads as complete.
    # A first line whose first DETAILS_READ characters are blank gives no summary. nil when nothing is left.
    def self.details_summary(value)
      return nil unless value.is_a?(String)

      length = value.index("\n") || value.length
      text = value[0, [ length, DETAILS_READ ].min].gsub(CONTROL_CHARACTERS, " ").squish
      return nil if text.empty?
      return text if length <= DETAILS_READ && text.length <= SUMMARY_LIMIT

      kept = text[0, SUMMARY_LIMIT - 1]
      following = kept.length < text.length ? text[kept.length] : value[DETAILS_READ] # the character after the cut
      space = kept.rindex(" ")
      kept = kept[0, space] if space && !following.to_s.match?(BREAK) # a word continues past the cut
      "#{kept.rstrip}…"
    end

    # The (ecosystem, package) pairs this record names.
    def package_keys = packages.map { |p| [ p.ecosystem, p.package ] }

    private

    def time(data, field, required: false)
      value = data[field]
      return nil if value.nil? && !required
      raise Malformed, "has no #{field} time" if value.nil?
      raise Malformed, "has a #{field} time that is not RFC 3339" unless value.is_a?(String) && value.length <= TIME_LIMIT && value.match?(/\A\d{4}-\d\d-\d\dT/)

      Time.iso8601(value)
    rescue ArgumentError
      raise Malformed, "has a #{field} time that is not RFC 3339"
    end

    def fleet_affected(affected)
      return [] if affected.nil?
      raise Malformed, "has an affected list that is not an array" unless affected.is_a?(Array)

      affected.each_with_index.filter_map do |entry, i|
        raise Malformed, "has affected[#{i}] that is not an object" unless entry.is_a?(Hash)

        ecosystem = entry.dig("package", "ecosystem") if entry["package"].is_a?(Hash)
        next unless @kept.include?(ecosystem)

        entry = entry.merge("index" => i)
        next entry if Ecosystems.supported?(ecosystem) || valid_entry?(entry)

        @skipped_entries += 1
        @skipped_by_ecosystem[ecosystem] += 1
        nil
      end
    end

    # A backports-only ecosystem's entry: whether its package name and ranges are valid (build_packages checks them
    # again, raising for the fleet's own).
    def valid_entry?(entry)
      entry["package"]["name"].is_a?(String) && entry["package"]["name"].match?(PACKAGE) && ranges_of(entry) && true
    rescue Malformed
      false
    end

    # One Package per ecosystem and source package, with the ranges of every affected entry naming it.
    def build_packages(affected)
      grouped = affected.group_by do |entry|
        name = entry["package"]["name"]
        raise Malformed, "has affected[#{entry['index']}] with an invalid package name" unless name.is_a?(String) && name.match?(PACKAGE)

        [ entry["package"]["ecosystem"], name ]
      end
      grouped.map do |(ecosystem, package), entries|
        ranges = entries.flat_map { |entry| ranges_of(entry) }
        fixed = ranges.flatten.filter_map { |event| event["fixed"] }.first
        Package.new(ecosystem:, package:, ranges:, fixed_version: fixed, pocket: Ecosystems.pocketed?(ecosystem) ? self.class.pocket_of(entries, Ecosystems.pro_release(ecosystem)) : nil)
      end
    end

    # The ECOSYSTEM ranges' events, each as [{"introduced" => "0"}, {"fixed" => "1.2-3"}]. SEMVER and GIT ranges
    # do not use the package manager's versions and are ignored.
    def ranges_of(entry)
      at = "affected[#{entry['index']}]"
      ranges = entry["ranges"] || []
      raise Malformed, "has #{at}.ranges that is not an array" unless ranges.is_a?(Array)

      ranges.each_with_index.filter_map do |range, r|
        raise Malformed, "has #{at}.ranges[#{r}] that is not an object" unless range.is_a?(Hash)
        next unless range["type"] == "ECOSYSTEM"

        events = range["events"]
        raise Malformed, "has #{at}.ranges[#{r}] without events" unless events.is_a?(Array) && events.any?

        events = events.map do |event|
          kind, version = event.is_a?(Hash) && event.size == 1 ? event.first : nil
          raise Malformed, "has #{at}.ranges[#{r}] with an invalid event" unless EVENTS.include?(kind) && version.is_a?(String) && version.match?(VERSION)

          { kind => version }
        end
        raise Malformed, "has #{at}.ranges[#{r}] without an introduced event" if events.none? { |e| e.key?("introduced") }

        events
      end
    end

    def list(value) = value.is_a?(Array) ? value.grep(String) : []

    # The best http or https reference (an advisory first, then a web page, then any), and how many references
    # were dropped for another scheme or for not being a usable URL.
    def pick_reference(references)
      references = references.is_a?(Array) ? references.select { |r| r.is_a?(Hash) && r.key?("url") } : []
      valid, rejected = references.partition { |r| web_url?(r["url"]) }
      best = valid.min_by.with_index { |r, i| [ REFERENCE_ORDER.index(r["type"]) || REFERENCE_ORDER.size, i ] }
      [ best && best["url"], rejected.size ]
    end

    def web_url?(url)
      return false unless url.is_a?(String) && url.length <= URL_LIMIT && !url.match?(/[\s\u0000-\u001f\u007f-\u009f]/)

      uri = URI.parse(url)
      %w[http https].include?(uri.scheme&.downcase) && uri.host.present?
    rescue URI::InvalidURIError
      false
    end
  end
end
