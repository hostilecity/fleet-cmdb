module UbuntuTriage
  # One OpenVEX document of Canonical's archive reduced to (pocket, source package, CVE) rows (UB-S12; the mapping is
  # UB-SPIKE's, measured on the real archive of 2026-12-08, docs/operations/ub-spike-results.md).
  #
  # - Release: a product's purl distro qualifier, verbatim, is the row's pocket ("resolute", "esm-apps/resolute"). Only the
  #   pockets of the kept releases (UbuntuTriage.pockets) are stored; a product with no distro, or another pocket of a kept
  #   release ("fips/resolute"), is counted, never guessed from its version. A product whose text does not name a kept
  #   release is not parsed, unless it has a "%": a percent-encoded purl is decoded, and one found only that way is counted
  #   (encoded_products; UB-SPIKE found no "%" in 205 million).
  # - Source: rows come from each statement's arch=source purls. A statement that names a kept release only in binary
  #   purls ("This binary package ... not affected") cannot be keyed by source: skipped and counted.
  # - Status (VEX cannot say more): not_affected with component_not_present is dne, otherwise not_affected; fixed is
  #   released, at the source purl's version; affected is pending when "being actively worked on", ignored when the team
  #   "decided to not fix" it, otherwise needed; under_investigation is deferred when "currently deferred", otherwise
  #   needs_triage. The phrases are read only before "CVE Notes / justification:", so a word in Canonical's free text
  #   never picks a status, and a note that cannot be read leaves the more cautious status (needs_triage, needed).
  # - Priority: "classified this CVE as of <Priority> priority", on needed and needs_triage statements; elsewhere none
  #   (never guessed). The raw word is kept.
  # - Reason: the free text after "CVE Notes / justification:", cleaned and capped at 512 characters.
  # - Whether a fix needs Ubuntu Pro is the pocket's (UbuntuTriage.pro_pocket), never the notes'.
  #
  # Anything not in that shape (a statement that is not an object, no CVE id, an unknown status, a source purl with a bad
  # name or version) is a problem: the statement is skipped and counted as malformed, and the rest of the document is
  # still read. A document that is not JSON, or whose statements are not a list, is one problem for the whole document.
  class Document
    Row = Data.define(:release, :package, :cve_id, :status, :priority, :priority_raw, :fixed_version, :reason)
    # rows: Row list. counts: { "statements" =>, "binary_only" =>, "no_distro" =>, "other_pockets" =>, "encoded_products" => }. problems: [[cve
    # id or nil, message]].
    Result = Data.define(:rows, :counts, :problems)

    JUSTIFICATION = "CVE Notes / justification:".freeze
    PRIORITY = /classified this CVE as of ([A-Za-z]{1,32}) priority/
    PURL = %r{\Apkg:deb/ubuntu/([^/@?#]{1,256})@([^?#]{1,512})\?([^#]{0,1024})\z}
    PACKAGE = /\A[a-z0-9][a-z0-9+.~-]{0,127}\z/
    POCKET = %r{\A[a-z0-9][a-z0-9.-]{0,15}(/[a-z][a-z0-9-]{0,31})?\z}
    REASON_LIMIT = 512
    MAX_NESTING = 16
    STATUSES = %w[not_affected fixed affected under_investigation].freeze
    DISTRO = "distro=".freeze
    DEB = "pkg:deb/".freeze
    COUNTS = %w[statements binary_only no_distro other_pockets encoded_products].freeze

    # bytes: the document. releases: the releases kept ("resolute"); their pockets are UbuntuTriage.pockets.
    def self.parse(bytes, releases:) = new(releases).parse(bytes)

    def initialize(releases)
      @releases = releases.to_set
      @pockets = releases.flat_map { |release| UbuntuTriage.pockets(release) }.to_set
      @needles = releases.map(&:to_s)
    end

    def parse(bytes)
      @rows = []
      @counts = COUNTS.index_with(0)
      @problems = []
      document = begin
        JSON.parse(bytes.dup.force_encoding(Encoding::UTF_8), max_nesting: MAX_NESTING)
      rescue JSON::ParserError, EncodingError
        return problem_result("is not valid JSON")
      end
      statements = document["statements"] if document.is_a?(Hash)
      return problem_result("has no list of statements") unless statements.is_a?(Array)

      statements.each { |statement| read(statement) }
      Result.new(rows: @rows, counts: @counts, problems: @problems)
    end

    private

    def problem_result(message) = Result.new(rows: [], counts: COUNTS.index_with(0), problems: [ [ nil, message ] ])

    def read(statement)
      return @problems << [ nil, "has a statement that is not an object" ] unless statement.is_a?(Hash)

      products = statement["products"]
      return @problems << [ nil, "has a statement with no list of products" ] unless products.is_a?(Array)

      sources, kept, source_seen = products_of(products)
      return if kept.zero?

      @counts["statements"] += 1
      cve_id = statement.dig("vulnerability", "name") if statement["vulnerability"].is_a?(Hash)
      return @problems << [ nil, "has a statement with no CVE id" ] unless cve_id.is_a?(String) && cve_id.match?(AdvisoryCves::PATTERN)
      return @counts["binary_only"] += 1 unless source_seen

      status = STATUSES.include?(statement["status"]) ? statement["status"] : nil
      return @problems << [ cve_id, "has a statement with no OpenVEX status" ] unless status

      add_rows(statement, status, cve_id, sources)
    end

    # [the kept pockets' source purls as [pocket, package, version], how many products name a kept release, whether any of
    # those is a source purl].
    def products_of(products)
      sources = []
      kept = 0
      source_seen = false
      products.each do |product|
        id = product["@id"] if product.is_a?(Hash)
        next unless id.is_a?(String)
        # Cheap string tests first (the real archive has 245 million products, 4.6% of them for 26.04): a product with no
        # distro qualifier is counted, and one that names no kept release is not parsed at all.
        next unless id.start_with?(DEB)
        next @counts["no_distro"] += 1 unless id.include?(DISTRO)
        named = @needles.any? { |needle| id.include?(needle) }
        # A percent-encoded purl is parsed too (review of #460): it may encode the release.
        next unless named || id.include?("%")

        match = PURL.match(id)
        next unless match

        qualifiers = qualifiers(match[3])
        pocket = qualifiers["distro"].to_s
        next unless @releases.include?(UbuntuTriage.release_of(pocket))

        @counts["encoded_products"] += 1 unless named # found only once decoded: counted, so a format change shows

        kept += 1
        next unless qualifiers["arch"] == "source"

        source_seen = true
        next @counts["other_pockets"] += 1 unless @pockets.include?(pocket)

        sources << [ pocket, decode(match[1]), decode(match[2]) ]
      end
      [ sources, kept, source_seen ]
    end

    def qualifiers(text)
      text.split("&").each_with_object({}) do |pair, all|
        key, value = pair.split("=", 2)
        all[key] = decode(value) if value && !all.key?(key)
      end
    end

    # A purl part, percent-decoded ("+" is a plus, as in versions); "" when it does not decode to UTF-8, which no name,
    # version or pocket check passes.
    def decode(text)
      decoded = text.b.gsub(/%\h\h/n) { |escape| escape[1, 2].hex.chr }.force_encoding(Encoding::UTF_8)
      decoded.valid_encoding? ? decoded : ""
    end

    def add_rows(statement, status, cve_id, sources)
      # Each note split once into what Ubuntu says and its free text; an empty note is two empty parts (review of #460:
      # "".split gives [], which made the first part nil).
      notes = [ statement["action_statement"], statement["status_notes"] ].select { |text| text.is_a?(String) }
                                                                       .map { |text| before, after = text.split(JUSTIFICATION, 2); [ before.to_s, after ] }
      said = notes.map(&:first).join(" ")
      raw = notes.filter_map { |before, _| before[PRIORITY, 1] }.first
      priority = raw&.downcase
      priority = nil unless TriageEntry::UBUNTU_PRIORITIES.include?(priority)
      reason = notes.filter_map(&:last).first
      reason = Advisories::Record.clean_text(reason, REASON_LIMIT)
      mapped = map(status, statement["justification"], said)
      sources.uniq.each do |pocket, package, version|
        next @problems << [ cve_id, "names a source package that is not a valid name (#{pocket})" ] unless package.match?(PACKAGE)
        next @problems << [ cve_id, "names #{package} at a version that is not valid (#{pocket})" ] if mapped == "released" && !version.match?(Advisories::Record::VERSION)
        next @problems << [ cve_id, "names a pocket that is not valid" ] unless pocket.match?(POCKET)

        @rows << Row.new(release: pocket, package:, cve_id:, status: mapped, priority:, priority_raw: raw&.first(64),
                         fixed_version: mapped == "released" ? version : nil, reason:)
      end
    end

    def map(status, justification, said)
      case status
      when "not_affected" then justification == "component_not_present" ? "dne" : "not_affected"
      when "fixed" then "released"
      when "affected"
        if said.include?("being actively worked on") then "pending"
        elsif said.include?("decided to not fix") then "ignored"
        else "needed"
        end
      else said.include?("currently deferred") ? "deferred" : "needs_triage"
      end
    end
  end
end
