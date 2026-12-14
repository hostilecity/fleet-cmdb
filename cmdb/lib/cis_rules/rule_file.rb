module CisRules
  # A rule file, parsed and validated as a whole (P2-S04): YAML read safely (no objects, no aliases), then the
  # JSON Schema in docs/api/rules, then each rule against the fact manifest (CisRules::Condition). Every problem
  # is listed with a JSON Pointer into the file; a file with any problem is never imported.
  class RuleFile
    MAX_BYTES = 1.megabyte
    MAX_ERRORS = 200
    JSON_NESTING = 64 # far more than a valid file needs (a condition nests at most 8 deep), and far less than would strain the parsers

    # enabled is nil when the file does not say, so an import leaves an existing rule's flag as it is.
    Rule = Data.define(:definition, :enabled)

    # One problem: a JSON Pointer ("/" for the whole document) and what is wrong there.
    Problem = Data.define(:pointer, :message) do
      def to_s = "#{pointer}: #{message}"
    end

    RULE_POINTER = "/rules/0" # where parse_rule puts the rule it is given

    # Counts how deep a YAML document nests, from the parser's events, and stops at the first level past the limit.
    # Psych builds Ruby objects recursively, so a file of a few hundred KB of "[[[[" would exhaust the stack in
    # safe_load; this streaming pass needs no recursion and stops early (review of #130).
    class DepthLimit < Psych::Handler
      class Exceeded < StandardError; end

      def initialize(max)
        super()
        @max = max
        @depth = 0
      end

      def start_sequence(*) = deeper

      def start_mapping(*) = deeper

      def end_sequence = @depth -= 1

      def end_mapping = @depth -= 1

      private

      def deeper
        @depth += 1
        raise Exceeded if @depth > @max
      end
    end

    # platforms: the file's `platforms` (UB-S20), or nil when it has none or is not valid.
    attr_reader :rules, :problems, :platforms

    def self.parse(text, manifest: ConfigManifest.current) = new(manifest, text:).freeze

    # YAML read safely: no objects, no aliases, and nested at most JSON_NESTING deep (checked first, without
    # recursion). Raises DepthLimit::Exceeded or a Psych::Exception. Shared with the dashboard's condition text.
    def self.safe_yaml(text)
      Psych::Parser.new(DepthLimit.new(JSON_NESTING)).parse(text)
      YAML.safe_load(text, permitted_classes: [], aliases: false)
    end

    # One rule on its own (a Hash, as a file holds it), as the dashboard edits it (P2-S14): the same checks as a
    # file, with each pointer into the rule rather than the file ("/condition/eq", not "/rules/0/condition/eq").
    def self.parse_rule(rule, manifest: ConfigManifest.current) = new(manifest, rule:).freeze

    # ["<pointer>: <message>"]
    def errors = problems.map(&:to_s)

    def valid? = problems.empty?

    private

    def initialize(manifest, text: nil, rule: nil)
      @manifest = manifest
      @rules = []
      @problems = []
      data = text ? read(text) : wrap(rule)
      nul_problems(data) if @problems.empty?
      validate(data) if @problems.empty? # a file that could not be read, or holds a NUL, has nothing more to check
      @platforms = data["platforms"] if @problems.empty? && text
      @rules = [] if @problems.any?
      @problems = @problems.first(MAX_ERRORS)
      @problems = @problems.map { |problem| problem.with(pointer: within_rule(problem.pointer)) } unless text
    end

    def read(text)
      return problem("/", "is larger than #{MAX_BYTES / 1.megabyte} MiB") if text.bytesize > MAX_BYTES
      return problem("/", "is not UTF-8 text") unless text.dup.force_encoding(Encoding::UTF_8).valid_encoding?

      plain(self.class.safe_yaml(text))
    rescue DepthLimit::Exceeded
      problem("/", "is nested more than #{JSON_NESTING} levels deep")
    rescue Psych::Exception => e
      problem("/", "is not a plain YAML or JSON document (#{e.message.truncate(200)})")
    end

    # A rule given as data has no text to measure, so it is limited by its size as JSON. A file keeps the limit on
    # its own text in read, since escaping can make its JSON larger than the file (review of #126).
    def wrap(rule)
      rule = plain(rule, max_bytes: MAX_BYTES)
      { "format_version" => FORMAT_VERSION, "rules" => [ rule ] } if @problems.empty?
    end

    # Through JSON, so keys are strings and anything JSON cannot hold (such as .nan) is refused here.
    def plain(data, max_bytes: nil)
      json = JSON.generate(data, max_nesting: JSON_NESTING)
      return problem("/", "is larger than #{MAX_BYTES / 1.megabyte} MiB") if max_bytes && json.bytesize > max_bytes

      JSON.parse(json, max_nesting: JSON_NESTING)
    rescue JSON::NestingError
      problem("/", "is nested more than #{JSON_NESTING} levels deep")
    rescue JSON::GeneratorError
      problem("/", "holds a value JSON cannot represent, such as NaN or infinity")
    end

    def within_rule(pointer)
      return pointer unless pointer == RULE_POINTER || pointer.start_with?("#{RULE_POINTER}/")

      pointer.delete_prefix(RULE_POINTER).presence || "/"
    end

    # PostgreSQL cannot store U+0000 in text or jsonb, so a NUL anywhere is a problem in the file, not a
    # failed write (review of #101).
    def nul_problems(value, pointer = "")
      case value
      when Hash
        value.each do |key, sub|
          problem(pointer, "has a key containing a NUL character") if key.include?("\0")
          nul_problems(sub, "#{pointer}/#{escape(key)}")
        end
      when Array then value.each_with_index { |sub, index| nul_problems(sub, "#{pointer}/#{index}") }
      when String then problem(pointer, "contains a NUL character") if value.include?("\0")
      end
    end

    def escape(key) = key.gsub("~", "~0").gsub("/", "~1")

    def validate(data)
      CisRules.schemer.validate(data).each { |error| problem(error.fetch("data_pointer"), error.fetch("error").sub(/\A\w+ at (`[^`]*`|root) /, "")) }
      return unless data.is_a?(Hash) && data["rules"].is_a?(Array)

      seen = {}
      platforms = data["platforms"] if covering?(data["platforms"])
      data["rules"].each_with_index do |rule, index|
        next unless CisRules.rule_schemer.valid?(rule) # its problems are listed above; checking the rest would only add noise

        pointer = "/rules/#{index}"
        if (first = seen[rule["key"]])
          problem("#{pointer}/key", "#{rule['key']} is already used by /rules/#{first}")
        else
          seen[rule["key"]] = index
        end
        # A file's platforms must cover its own rules, or a copied header would let DISABLE_MISSING disable another
        # platform's rules while the file adds its own (review of #395). Checked whatever the import's options.
        if platforms && !Scope.within?(rule["applies_to"], platforms)
          problem("/platforms", "does not cover #{rule['key']} (#{pointer}): every rule in the file must apply within the file's platforms")
        end
        fact = @manifest.fact(rule["fact"])
        next problem("#{pointer}/fact", "#{rule['fact']} is not in the fact manifest") unless fact

        Condition.problems(rule["condition"], fact, "#{pointer}/condition").each { |at, message| problem(at, message) }
        @rules << Rule.new(definition: Definition.from_h(rule), enabled: rule["enabled"])
      end
    end

    # Whether the platforms are well formed enough to check rules against (the schema lists their problems otherwise).
    def covering?(platforms)
      platforms.is_a?(Array) && platforms.all? { |platform| platform.is_a?(Hash) && platform["distribution"].is_a?(String) && platform["versions"].is_a?(Array) }
    end

    def problem(pointer, message)
      @problems << Problem.new(pointer: pointer.presence || "/", message:)
      nil
    end
  end
end
