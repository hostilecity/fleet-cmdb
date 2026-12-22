module CisRules
  # Which stored rules an import may disable when it disables the rules its file does not list (UB-S20, DEC-36).
  #
  # A file says which systems it covers with `platforms` (each a distribution and its versions). Such an import
  # disables only missing rules that lie within those platforms, so importing ubuntu-26.04.yml never disables a
  # Debian rule, and the reverse. A file without `platforms` keeps the old behaviour (every missing rule) only while
  # the stored rules and the file name one distribution between them; past that, the import is refused.
  module Scope
    REFUSED = "this file does not say which platforms it covers, so it cannot disable missing rules safely. " \
              "Add platforms to the file, or import it without disabling missing rules"

    module_function

    # Whether every applies_to entry lies within the platforms: it names a distribution the platforms name, and lists
    # versions that are all among that distribution's versions there. An entry with no versions ("every release") is
    # never within, and nor is an empty applies_to, so neither is ever disabled by a scoped import.
    def within?(applies_to, platforms)
      allowed = platforms.each_with_object(Hash.new { |hash, key| hash[key] = [] }) { |platform, out| out[platform["distribution"]].concat(platform["versions"]) }
      applies_to.present? && applies_to.all? do |entry|
        versions = entry["versions"]
        versions.present? && allowed.key?(entry["distribution"]) && (versions - allowed[entry["distribution"]]).empty?
      end
    end

    # The reason an import that disables missing rules is refused, or nil: the file has no platforms while the stored
    # rules and the file's own rules name more than one distribution.
    def refusal(platforms, rules)
      return if platforms

      file_distributions = rules.flat_map { |rule| rule.definition.applies_to.map { |entry| entry["distribution"] } }
      REFUSED if (CisRule.distributions | file_distributions).size > 1
    end
  end
end
