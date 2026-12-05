module OperatorApi
  # Request validation against the JSON Schemas in docs/api/operator/schemas, the operator API's contract (OP-S02), with
  # the agent API's lookup (AgentApi::Schema::Lookup). The version is the path's (/api/operator/v1), not a body field.
  #
  # Unknown fields are refused here, not ignored, and the walk that finds them follows only properties, items, and
  # additionalProperties. So a schema built with a keyword the walk cannot follow ($ref, allOf, anyOf, oneOf, if/then/else,
  # patternProperties, and the like) fails loudly (Unsupported, a 500) rather than letting every field through
  # (review of #349). spec/contract/operator_api_contract_spec.rb refuses such a schema before it ships.
  module Schema
    extend AgentApi::Schema::Lookup

    class Unsupported < StandardError; end

    UNFOLLOWED = %w[$ref $dynamicRef allOf anyOf oneOf not if then else dependentSchemas patternProperties unevaluatedProperties propertyNames].freeze

    def self.dir = OperatorApi.config.schemas_dir

    # As AgentApi::Schema's, after checking the schema uses nothing the walk cannot follow.
    def self.undeclared_pointers(name, version, data)
      found = unfollowed_keywords(document(name, version))
      raise Unsupported, "#{name}.schema.json uses #{found.join(', ')}, which the unknown-field check cannot follow" if found.any?

      super
    end

    # Every keyword in UNFOLLOWED used anywhere in the schema (as a keyword, not as a property's name).
    def self.unfollowed_keywords(node, found = [])
      case node
      when Hash
        node.each do |key, value|
          if key == "properties" && value.is_a?(Hash) then value.each_value { |sub| unfollowed_keywords(sub, found) }
          else
            found << key if UNFOLLOWED.include?(key)
            unfollowed_keywords(value, found)
          end
        end
      when Array then node.each { |sub| unfollowed_keywords(sub, found) }
      end
      found.uniq
    end
  end
end
