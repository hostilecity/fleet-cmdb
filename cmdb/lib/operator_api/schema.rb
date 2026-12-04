module OperatorApi
  # Request validation against the JSON Schemas in docs/api/operator/schemas, the operator API's contract (OP-S02), with
  # the agent API's lookup (AgentApi::Schema::Lookup). The version is the path's (/api/operator/v1), not a body field.
  module Schema
    extend AgentApi::Schema::Lookup

    def self.dir = OperatorApi.config.schemas_dir
  end
end
