# Guards the operator API contract in docs/api/operator (OP-CREDS #346, OP-S02, ADR 0033): every schema is valid, has
# valid and invalid examples, and the examples hold no real-looking data. OP-HOSTS's schemas are here, and
# OP-COMPLIANCE adds its own; the request specs load them through OperatorApi::Schema.
require "rails_helper"

RSpec.describe "Operator API contract (docs/api/operator)" do
  root = Rails.root.join("../docs/api/operator").expand_path
  schemas = root.glob("schemas/v*/*.schema.json").sort
  examples = root.glob("examples/v*/*/{valid,invalid}/*.json").sort

  it "has the v1 error shape, read by the server from the same folder" do
    expect(schemas.map { |path| path.relative_path_from(root).to_s }).to include("schemas/v1/error.response.schema.json")
    expect(OperatorApi::Schema.dir).to eq(root.join("schemas"))
    expect(OperatorApi::Schema.exists?("error.response", 1)).to be(true)
  end

  schemas.each do |path|
    describe path.relative_path_from(root).to_s do
      let(:schema) { JSON.parse(path.read) }
      let(:name) { path.basename(".schema.json").to_s }
      let(:mine) { examples.select { |example| example.dirname.dirname.basename.to_s == name && example.dirname.dirname.dirname == root.join("examples", path.dirname.basename) } }

      # Only request bodies are walked for unknown fields (OperatorApi::Schema.undeclared_pointers), so only request schemas
      # are held to the keywords the walk follows. A response schema may say more, as compliance.response's if/then does
      # (null counts when not evaluated; review of #360, N4).
      it "uses only what the unknown-field check can follow, if it is a request schema, so the 422 for unknown fields always applies" do
        expect(OperatorApi::Schema.unfollowed_keywords(schema)).to eq([]) if name.end_with?(".request")
      end

      it "is a valid draft 2020-12 schema with valid and invalid examples" do
        expect(schema["$schema"]).to eq("https://json-schema.org/draft/2020-12/schema")
        expect(JSONSchemer.validate_schema(schema).map { |error| error.fetch("error") }).to eq([])
        expect(mine.map { |example| example.dirname.basename.to_s }.uniq.sort).to eq(%w[invalid valid])
      end
    end
  end

  examples.each do |path|
    describe path.relative_path_from(root).to_s do
      let(:kind) { path.dirname.basename.to_s }
      let(:schema_path) { root.join("schemas", path.dirname.dirname.dirname.basename, "#{path.dirname.dirname.basename}.schema.json") }
      let(:data) { JSON.parse(path.read) }

      it "matches its schema as its folder says, and holds no real hostnames, addresses, or secrets" do
        errors = JSONSchemer.schema(JSON.parse(schema_path.read)).validate(data).to_a
        kind == "valid" ? expect(errors).to(eq([])) : expect(errors).not_to(be_empty)
        expect(ApiContract.real_data_problems(data)).to eq([])
      end
    end
  end

  it "documents every error code the operator API itself defines" do
    readme = root.join("README.md").read
    codes = [ OperatorApi::ScopeRequired, OperatorApi::InvalidRequest, OperatorApi::NotFound, OperatorApi::TooManyPendingHosts,
              OperatorApi::HostExists, OperatorApi::HostEnrolled, OperatorApi::HostNotActive, OperatorApi::HostRetired, OperatorApi::HostnameMismatch,
              AgentApi::Unauthorized, AgentApi::RateLimited, AgentApi::Overloaded, AgentApi::ValidationFailed, AgentApi::PayloadTooLarge ].map(&:code)
    codes.each { |code| expect(readme).to include("`#{code}`") }
  end
end
