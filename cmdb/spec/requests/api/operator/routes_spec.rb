require "rails_helper"

# Where the operator API is served, and what it can reach (OP-CREDS #346, OP-S02, ADR 0033, DEC-05, DEC-14).
RSpec.describe "Operator API routes", type: :request do
  let(:credential) { ServiceCredentials.create!(name: "VM console", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM).plaintext }

  it "is refused with an empty 404 on the dashboard hostname and on any unknown host, even with a valid credential" do
    [ HostSeparation.dashboard_host, "unknown.example.lan", "localhost" ].each do |name|
      host! name
      %w[/api/operator/v1 /api/operator/v1/hosts /api/operator/v1/hosts/1].each do |path|
        get path, headers: api_headers(credential)
        expect(response).to have_http_status(:not_found), "#{name}#{path}"
        expect(response.body).to eq("")
        post path, params: "{}", headers: api_headers(credential)
        expect(response).to have_http_status(:not_found)
      end
    end
  end

  it "answers an unknown path on the agent hostname with the JSON error, before authentication" do
    [ "/api/operator/v1", "/api/operator/v1/tasks", "/api/operator/v1/hosts/1/tasks" ].each do |path|
      get path
      expect_error(:not_found, "not_found")
    end
  end

  it "routes nothing to tasks, rules, releases, rollouts, settings, operators, or agents: only operator API controllers (DEC-14)" do
    routes = Rails.application.routes.routes.select { |route| route.path.spec.to_s.start_with?("/api/operator") }
    expect(routes).not_to be_empty
    expect(routes.map { |route| route.defaults[:controller] }.uniq).to all(start_with("operator_api/v1/"))
    controllers = routes.map { |route| "#{route.defaults[:controller]}_controller".camelize.constantize }.uniq
    expect(controllers).to all(be <= OperatorApi::V1::BaseController)
    routes.each do |route|
      action = route.defaults[:action]
      next if action == "not_found"

      controller = "#{route.defaults[:controller]}_controller".camelize.constantize
      expect(ServiceCredential::SCOPES).to include(controller.action_scopes[action]), "#{route.defaults[:controller]}##{action} declares no scope"
    end
  end

  it "takes only known scopes in a declaration" do
    expect { Class.new(OperatorApi::V1::BaseController) { requires_scope "tasks:create", :create } }.to raise_error(ArgumentError, /unknown scope/)
  end
end
