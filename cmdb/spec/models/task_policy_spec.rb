require "rails_helper"

RSpec.describe TaskPolicy do
  it "allows a valid task of a type without server-side lists" do
    expect(described_class.refusal("refresh_reports", {})).to be_nil
    expect(described_class.refusal("apply_package_updates", {})).to be_nil
  end

  it "refuses unknown types and invalid parameters, with pointers into the request" do
    expect(described_class.refusal("reboot", {})).to eq(TaskPolicy::Refusal.new(reason: "unknown_type", errors: [ { "pointer" => "/type", "problem" => "is not a task type in the catalog" } ]))
    expect(described_class.refusal("refresh_reports", { "types" => [ "config" ] }))
      .to eq(TaskPolicy::Refusal.new(reason: "invalid_params", errors: [ { "pointer" => "/parameters/types", "problem" => "is not a parameter of refresh_reports" } ]))
  end

  it "refuses every restart while the server allowlist is empty (DEC-15)" do
    expect(described_class.restart_allowlist).to eq([])
    expect(described_class.refusal("restart_service", { "service" => "nginx.service" }).reason).to eq("not_allowed_on_server")
  end

  it "always refuses protected services, even when listed (DEC-15)" do
    protected = %w[fleet-agent.service ssh.service sshd.service SSH.service systemd-journald.service systemd-networkd.service
                   networking.service NetworkManager.service ifup@eth0.service dbus.service dbus-broker.service
                   sshd@blue.service ssh@1.service fleet-agent-rollback.service fleet-agent@x.service
                   NetworkManager-dispatcher.service dbus@user.service]
    allow(described_class).to receive(:restart_allowlist).and_return((protected + %w[nginx.service]).map { |service| TaskAllowedService.new(service:) })
    protected.each { |service| expect(described_class.refusal("restart_service", { "service" => service })&.reason).to eq("protected_service"), service }
    expect(described_class.refusal("restart_service", { "service" => "nginx.service" })).to be_nil
    expect(described_class.protected_service?("systemd-resolved.service")).to be(true)
    expect(described_class.protected_service?("my-systemd-app.service")).to be(false)
    expect(described_class.protected_service?("fleet-agentx.service")).to be(true) # a prefix, as on the agent
    expect(described_class.protected_service?("sshguard.service")).to be(false)
  end

  it "protects the same units as the agent, whose tests read the same file (DEC-15, #452)" do
    shared = JSON.parse(Rails.root.join("../docs/api/tasks/protected-services.json").read)
    expect(shared.keys).to eq(%w[protected not_protected])
    expect(shared.fetch("protected")).to include("sshd-keygen.service", "sshd-unix-local@x.service")
    expect(shared.fetch("protected").reject { |service| described_class.protected_service?(service) }).to eq([])
    expect(shared.fetch("not_protected")).to include("sshguard.service")
    expect(shared.fetch("not_protected").select { |service| described_class.protected_service?(service) }).to eq([])
  end

  it "reads the allowlist, and for a host only the entries that apply to it (P3-S06, Q31)" do
    allow_restart("nginx.service", tag: "web")
    allow_restart("chrony.service")
    web = build(:host, tags: %w[web])
    db = build(:host, tags: %w[db])
    expect(described_class.refusal("restart_service", { "service" => "nginx.service" })).to be_nil
    expect(described_class.refusal("restart_service", { "service" => "nginx.service" }, host: web)).to be_nil
    expect(described_class.refusal("restart_service", { "service" => "nginx.service" }, host: db))
      .to eq(TaskPolicy::Refusal.new(reason: "not_allowed_on_server", errors: [ { "pointer" => "/parameters/service", "problem" => "is not on the server's restart allowlist for this host" } ]))
    expect(described_class.refusal("restart_service", { "service" => "chrony.service" }, host: db)).to be_nil
    expect(described_class.refusal("restart_service", { "service" => "postgresql.service" })&.reason).to eq("not_allowed_on_server")
  end
end
