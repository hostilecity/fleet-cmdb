require "rails_helper"
require "rake"

# Service credentials from a shell on the server (OP-CREDS #346, OP-S01): create, revoke, and replace, audited as the
# system, the secret printed once.
RSpec.describe "service_credentials rake tasks" do
  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "service_credentials:create" } }

  def run(task, **env)
    Rake::Task[task].reenable
    originals = env.keys.to_h { |key| [ key, ENV.fetch(key, nil) ] }
    env.each { |key, value| ENV[key] = value }
    output = StringIO.new
    errors = StringIO.new
    $stdout = output
    $stderr = errors
    begin
      Rake::Task[task].invoke
    rescue SystemExit => e
      return [ output.string, errors.string, e.status ]
    end
    [ output.string, errors.string, 0 ]
  ensure
    $stdout = STDOUT
    $stderr = STDERR
    originals&.each { |key, value| ENV[key] = value }
  end

  def secret_line(output) = output.lines.last.strip

  it "creates the first credential, 90 days by default, prints the secret once, and audits it as the system" do
    output, = run("service_credentials:create", "NAME" => "VM console", "SCOPES" => "hosts:preregister, hosts:read")
    credential = ServiceCredential.sole
    expect(output).to include("Created VM console (#{credential.key_id}), scopes hosts:preregister, hosts:read, expires #{credential.expires_at.utc.iso8601}.",
                              "Secret, shown once")
    expect(ServiceCredential.authenticate("Bearer #{secret_line(output)}")).to eq(credential)
    expect(credential.expires_at).to be_within(1.minute).of(90.days.from_now)
    expect(credential.created_by_label).to eq("command line")
    expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_CREATED).sole.actor_type).to eq("system")
  end

  it "makes one that never expires, and refuses bad input with nothing made" do
    output, = run("service_credentials:create", "NAME" => "Lab", "SCOPES" => "hosts:read", "EXPIRES_IN" => "never")
    expect(output).to include("never expires (until revoked)")
    _, errors, status = run("service_credentials:create", "NAME" => "Bad", "SCOPES" => "tasks:create", "EXPIRES_IN" => "30d")
    expect(status).to eq(1)
    expect(errors).to include("Not created: Choose 90 days, 1 year, or never. and Scopes has an unknown scope: tasks:create.")
    _, errors, = run("service_credentials:create", "NAME" => nil)
    expect(errors).to include("Usage: bin/rails service_credentials:create")
    expect(ServiceCredential.count).to eq(1)
  end

  it "revokes at once, with no second factor, so a never-expiring credential is refused straight after" do
    issued = ServiceCredentials.create!(name: "Lab", scopes: %w[hosts:read], expiry: "never", actor: Audit::SYSTEM)
    output, = run("service_credentials:revoke", "KEY_ID" => issued.record.key_id)
    expect(output).to include("Revoked Lab (#{issued.record.key_id}). It stopped working at once.")
    expect(ServiceCredential.authenticate("Bearer #{issued.plaintext}")).to be_nil
    expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REVOKED).sole.actor_type).to eq("system")
    output, = run("service_credentials:revoke", "KEY_ID" => issued.record.key_id)
    expect(output).to include("was already revoked")
    _, errors, status = run("service_credentials:revoke", "KEY_ID" => "svc_nope;rm")
    expect([ errors, status ]).to eq([ "No service credential has key id svc_nope?rm.\n", 1 ])
    _, errors, = run("service_credentials:revoke", "KEY_ID" => nil)
    expect(errors).to include("Usage: KEY_ID=svc_...")
  end

  it "replaces: a new secret with the same scopes and lineage, which manages the hosts, the old one revoked, in one audited step" do
    issued = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:retire], expiry: "90d", actor: Audit::SYSTEM)
    hosts = create_list(:host, 2, created_by_service_credential: issued.record)
    output, = run("service_credentials:replace", "KEY_ID" => issued.record.key_id, "EXPIRES_IN" => "1y")
    successor = ServiceCredential.authenticate("Bearer #{secret_line(output)}")
    expect(output).to include("The old secret (#{issued.record.key_id}) stopped working at once. The new credential manages every host the old one did.", "Replaced with VM console (#{successor.key_id})")
    expect([ successor.scopes, successor.created_by_operator, successor.replaced_from ]).to eq([ %w[hosts:retire], nil, issued.record ])
    expect(ServiceCredential.authenticate("Bearer #{issued.plaintext}")).to be_nil
    expect(successor.managed_hosts).to match_array(hosts)
    expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED).sole.actor_type).to eq("system")
  end

  it "refuses to replace a revoked credential or with another expiry, changing nothing" do
    issued = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:read], expiry: "90d", actor: Audit::SYSTEM)
    _, errors, status = run("service_credentials:replace", "KEY_ID" => issued.record.key_id, "EXPIRES_IN" => "2y")
    expect([ errors, status ]).to eq([ "EXPIRES_IN must be one of 90d|1y|never.\n", 1 ])
    ServiceCredentials.revoke!(issued.record, actor: Audit::SYSTEM)
    _, errors, = run("service_credentials:replace", "KEY_ID" => issued.record.key_id, "EXPIRES_IN" => nil)
    expect(errors).to eq("Not replaced: this credential is revoked; only a credential that is not revoked can be replaced. Nothing was changed.\n")
    expect(ServiceCredential.count).to eq(1)
  end
end
