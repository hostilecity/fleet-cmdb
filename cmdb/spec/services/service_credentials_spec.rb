require "rails_helper"

# Creating, revoking, and replacing service credentials (OP-CREDS #346, OP-S01, "Replace (owner, 2026-12-04)").
RSpec.describe ServiceCredentials do
  let(:operator) { create(:operator, email: "maker@example.com") }

  def entries(action) = AuditEntry.where(action:).order(:id)

  describe ".create!" do
    it "issues a credential and audits it with the operator, never the secret or its digest" do
      issued = described_class.create!(name: "  VM   console ", scopes: %w[hosts:read hosts:preregister], expiry: "1y", actor: operator)
      credential = issued.record
      expect([ credential.name, credential.scopes, credential.created_by_operator ]).to eq([ "VM console", %w[hosts:preregister hosts:read], operator ])
      entry = entries(Audit::Actions::SERVICE_CREDENTIAL_CREATED).sole
      expect([ entry.actor_type, entry.actor_id, entry.target_type, entry.target_id ]).to eq([ "operator", operator.id, "ServiceCredential", credential.id ])
      expect(entry.changeset).to eq("name" => "VM console", "key_id" => credential.key_id, "scopes" => %w[hosts:preregister hosts:read],
                                    "expiry" => "1y", "expires" => credential.expires_at.utc.iso8601)
      expect(entry.changeset.to_json).not_to include(issued.plaintext.split(".").last, credential.secret_digest)
    end

    it "records the system for the command line, and never as an expiry" do
      issued = described_class.create!(name: "First", scopes: %w[hosts:read], expiry: "never", actor: Audit::SYSTEM)
      expect(issued.record.created_by_operator).to be_nil
      expect(entries(Audit::Actions::SERVICE_CREDENTIAL_CREATED).sole.slice("actor_type", "actor_id")).to eq("actor_type" => "system", "actor_id" => nil)
      expect(entries(Audit::Actions::SERVICE_CREDENTIAL_CREATED).sole.changeset["expires"]).to eq("never")
    end

    it "refuses a bad name, scopes, or expiry with every problem, and saves nothing" do
      expect { described_class.create!(name: "", scopes: [], expiry: "30d", actor: operator) }.to raise_error(described_class::Invalid) do |error|
        expect(error.errors).to eq("expiry" => "Choose 90 days, 1 year, or never.", "name" => "Name can't be blank.", "scopes" => "Scopes must include at least one scope.")
        expect(error.message).to eq("Choose 90 days, 1 year, or never.")
      end
      expect { described_class.create!(name: "x", scopes: %w[tasks:create], expiry: "90d", actor: operator) }
        .to raise_error(described_class::Invalid, /unknown scope: tasks:create/)
      expect(ServiceCredential.count).to eq(0)
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_CREATED).count).to eq(0)
    end
  end

  describe ".revoke!" do
    it "revokes an active, expired, or never-expiring credential at once and audits it, once" do
      never = described_class.create!(name: "Never", scopes: %w[hosts:read], expiry: "never", actor: operator).record
      expect(described_class.revoke!(never, actor: operator)).to be(true)
      expect(never.reload.revoked?).to be(true)
      expect(described_class.revoke!(never, actor: operator)).to be(false)
      expired = described_class.create!(name: "Old", scopes: %w[hosts:read], expiry: "90d", actor: operator).record
      expect(described_class.revoke!(expired, actor: Audit::SYSTEM, now: expired.expires_at + 1.day)).to be(true)
      changes = entries(Audit::Actions::SERVICE_CREDENTIAL_REVOKED).map(&:changeset)
      expect(changes).to eq([ { "name" => "Never", "key_id" => never.key_id, "state" => %w[active revoked] },
                              { "name" => "Old", "key_id" => expired.key_id, "state" => %w[expired revoked] } ])
    end
  end

  describe ServiceCredentials::Replace do
    let!(:old) { ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:preregister hosts:retire], expiry: "90d", actor: operator).record }

    it "creates a successor with the same name and scopes and the chosen expiry, moves every host, revokes the old one, with one entry" do
      mine = create_list(:host, 3, created_by_service_credential: old)
      others = [ create(:host), create(:host, created_by_service_credential: ServiceCredential.issue!(name: "x", scopes: %w[hosts:read], expiry: "90d", created_by: nil).record) ]
      other_creator = others.last.created_by_service_credential_id
      replacer = create(:operator, email: "replacer@example.com")
      replace = ServiceCredentials::Replace.new(old, expiry: "never", actor: replacer)
      issued = replace.call
      successor = issued.record
      expect([ successor.name, successor.scopes, successor.expires_at, successor.replaced_from, successor.created_by_operator ])
        .to eq([ "VM console", %w[hosts:preregister hosts:retire], nil, old, replacer ])
      expect(ServiceCredential.authenticate("Bearer #{issued.plaintext}")).to eq(successor)
      expect(old.reload.revoked?).to be(true)
      expect(Host.where(id: mine.map(&:id)).pluck(:created_by_service_credential_id).uniq).to eq([ successor.id ])
      expect(others.map { |host| host.reload.created_by_service_credential_id }).to eq([ nil, other_creator ])
      expect(replace.hosts_moved).to eq(3)
      entry = AuditEntry.where(target_type: "ServiceCredential").where.not(action: Audit::Actions::SERVICE_CREDENTIAL_CREATED).sole
      expect(entry.action).to eq(Audit::Actions::SERVICE_CREDENTIAL_REPLACED)
      expect([ entry.actor_type, entry.actor_id, entry.target_id ]).to eq([ "operator", replacer.id, successor.id ])
      expect(entry.changeset).to eq("name" => "VM console", "scopes" => %w[hosts:preregister hosts:retire], "id" => [ old.id, successor.id ],
                                    "key_id" => [ old.key_id, successor.key_id ], "expiry" => "never",
                                    "expires" => [ old.expires_at.utc.iso8601, "never" ], "hosts_moved" => 3)
    end

    it "is the system's from the command line, and moves hosts in id order under one statement" do
      create_list(:host, 2, created_by_service_credential: old)
      sql = []
      callback = ->(*, payload) { sql << payload[:sql] if payload[:name] == "Replace service credential" }
      issued = ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { ServiceCredentials::Replace.call(old, expiry: "1y", actor: Audit::SYSTEM) }
      expect(issued.record.created_by_operator).to be_nil
      expect(sql.sole).to include("ORDER BY h.id FOR UPDATE")
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED).sole.actor_type).to eq("system")
    end

    it "refuses a revoked or expired credential, or another expiry, and writes nothing" do
      create(:host, created_by_service_credential: old)
      counts = -> { [ ServiceCredential.count, AuditEntry.count, Host.where(created_by_service_credential: old).count ] }
      before = counts.()
      expect { ServiceCredentials::Replace.call(old, expiry: "30d", actor: operator) }.to raise_error(ArgumentError)
      expect { ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator, now: old.expires_at) }
        .to raise_error(ServiceCredentials::ReplaceRefused, "this credential is expired; only an active credential can be replaced")
      expect(counts.()).to eq(before)
      ServiceCredentials.revoke!(old, actor: operator)
      before = counts.()
      expect { ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator) }.to raise_error(ServiceCredentials::ReplaceRefused, /is revoked/)
      expect(counts.()).to eq(before)
    end

    it "leaves everything as it was when any step fails" do
      hosts = create_list(:host, 2, created_by_service_credential: old)
      allow(Audit).to receive(:record).and_call_original
      allow(Audit).to receive(:record).with(hash_including(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED)).and_raise(ActiveRecord::StatementInvalid, "boom")
      before = [ ServiceCredential.count, AuditEntry.count ]
      expect { ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator) }.to raise_error(ActiveRecord::StatementInvalid)
      expect([ ServiceCredential.count, AuditEntry.count ]).to eq(before)
      expect(old.reload.usable?).to be(true)
      expect(hosts.map { |host| host.reload.created_by_service_credential_id }.uniq).to eq([ old.id ])
    end
  end

  # The new actor on the task cancellations an operator API write causes (OP-CREDS "The new audit actor"):
  # Task#transition! records whatever actor the write passes, here a re-enrollment through the dashboard's own service.
  it "records the credential as actor on the entries a write makes, task cancellations included" do
    credential = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:reenroll], expiry: "90d", actor: Audit::SYSTEM).record
    host = task_host
    host.update_column(:created_by_service_credential_id, credential.id)
    task = create_task(host)
    OperatorApi::Write.run(credential.id) { |locked| Enrollment::IssueToken.call(host: locked.created_hosts.lock.find(host.id), actor: locked) }
    expect(task.reload.state).to eq("cancelled")
    actors = AuditEntry.where(action: [ Audit::Actions::TASK_CANCELLED, Audit::Actions::HOST_REENROLLMENT_STARTED, Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED ])
                       .order(:id).pluck(:action, :actor_type, :actor_id)
    expect(actors.map(&:first)).to contain_exactly(Audit::Actions::TASK_CANCELLED, Audit::Actions::HOST_REENROLLMENT_STARTED, Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED)
    expect(actors.map { |_, type, id| [ type, id ] }.uniq).to eq([ [ "service_credential", credential.id ] ])
  end
end
