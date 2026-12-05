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

    def preregistered(credential, count = 1) = Array.new(count) { Host.register!(attributes_for(:host), actor: credential, created_by_service_credential: credential) }

    it "creates a successor in the old credential's lineage, with the same name and scopes and the chosen expiry, revokes the old one, with one entry" do
      mine = preregistered(old, 3)
      other = ServiceCredential.issue!(name: "x", scopes: %w[hosts:read], expiry: "90d", created_by: nil).record
      theirs = preregistered(other).first
      dashboard = create(:host)
      replacer = create(:operator, email: "replacer@example.com")
      issued = ServiceCredentials::Replace.call(old, expiry: "never", actor: replacer)
      successor = issued.record
      expect([ successor.name, successor.scopes, successor.expires_at, successor.replaced_from, successor.created_by_operator, successor.lineage_id ])
        .to eq([ "VM console", %w[hosts:preregister hosts:retire], nil, old, replacer, old.lineage_id ])
      expect(ServiceCredential.authenticate("Bearer #{issued.plaintext}")).to eq(successor)
      expect([ old.reload.revoked?, old.replaced_by ]).to eq([ true, successor ])
      expect(successor.managed_hosts).to match_array(mine) # every one at once
      expect(old.managed_hosts).to be_empty # the old credential none
      expect(other.managed_hosts).to eq([ theirs ])
      expect(mine.map { |host| host.reload.created_by_service_credential_id }.uniq).to eq([ old.id ]) # the record of who made them stays
      expect(dashboard.reload.created_by_lineage_id).to be_nil
      entry = AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED).sole
      expect([ entry.actor_type, entry.actor_id, entry.target_id ]).to eq([ "operator", replacer.id, successor.id ])
      expect(entry.changeset).to eq("name" => "VM console", "scopes" => %w[hosts:preregister hosts:retire], "id" => [ old.id, successor.id ],
                                    "key_id" => [ old.key_id, successor.key_id ], "expiry" => "never",
                                    "expires" => [ old.expires_at.utc.iso8601, "never" ])
    end

    it "touches no host, in one short transaction, so its cost does not grow with the lineage's hosts" do
      preregistered(old, 5)
      statements = []
      callback = ->(*, payload) { statements << payload[:sql] }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { ServiceCredentials::Replace.call(old, expiry: "1y", actor: Audit::SYSTEM) }
      expect(statements.grep(/\bhosts\b/i)).to be_empty
      expect(statements.grep(/FOR UPDATE/).size).to eq(1)
      expect(statements.index { |sql| sql.start_with?("UPDATE \"service_credentials\"") }).to be < statements.index { |sql| sql.start_with?("INSERT INTO \"service_credentials\"") }
    end

    it "lets a superseding replace take the lineage on: the newest credential manages every host, the earlier ones none" do
      hosts = preregistered(old, 2)
      middle = ServiceCredentials::Replace.call(old, expiry: "90d", actor: Audit::SYSTEM).record
      hosts += preregistered(middle)
      newest = ServiceCredentials::Replace.call(middle, expiry: "90d", actor: Audit::SYSTEM).record
      expect([ newest.lineage_id, middle.lineage_id ]).to eq([ old.lineage_id, old.lineage_id ])
      expect(newest.managed_hosts).to match_array(hosts)
      expect([ old.reload.managed_hosts, middle.reload.managed_hosts ]).to all(be_empty)
      expect(hosts.last.reload.created_by_service_credential_id).to eq(middle.id)
    end

    it "leaves a revoked lineage's hosts to no credential: a new credential starts its own lineage and cannot join it" do
      hosts = preregistered(old, 2)
      ServiceCredentials.revoke!(old, actor: operator)
      fresh = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:preregister hosts:retire], expiry: "90d", actor: operator).record
      expect(fresh.lineage_id).to eq(fresh.id)
      expect(fresh.managed_hosts).to be_empty
      expect(old.reload.managed_hosts).to be_empty
      expect { ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator) }.to raise_error(ServiceCredentials::ReplaceRefused, /is revoked/)
      expect(Host.where(id: hosts.map(&:id), created_by_lineage_id: old.lineage_id).count).to eq(2) # theirs still, for the dashboard
    end

    it "keeps the lineage honest in the database" do
      successor = ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator).record
      savepoint = ->(&change) { ServiceCredential.transaction(requires_new: true, &change) }
      fresh = ServiceCredential.issue!(name: "x", scopes: %w[hosts:read], expiry: "90d", created_by: nil).record
      expect { savepoint.() { fresh.update_column(:lineage_id, old.lineage_id) } }.to raise_error(ActiveRecord::StatementInvalid, /service_credentials_lineage_root/)
      ServiceCredentials.revoke!(fresh, actor: operator) # so only the lineage rule can refuse the next one
      expect { savepoint.() { successor.update_column(:lineage_id, fresh.id) } }.to raise_error(ActiveRecord::StatementInvalid, /successor_inherits_lineage/)
      expect { savepoint.() { old.update_column(:revoked_at, nil) } }.to raise_error(ActiveRecord::StatementInvalid, /one_live_per_lineage/)
      expect { savepoint.() { old.update_column(:replaced_from_id, successor.id) } }.to raise_error(ActiveRecord::StatementInvalid, /replaced_from_earlier|lineage_root/)
      successor.reload # the refused update_column left its value in memory
      host = Host.register!(attributes_for(:host), actor: successor, created_by_service_credential: successor)
      expect { savepoint.() { host.update_column(:created_by_lineage_id, fresh.id) } }.to raise_error(ActiveRecord::StatementInvalid, /fk_hosts_created_by_service_credential/)
      expect { savepoint.() { host.update_column(:created_by_lineage_id, nil) } }.to raise_error(ActiveRecord::StatementInvalid, /hosts_created_by_lineage_with_credential/)
    end

    it "is the system's from the command line" do
      issued = ServiceCredentials::Replace.call(old, expiry: "1y", actor: Audit::SYSTEM)
      expect(issued.record.created_by_operator).to be_nil
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED).sole.actor_type).to eq("system")
    end

    it "refuses a revoked or expired credential, or another expiry, and writes nothing" do
      preregistered(old)
      counts = -> { [ ServiceCredential.count, AuditEntry.count ] }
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
      hosts = preregistered(old, 2)
      allow(Audit).to receive(:record).and_call_original
      allow(Audit).to receive(:record).with(hash_including(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED)).and_raise(ActiveRecord::StatementInvalid, "boom")
      before = [ ServiceCredential.count, AuditEntry.count ]
      expect { ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator) }.to raise_error(ActiveRecord::StatementInvalid)
      expect([ ServiceCredential.count, AuditEntry.count ]).to eq(before)
      expect(old.reload.usable?).to be(true)
      expect(old.managed_hosts).to match_array(hosts)
    end
  end

  describe ".revoke!" do
    it "takes the credential's row lock first, so a revoke racing a replace or another revoke writes once" do
      credential = ServiceCredentials.create!(name: "Lab", scopes: %w[hosts:read], expiry: "90d", actor: operator).record
      statements = []
      callback = ->(*, payload) { statements << payload[:sql] }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { ServiceCredentials.revoke!(credential, actor: operator) }
      locked = statements.index { |sql| sql.include?("service_credentials") && sql.include?("FOR UPDATE") }
      written = statements.index { |sql| sql.start_with?("UPDATE \"service_credentials\"") }
      expect(locked).to be < written
    end
  end

  # The new actor on the task cancellations an operator API write causes (OP-CREDS "The new audit actor"):
  # Task#transition! records whatever actor the write passes, here a re-enrollment through the dashboard's own service.
  it "records the credential as actor on the entries a write makes, task cancellations included" do
    credential = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:reenroll], expiry: "90d", actor: Audit::SYSTEM).record
    host = task_host
    host.update_columns(created_by_service_credential_id: credential.id, created_by_lineage_id: credential.lineage_id)
    task = create_task(host)
    OperatorApi::Write.run(credential.id) { |locked| Enrollment::IssueToken.call(host: locked.created_hosts.lock.find(host.id), actor: locked) }
    expect(task.reload.state).to eq("cancelled")
    actors = AuditEntry.where(action: [ Audit::Actions::TASK_CANCELLED, Audit::Actions::HOST_REENROLLMENT_STARTED, Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED ])
                       .order(:id).pluck(:action, :actor_type, :actor_id)
    expect(actors.map(&:first)).to contain_exactly(Audit::Actions::TASK_CANCELLED, Audit::Actions::HOST_REENROLLMENT_STARTED, Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED)
    expect(actors.map { |_, type, id| [ type, id ] }.uniq).to eq([ [ "service_credential", credential.id ] ])
  end
end
