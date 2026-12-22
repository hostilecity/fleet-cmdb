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

    it "touches no host, in one short transaction, so its cost does not grow with the lineage's hosts; inserting the successor revokes the old one" do
      preregistered(old, 5)
      statements = []
      callback = ->(*, payload) { statements << payload[:sql] }
      now = Time.current.change(usec: 0)
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { ServiceCredentials::Replace.call(old, expiry: "1y", actor: Audit::SYSTEM, now:) }
      expect(statements.grep(/\bhosts\b/i)).to be_empty
      expect(statements.grep(/FOR UPDATE/).size).to eq(1)
      expect(statements.grep(/\AUPDATE "service_credentials"/)).to be_empty # the database's guard revokes it
      expect(old.reload.revoked_at).to eq(now)
    end

    it "replaces an expired credential that is not revoked, so the tool gets its hosts back under the API" do
      hosts = preregistered(old, 2)
      later = old.expires_at + 30.days
      issued = ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator, now: later)
      expect(issued.record.managed_hosts).to match_array(hosts)
      expect(ServiceCredential.lock_for_write(issued.record.id, now: later)).to eq(issued.record)
      expect(old.reload.revoked_at).to eq(later)
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED).sole.changeset["expires"]).to eq([ old.expires_at.utc.iso8601, (later + 90.days).utc.iso8601 ])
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

    describe "the database's guard (owner, 2026-12-05): each plain-SQL path is refused" do
      let(:c) { ServiceCredential.connection }
      let(:successor) { ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator).record }

      def refused(sql, message) = expect { ServiceCredential.transaction(requires_new: true) { c.execute(sql) } }.to raise_error(ActiveRecord::StatementInvalid, message)

      def insert_credential(id:, lineage:, replaced_from: nil, revoked: false)
        "INSERT INTO service_credentials (id, lineage_id, replaced_from_id, name, scopes, key_id, secret_digest, revoked_at, created_at, updated_at) " \
          "VALUES (#{id}, #{lineage}, #{replaced_from || 'NULL'}, 'x', '{hosts:read}', 'svc_#{SecureRandom.alphanumeric(20)}', 'x', #{revoked ? 'now()' : 'NULL'}, now(), now())"
      end

      # Statements the guard would refuse first, run with every trigger off, so only the constraint or index named is left.
      def unguarded(sql, message)
        expect do
          ServiceCredential.transaction(requires_new: true) do
            c.execute("SET LOCAL session_replication_role = replica")
            c.execute(sql)
          end
        end.to raise_error(ActiveRecord::StatementInvalid, message)
      end

      it "never un-revokes or rewrites a revocation" do
        ServiceCredentials.revoke!(successor, actor: operator)
        refused("UPDATE service_credentials SET revoked_at = NULL WHERE id = #{old.id}", /a revoked service credential stays revoked/)
        refused("UPDATE service_credentials SET revoked_at = now() - interval '1 day' WHERE id = #{old.id}", /stays revoked/)
        expect(old.reload.revoked?).to be(true)
      end

      it "lets no credential join a lineage except by replacing its live credential: no adopting a revoked tail" do
        ServiceCredentials.revoke!(successor, actor: operator) # a revoke with no replace: the lineage has no live credential
        id = c.select_value("SELECT nextval(pg_get_serial_sequence('service_credentials', 'id'))")
        refused(insert_credential(id:, lineage: old.lineage_id, replaced_from: successor.id), /is revoked: a credential joins a lineage only by replacing its live credential/)
        refused(insert_credential(id:, lineage: old.lineage_id), /service_credentials_lineage_root/) # nor as a root with a foreign lineage
      end

      it "refuses a successor whose predecessor it cannot see, rather than skipping its check" do
        id = c.select_value("SELECT nextval(pg_get_serial_sequence('service_credentials', 'id'))")
        refused(insert_credential(id:, lineage: old.lineage_id, replaced_from: id - 1 + 1_000_000), /does not exist \(or is not visible to this transaction\): a successor needs its predecessor/)
      end

      it "revokes the predecessor when a successor is inserted in plain SQL, so a lineage never has two live credentials" do
        live = successor
        id = c.select_value("SELECT nextval(pg_get_serial_sequence('service_credentials', 'id'))")
        c.execute(insert_credential(id:, lineage: live.lineage_id, replaced_from: live.id))
        expect(live.reload.revoked?).to be(true)
        expect(ServiceCredential.where(lineage_id: old.lineage_id, revoked_at: nil).pluck(:id)).to eq([ id ])
      end

      it "never changes a credential's id, lineage, or predecessor, and never deletes or truncates one" do
        fresh = ServiceCredential.issue!(name: "x", scopes: %w[hosts:read], expiry: "90d", created_by: nil).record
        refused("UPDATE service_credentials SET lineage_id = #{fresh.id} WHERE id = #{successor.id}", /id, lineage, and predecessor never change/)
        refused("UPDATE service_credentials SET replaced_from_id = NULL WHERE id = #{successor.id}", /never change/)
        # A successor with no successor and no host passes every constraint with a new id; only the guard keeps the id
        # its audit entries point at.
        refused("UPDATE service_credentials SET id = id + 1000000 WHERE id = #{successor.id}", /id, lineage, and predecessor never change/)
        refused("DELETE FROM service_credentials WHERE id = #{fresh.id}", /revoked, never deleted/)
        refused("TRUNCATE service_credentials CASCADE", /revoked, never deleted/)
      end

      it "never moves a host between lineages, nor gives a host made elsewhere a lineage, in plain SQL or through the model" do
        host = preregistered(successor).first
        fresh = ServiceCredential.issue!(name: "x", scopes: %w[hosts:read], expiry: "90d", created_by: nil).record
        refused("UPDATE hosts SET created_by_service_credential_id = #{fresh.id}, created_by_lineage_id = #{fresh.lineage_id} WHERE id = #{host.id}",
                /the service credential and lineage that created a host never change/)
        expect { ServiceCredential.transaction(requires_new: true) { host.update!(created_by_service_credential: old) } }.to raise_error(ActiveRecord::StatementInvalid, /never change/)
        dashboard = create(:host)
        refused("UPDATE hosts SET created_by_service_credential_id = #{fresh.id}, created_by_lineage_id = #{fresh.lineage_id} WHERE id = #{dashboard.id}", /never change/)
        refused("UPDATE hosts SET created_by_service_credential_id = NULL, created_by_lineage_id = NULL WHERE id = #{host.id}", /never change/)
      end

      it "backs the guard with constraints that hold on their own: a root's lineage, the inherited lineage, no cycle, one live, one successor, the host's lineage" do
        s1 = successor
        s2 = ServiceCredentials::Replace.call(s1, expiry: "90d", actor: operator).record
        fresh = ServiceCredential.issue!(name: "x", scopes: %w[hosts:read], expiry: "90d", created_by: nil).record
        unguarded("UPDATE service_credentials SET replaced_from_id = #{s2.id} WHERE id = #{s1.id}", /service_credentials_replaced_from_earlier/) # only the cycle check
        unguarded("UPDATE service_credentials SET lineage_id = #{old.lineage_id} WHERE id = #{fresh.id}", /service_credentials_lineage_root/)
        # Foreign keys are triggers too, so these two run with the guard on, on paths the guard lets through.
        id = c.select_value("SELECT nextval(pg_get_serial_sequence('service_credentials', 'id'))")
        ServiceCredentials.revoke!(fresh, actor: operator) # so only the inherited-lineage key can refuse the next one
        refused(insert_credential(id:, lineage: fresh.id, replaced_from: s2.id), /successor_inherits_lineage/)
        unguarded("UPDATE service_credentials SET revoked_at = NULL WHERE id = #{s1.id}", /index_service_credentials_one_live_per_lineage/)
        unguarded(insert_credential(id: id + 1, lineage: old.lineage_id, replaced_from: s1.id, revoked: true), /index_service_credentials_on_replaced_from_id/)
        host = preregistered(s2).first
        refused("INSERT INTO hosts (name, hostname, created_by_service_credential_id, created_by_lineage_id, created_at, updated_at) " \
                "VALUES ('h', 'h.example.lan', #{s2.id}, #{fresh.id}, now(), now())", /fk_hosts_created_by_service_credential/)
        unguarded("UPDATE hosts SET created_by_lineage_id = NULL WHERE id = #{host.id}", /hosts_created_by_lineage_with_credential/)
      end
    end

    it "is the system's from the command line" do
      issued = ServiceCredentials::Replace.call(old, expiry: "1y", actor: Audit::SYSTEM)
      expect(issued.record.created_by_operator).to be_nil
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED).sole.actor_type).to eq("system")
    end

    it "refuses a revoked credential, or another expiry, and writes nothing" do
      preregistered(old)
      counts = -> { [ ServiceCredential.count, AuditEntry.count ] }
      before = counts.()
      expect { ServiceCredentials::Replace.call(old, expiry: "30d", actor: operator) }.to raise_error(ArgumentError)
      expect(counts.()).to eq(before)
      ServiceCredentials.revoke!(old, actor: operator)
      before = counts.()
      expect { ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator) }
        .to raise_error(ServiceCredentials::ReplaceRefused, "this credential is revoked; only a credential that is not revoked can be replaced")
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
    # As if the API had pre-registered it: the guard refuses this update, so it runs with triggers off, here only.
    Host.connection.execute("SET LOCAL session_replication_role = replica")
    host.update_columns(created_by_service_credential_id: credential.id, created_by_lineage_id: credential.lineage_id)
    Host.connection.execute("SET LOCAL session_replication_role = origin")
    task = create_task(host)
    OperatorApi::Write.run(credential.id) { |locked| Enrollment::IssueToken.call(host: locked.managed_hosts.lock.find(host.id), actor: locked) }
    expect(task.reload.state).to eq("cancelled")
    actors = AuditEntry.where(action: [ Audit::Actions::TASK_CANCELLED, Audit::Actions::HOST_REENROLLMENT_STARTED, Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED ])
                       .order(:id).pluck(:action, :actor_type, :actor_id)
    expect(actors.map(&:first)).to contain_exactly(Audit::Actions::TASK_CANCELLED, Audit::Actions::HOST_REENROLLMENT_STARTED, Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED)
    expect(actors.map { |_, type, id| [ type, id ] }.uniq).to eq([ [ "service_credential", credential.id ] ])
  end
end
