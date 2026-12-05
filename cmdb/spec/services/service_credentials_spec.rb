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

    def replaced_entries = AuditEntry.where(action: [ Audit::Actions::SERVICE_CREDENTIAL_REPLACED, Audit::Actions::SERVICE_CREDENTIAL_HOSTS_MOVED ]).order(:id)

    it "creates a successor with the same name and scopes and the chosen expiry, revokes and links the old one, moves every host, with a start and a finish entry" do
      mine = create_list(:host, 3, created_by_service_credential: old)
      others = [ create(:host), create(:host, created_by_service_credential: ServiceCredential.issue!(name: "x", scopes: %w[hosts:read], expiry: "90d", created_by: nil).record) ]
      other_creator = others.last.created_by_service_credential_id
      replacer = create(:operator, email: "replacer@example.com")
      replace = ServiceCredentials::Replace.new(old, expiry: "never", actor: replacer)
      issued = replace.call
      successor = issued.record.reload
      expect([ successor.name, successor.scopes, successor.expires_at, successor.replaced_from, successor.created_by_operator ])
        .to eq([ "VM console", %w[hosts:preregister hosts:retire], nil, old, replacer ])
      expect(ServiceCredential.authenticate("Bearer #{issued.plaintext}")).to eq(successor)
      expect([ old.reload.revoked?, old.replaced_by ]).to eq([ true, successor ])
      expect(Host.where(id: mine.map(&:id)).pluck(:created_by_service_credential_id).uniq).to eq([ successor.id ])
      expect(others.map { |host| host.reload.created_by_service_credential_id }).to eq([ nil, other_creator ])
      expect([ replace.hosts_to_move, replace.hosts_moved, replace.finished? ]).to eq([ 3, 3, true ])
      expect([ successor.hosts_to_move, successor.host_move_finished_at.present?, successor.moving_hosts? ]).to eq([ 3, true, false ])
      start, finish = replaced_entries.to_a
      expect([ start.actor_type, start.actor_id, start.target_id ]).to eq([ "operator", replacer.id, successor.id ])
      expect(start.changeset).to eq("name" => "VM console", "scopes" => %w[hosts:preregister hosts:retire], "id" => [ old.id, successor.id ],
                                    "key_id" => [ old.key_id, successor.key_id ], "expiry" => "never",
                                    "expires" => [ old.expires_at.utc.iso8601, "never" ], "hosts_to_move" => 3)
      expect([ finish.action, finish.actor_id, finish.target_id ]).to eq([ Audit::Actions::SERVICE_CREDENTIAL_HOSTS_MOVED, replacer.id, successor.id ])
      expect(finish.changeset).to eq("name" => "VM console", "key_id" => successor.key_id, "hosts_moved" => 3)
    end

    it "writes one entry and moves nothing when the old credential has no hosts" do
      replace = ServiceCredentials::Replace.new(old, expiry: "90d", actor: Audit::SYSTEM)
      successor = replace.call.record
      expect([ replace.hosts_to_move, replace.finished?, successor.reload.host_move_finished_at.present? ]).to eq([ 0, true, true ])
      expect(replaced_entries.pluck(:action)).to eq([ Audit::Actions::SERVICE_CREDENTIAL_REPLACED ])
    end

    it "locks no host in the short transaction, then moves in batches, each its own transaction locking its hosts in id order" do
      stub_const("ServiceCredentials::HostMove::BATCH_SIZE", 2)
      create_list(:host, 5, created_by_service_credential: old)
      statements = []
      callback = ->(*, payload) { statements << payload[:sql] }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { ServiceCredentials::Replace.call(old, expiry: "1y", actor: Audit::SYSTEM, budget: nil) }
      replaced = statements.index { |sql| sql.include?("INSERT INTO \"audit_entries\"") }
      expect(statements.first(replaced).grep(/FROM hosts .*FOR UPDATE/)).to be_empty # the short transaction locks no host
      batches = statements.grep(/created_by_service_credential_id = .* ORDER BY id LIMIT 2 FOR UPDATE/)
      expect(batches.size).to eq(4) # 2 + 2 + 1, then one that finds none
      expect(statements.grep(/FOR SHARE/).size).to be >= 4 # the target credential first, in every batch
      expect(statements.grep(/\A(SAVEPOINT|BEGIN)/).size).to be >= 4 # each batch its own transaction
    end

    it "stops at the request's time budget, leaves the rest to the job, and the job finishes it once, as the system" do
      stub_const("ServiceCredentials::HostMove::BATCH_SIZE", 2)
      hosts = create_list(:host, 5, created_by_service_credential: old)
      replace = ServiceCredentials::Replace.new(old, expiry: "90d", actor: operator, budget: 0)
      successor = nil
      expect { successor = replace.call.record }.to have_enqueued_job(ServiceCredentialHostMoveJob).with(kind_of(Integer))
      expect([ replace.hosts_moved, replace.finished? ]).to eq([ 2, false ])
      expect(successor.reload.moving_hosts?).to be(true)
      expect(successor.managed_hosts.count).to eq(5) # every host already, moved or not
      expect(old.reload.managed_hosts).to be_empty # the old one none
      ServiceCredentialHostMoveJob.perform_now(successor.id)
      ServiceCredentialHostMoveJob.perform_now(successor.id) # again: nothing more, no second entry
      expect(hosts.map { |host| host.reload.created_by_service_credential_id }.uniq).to eq([ successor.id ])
      finish = AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_HOSTS_MOVED).sole
      expect([ finish.actor_type, finish.changeset["hosts_moved"] ]).to eq([ "system", 5 ])
    end

    it "resumes after a crash mid-move: the request still gets the secret, and the sweeper finishes the move" do
      stub_const("ServiceCredentials::HostMove::BATCH_SIZE", 2)
      hosts = create_list(:host, 5, created_by_service_credential: old)
      calls = 0
      allow_any_instance_of(ServiceCredentials::HostMove).to receive(:move_batch).and_wrap_original do |original| # rubocop:disable RSpec/AnyInstance
        raise ActiveRecord::ConnectionFailed, "lost" if (calls += 1) == 2

        original.call
      end
      replace = ServiceCredentials::Replace.new(old, expiry: "90d", actor: operator, budget: nil)
      issued = nil
      expect { issued = replace.call }.to have_enqueued_job(ServiceCredentialHostMoveJob)
      expect(ServiceCredential.authenticate("Bearer #{issued.plaintext}")).to eq(issued.record)
      expect([ replace.hosts_moved, replace.finished? ]).to eq([ 2, false ]) # the first batch had committed
      ServiceCredentialHostMoveJob.perform_now # the recurring sweep, no argument (calls is past 2 now)
      expect(hosts.map { |host| host.reload.created_by_service_credential_id }.uniq).to eq([ issued.record.id ])
      expect(issued.record.reload.host_move_finished_at).to be_present
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_HOSTS_MOVED).count).to eq(1)
    end

    it "reports nothing moved when even the read-back fails after a crash" do
      create_list(:host, 2, created_by_service_credential: old)
      allow_any_instance_of(ServiceCredentials::HostMove).to receive(:run).and_raise(ActiveRecord::ConnectionFailed) # rubocop:disable RSpec/AnyInstance
      lineage_calls = 0
      allow_any_instance_of(ServiceCredential).to receive(:lineage_ids).and_wrap_original do |original| # rubocop:disable RSpec/AnyInstance
        (lineage_calls += 1) > 1 ? raise(ActiveRecord::ConnectionFailed) : original.call
      end
      replace = ServiceCredentials::Replace.new(old, expiry: "90d", actor: operator)
      expect(replace.call.record).to be_persisted
      expect(replace.hosts_moved).to eq(0)
    end

    it "lets a newer replace take over a move it supersedes: the older move stops, the newest credential gets every host" do
      stub_const("ServiceCredentials::HostMove::BATCH_SIZE", 2)
      hosts = create_list(:host, 5, created_by_service_credential: old)
      middle = ServiceCredentials::Replace.call(old, expiry: "90d", actor: Audit::SYSTEM, budget: 0).record
      newest = ServiceCredentials::Replace.new(middle, expiry: "90d", actor: Audit::SYSTEM, budget: 0).then { |r| [ r.call.record, r.hosts_to_move ] }
      expect(newest.last).to eq(5) # the whole lineage's hosts, moved or not
      expect(ServiceCredentials::HostMove.new(middle, actor: Audit::SYSTEM).run).to have_attributes(superseded: true, moved: 0)
      expect([ middle.reload.managed_hosts.count, newest.first.managed_hosts.count ]).to eq([ 0, 5 ])
      ServiceCredentialHostMoveJob.perform_now
      expect(hosts.map { |host| host.reload.created_by_service_credential_id }.uniq).to eq([ newest.first.id ])
      expect(AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_HOSTS_MOVED).pluck(:target_id)).to eq([ newest.first.id ])
    end

    it "goes round again when a pass finds nothing but a row it went past is still there, and finishes only when none is left" do
      hosts = create_list(:host, 2, created_by_service_credential: old)
      successor = ServiceCredentials::Replace.call(old, expiry: "90d", actor: Audit::SYSTEM, budget: 0).record
      Host.where(id: hosts.map(&:id)).update_all(created_by_service_credential_id: old.id)
      ServiceCredential.where(id: successor.id).update_all(host_move_finished_at: nil)
      move = ServiceCredentials::HostMove.new(successor, actor: Audit::SYSTEM)
      batches = 0
      allow(move).to receive(:move_batch).and_wrap_original do |original|
        original.call.tap do
          # After the first batch, as if another mover had held this row when the pass went by: it is behind the cursor.
          Host.where(id: hosts.first.id).update_all(created_by_service_credential_id: old.id) if (batches += 1) == 1
        end
      end
      expect(move.run).to have_attributes(finished: true, moved: 3)
      expect(Host.where(created_by_service_credential_id: old.id)).to be_empty
    end

    it "is the system's from the command line" do
      create_list(:host, 2, created_by_service_credential: old)
      issued = ServiceCredentials::Replace.call(old, expiry: "1y", actor: Audit::SYSTEM, budget: nil)
      expect(issued.record.created_by_operator).to be_nil
      expect(replaced_entries.pluck(:actor_type)).to eq(%w[system system])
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

    it "leaves everything as it was when the short transaction fails" do
      hosts = create_list(:host, 2, created_by_service_credential: old)
      allow(Audit).to receive(:record).and_call_original
      allow(Audit).to receive(:record).with(hash_including(action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED)).and_raise(ActiveRecord::StatementInvalid, "boom")
      before = [ ServiceCredential.count, AuditEntry.count ]
      expect { ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator) }.to raise_error(ActiveRecord::StatementInvalid)
      expect([ ServiceCredential.count, AuditEntry.count ]).to eq(before)
      expect([ old.reload.usable?, old.replaced_by_id ]).to eq([ true, nil ])
      expect(hosts.map { |host| host.reload.created_by_service_credential_id }.uniq).to eq([ old.id ])
    end

    it "refuses a replaced credential that is not revoked, in the database" do
      successor = ServiceCredentials::Replace.call(old, expiry: "90d", actor: operator).record
      expect { old.update_column(:revoked_at, nil) }.to raise_error(ActiveRecord::StatementInvalid, /service_credentials_replaced_is_revoked/)
      expect(successor).to be_persisted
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
