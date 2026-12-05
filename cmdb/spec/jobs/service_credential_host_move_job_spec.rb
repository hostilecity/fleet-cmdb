require "rails_helper"

# The resume of a replace's batched host move (OP-CREDS #346, owner decision on review of #349).
RSpec.describe ServiceCredentialHostMoveJob do
  def make = ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:retire], expiry: "90d", actor: Audit::SYSTEM).record

  it "every 5 minutes finishes every move left unfinished, and leaves finished and superseded ones alone" do
    stub_const("ServiceCredentials::HostMove::BATCH_SIZE", 1)
    first = make
    create_list(:host, 2, created_by_service_credential: first)
    middle = ServiceCredentials::Replace.call(first, expiry: "90d", actor: Audit::SYSTEM, budget: 0).record
    newest = ServiceCredentials::Replace.call(middle, expiry: "90d", actor: Audit::SYSTEM, budget: 0).record
    other = make
    create(:host, created_by_service_credential: other)
    done = ServiceCredentials::Replace.call(other, expiry: "90d", actor: Audit::SYSTEM, budget: nil).record
    expect { described_class.perform_now }.to change { AuditEntry.where(action: Audit::Actions::SERVICE_CREDENTIAL_HOSTS_MOVED).count }.by(1)
    expect(Host.where(created_by_service_credential_id: [ first.id, middle.id ]).count).to eq(0)
    expect(newest.reload.host_move_finished_at).to be_present
    expect(middle.reload.host_move_finished_at).to be_nil # superseded: the newest took its hosts
    expect(done.reload.host_move_finished_at).to be_present
    expect { described_class.perform_now(middle.id) }.not_to(change { AuditEntry.count })
  end

  it "is scheduled in production and development, on a worker's queue" do
    recurring = YAML.load_file(Rails.root.join("config/recurring.yml"))
    %w[production development].each { |env| expect(recurring.dig(env, "service_credential_host_moves")).to eq("class" => described_class.name, "schedule" => "every 5 minutes") }
    expect(described_class.new.queue_name).to eq("default")
  end
end
