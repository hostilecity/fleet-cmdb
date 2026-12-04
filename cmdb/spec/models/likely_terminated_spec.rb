require "rails_helper"

# The "Likely terminated" flag and its bulk retire (#343, owner decision 2026-12-04).
RSpec.describe LikelyTerminated do
  let(:operator) { create(:operator) }
  let(:now) { Time.current }

  # An active host whose last heartbeat was `ago` before now, with liveness evaluated at now.
  def silent_host(name, ago)
    host = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan").first
    travel_to(now - ago) { record_heartbeat(host) }
    host
  end

  def evaluate! = Liveness.evaluate!(now:)

  let!(:gone) { silent_host("Gone VM", 8.days) }
  let!(:recent) { silent_host("Recent outage", 2.days) }
  let!(:online) { silent_host("Online VM", 0.seconds) }

  before { evaluate! }

  it "flags only an active, offline host silent for longer than the setting (7 days by default)" do
    expect(described_class.after).to eq(7.days)
    cutoff = described_class.cutoff(now:)
    expect(cutoff).to eq(now - 7.days)
    expect([ gone, recent, online ].map { |host| described_class.host?(host.reload, cutoff:) }).to eq([ true, false, false ])
    expect(described_class.count(cutoff:)).to eq(1)
  end

  it "does not flag a host awaiting first contact, or a revoked one" do
    awaiting = enrolled_host(name: "Never seen").first
    revoked = silent_host("Revoked VM", 9.days)
    evaluate!
    revoked.revoke!(actor: Audit::SYSTEM)
    cutoff = described_class.cutoff(now:)
    expect(described_class.host?(awaiting, cutoff:)).to be(false)
    expect(described_class.host?(revoked.reload, cutoff:)).to be(false)
    expect(described_class.count(cutoff:)).to eq(1)
  end

  # Review of #345, S1: the reviewer's case. A host silent for 30 days is re-enrolled (an operator issues a new token, and
  # an agent redeems it). Until the new agent's first heartbeat it is awaiting first contact, never flagged, and the bulk
  # retire leaves it alone.
  it "never flags or bulk-retires a re-enrolled host awaiting its first heartbeat" do
    returning = silent_host("Rebuilt VM", 30.days)
    evaluate!
    expect(described_class.host?(returning.reload, cutoff: described_class.cutoff(now:))).to be(true)

    token = Enrollment::IssueToken.call(host: returning, actor: operator) # begins the re-enrollment (active -> pending)
    expect(returning.reload.enrollment_state).to eq("pending")
    Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.1", schema_version: 1)
    evaluate!

    returning.reload
    expect(returning.enrollment_state).to eq("active")
    expect(returning.display_status).to eq("awaiting first contact")
    expect(returning.last_seen_at).to be_nil
    expect(described_class.host?(returning, cutoff: described_class.cutoff(now:))).to be(false)
    expect(HostComplianceSummary.find(returning.id).offline_last_seen_at).to be_nil
    expect(described_class.count(cutoff: described_class.cutoff(now:))).to eq(1) # only "Gone VM"
    expect(FleetList.new(terminated: "likely").hosts.map(&:id)).not_to include(returning.id)

    result = described_class.retire!(host_ids: [ returning.id ], actor: operator, now:)
    expect(result.retired).to be_empty
    expect(result.skipped).to eq([ returning ])
    expect(returning.reload.enrollment_state).to eq("active")
    expect(returning.status_events.count).to eq(2) # online, then offline: the history is kept

    # Its first heartbeat on the new credential makes it online, as a first enrollment's does.
    record_heartbeat(returning)
    expect(returning.reload.liveness_status).to eq("online")
  end

  it "clears the flag at the next heartbeat" do
    record_heartbeat(gone)
    expect(described_class.host?(gone.reload, cutoff: described_class.cutoff)).to be(false)
    expect(described_class.count).to eq(0)
  end

  it "follows the setting, and is off at 0" do
    Setting.update_likely_terminated_days!(1, actor: Audit::SYSTEM)
    expect(described_class.count(cutoff: described_class.cutoff(now:))).to eq(2)
    Setting.update_likely_terminated_days!("0", actor: Audit::SYSTEM)
    expect(described_class.after).to be_nil
    expect(described_class.cutoff).to be_nil
    expect(described_class.host?(gone.reload, cutoff: nil)).to be(false)
    expect(described_class.count(cutoff: nil)).to be_nil
  end

  it "counts in one query, over a partial index the filter's conditions imply" do
    expect(count_queries { described_class.count(cutoff: now - 7.days) }).to eq(1)
    # Structural, as for the fleet list's other partial indexes: the planner's choice on a test database depends on its
    # statistics. A range on offline_last_seen_at implies it is not NULL, so the filter implies the predicate. Plans at
    # 100,000 hosts are in the PR.
    predicate, definition = HostComplianceSummary.connection.select_rows(<<~SQL).first
      SELECT pg_get_expr(i.indpred, i.indrelid), pg_get_indexdef(i.indexrelid) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
       WHERE c.relname = 'host_compliance_summaries_likely_terminated'
    SQL
    expect(predicate).to eq("(((enrollment_state)::text = 'active'::text) AND (offline_last_seen_at IS NOT NULL))")
    expect(definition).to include("(offline_last_seen_at, host_id)")
    expect(described_class::SQL).to eq("summaries.enrollment_state = 'active' AND summaries.offline_last_seen_at < :cutoff")
    # The fleet list reads the flagged ids first, by the same conditions, so no sort walks its whole index.
    expect(described_class::FILTER_SQL).to include("summaries.host_id = ANY (ARRAY(SELECT", "flagged.enrollment_state = 'active' AND flagged.offline_last_seen_at < :cutoff")
  end

  describe ".retire!" do
    it "retires the flagged hosts exactly as the single Retire does, and leaves the others as they were" do
      single = silent_host("Single retire", 9.days)
      evaluate!
      single.retire!(actor: operator)
      single_entry = AuditEntry.for_target(single).where(action: Audit::Actions::HOST_RETIRED).sole

      result = described_class.retire!(host_ids: [ online.id, gone.id, recent.id, single.id, 0, -1 ], actor: operator)
      expect(result.retired).to eq([ gone ])
      expect(result.skipped.map(&:id)).to eq([ recent.id, online.id, single.id ].sort)
      expect(gone.reload.enrollment_state).to eq("retired")
      expect(gone.agent_credentials.active).to be_empty
      expect([ recent, online ].map { |host| host.reload.enrollment_state }).to eq(%w[active active])

      entry = AuditEntry.for_target(gone).where(action: Audit::Actions::HOST_RETIRED).sole
      comparable = ->(e) { e.attributes.slice("actor_type", "actor_id", "action", "target_type").merge("keys" => e.changeset.keys.sort) }
      expect(comparable.(entry)).to eq(comparable.(single_entry))
      expect(entry.changeset).to include("enrollment_state" => %w[active retired], "revoked_key_id" => be_present)
    end

    it "goes through Host#retire!, so tasks are cancelled as by the single Retire" do
      expect_any_instance_of(Host).to receive(:retire!).with(actor: operator).and_call_original
      described_class.retire!(host_ids: [ gone.id ], actor: operator)
    end

    it "skips a host that sent a heartbeat after the confirmation page" do
      record_heartbeat(gone)
      result = described_class.retire!(host_ids: [ gone.id ], actor: operator)
      expect(result.retired).to be_empty
      expect(result.skipped).to eq([ gone ])
      expect(gone.reload.enrollment_state).to eq("active")
    end

    it "retires nothing while the flag is off" do
      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      expect(described_class.retire!(host_ids: [ gone.id ], actor: operator).retired).to be_empty
    end

    it "refuses more than a page of hosts before changing anything" do
      stub_const("LikelyTerminated::MAX_PER_REQUEST", 1)
      expect { described_class.retire!(host_ids: [ gone.id, recent.id ], actor: operator) }.to raise_error(LikelyTerminated::TooMany)
      expect(gone.reload.enrollment_state).to eq("active")
    end
  end
end
