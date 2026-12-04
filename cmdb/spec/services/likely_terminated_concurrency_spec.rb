require "rails_helper"

# Review of #345, S4: the bulk retire's row lock is what keeps a host that comes back from being retired. A heartbeat
# commits on another connection after LikelyTerminated.retire! has checked the host and before it retires it. With the
# lock, the heartbeat waits until the retire commits and is then refused (the credential is revoked); without it, the
# heartbeat would commit in between and an online host would be retired. Runs outside the test transaction so each
# thread commits on its own connection.
RSpec.describe "Concurrent heartbeat during a bulk retire of likely terminated hosts" do
  self.use_transactional_tests = false

  let(:now) { Time.current }

  after do
    ids = @hosts.to_a.map(&:id)
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # hosts and audit are protected
    HostStatusEvent.where(host_id: ids).delete_all
    AuditEntry.where(target_type: "Host", target_id: ids).delete_all
    AgentCredential.where(host_id: ids).delete_all
    EnrollmentToken.where(host_id: ids).delete_all
    HostLiveness.where(host_id: ids).delete_all
    HostComplianceSummary.where(host_id: ids).delete_all
    Host.where(id: ids).delete_all
    Operator.where(id: @operator&.id).delete_all
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  it "makes a heartbeat that arrives after the check wait for the retire, so no host that came back is retired" do
    @operator = create(:operator)
    host = enrolled_host(name: "Racing VM", hostname: "racing-vm.example.lan").first
    @hosts = [ host ]
    travel_to(now - 8.days) { record_heartbeat(host) }
    Liveness.evaluate!(now:)
    expect(LikelyTerminated.host?(host.reload, cutoff: LikelyTerminated.cutoff(now:))).to be(true)

    heartbeat = nil
    heartbeat_finished_early = nil
    allow(LikelyTerminated).to receive(:host?).and_wrap_original do |original, *args, **kwargs|
      original.call(*args, **kwargs).tap do |flagged|
        next unless flagged && heartbeat.nil?

        # The host was just checked and is about to be retired: its agent heartbeats now, on its own connection.
        heartbeat = Thread.new do
          ActiveRecord::Base.connection_pool.with_connection { record_heartbeat(host) }
          :accepted
        rescue AgentHostLock::Refused => e
          e.reason
        end
        heartbeat_finished_early = !heartbeat.join(1).nil? # with the row lock held, it is still waiting
      end
    end

    result = LikelyTerminated.retire!(host_ids: [ host.id ], actor: @operator, now:)
    outcome = heartbeat.join(10)&.value

    expect(heartbeat_finished_early).to be(false)
    expect(result.retired.map(&:id)).to eq([ host.id ])
    expect(outcome).to eq(:unauthorized) # it reached the host only after the retire, and was refused
    expect(host.reload.enrollment_state).to eq("retired")
    expect(host.liveness_status).to eq("offline") # never online again while retired
  end
end
