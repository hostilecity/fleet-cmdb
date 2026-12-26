require "rails_helper"

# #529: a sweep passes by a request whose row another transaction holds (another sweep, or the evaluation that is ending it),
# so no request is queued twice and none waits. Real, committed connections, no test transaction.
RSpec.describe HostJobSweepJob do
  self.use_transactional_tests = false

  after do
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # hosts cannot be deleted otherwise
    Host.where(id: @host.id).delete_all
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  it "passes by a request that is held, and finds it later" do
    @host = Host.create!(name: "sweep-race", hostname: "sweep-race.example.lan")
    HostJobRequest.insert_all!([ { host_id: @host.id, kind: "cis", requested_at: 1.hour.ago, check_at: 1.hour.ago } ])
    held = Concurrent::CountDownLatch.new(1)
    release = Concurrent::CountDownLatch.new(1)
    holder = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do
        HostJobRequest.transaction { HostJobRequest.lock.where(host_id: @host.id).load && held.count_down && release.wait(10) }
      end
    end
    held.wait(10)
    expect(described_class.perform_now).to eq("waiting" => 0, "queued" => 0, "given_up" => 0, "cleared" => 0)
    release.count_down
    holder.join
    expect(described_class.perform_now).to eq("waiting" => 0, "queued" => 1, "given_up" => 0, "cleared" => 0)
  end
end
