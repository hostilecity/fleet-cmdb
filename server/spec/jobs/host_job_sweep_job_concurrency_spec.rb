require "rails_helper"

# #529: a sweep passes by a request whose row another transaction holds (another sweep, or the evaluation that is ending it),
# so no request is queued twice and none waits. And it never waits for a host's row while it holds the host's request, which
# would be a deadlock with a report or an evaluation of that host (review of #531). Real, committed connections, no test transaction.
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

  # The other side holds the host's row, and comes to wait for its request once the sweep has locked that, before it writes.
  { "an evaluation" => ->(id) { HostJobRequest.done!("cis", [ id ]) },
    "a report" => ->(id) { HostJobRequest.request!("cis", id, CisEvaluationJob.new(host_ids: [ id ])) } }.each do |name, write|
    it "does not deadlock with #{name} of the same host" do
      @host = Host.create!(name: "sweep-lock", hostname: "sweep-lock.example.lan")
      HostJobRequest.insert_all!([ { host_id: @host.id, kind: "cis", requested_at: 1.hour.ago, check_at: 1.hour.ago } ])
      host_id = @host.id
      host_held = Concurrent::CountDownLatch.new(1)
      request_held = Concurrent::CountDownLatch.new(1)
      other = Thread.new do
        Thread.current.report_on_exception = false
        ActiveRecord::Base.connection_pool.with_connection do
          Host.transaction do
            Host.lock.find(host_id)
            host_held.count_down
            request_held.wait(10)
            write.call(host_id)
          end
        end
      end
      host_held.wait(10)
      allow_any_instance_of(described_class).to receive(:new_job).and_wrap_original do |new_job, *args|
        request_held.count_down
        wait_for_lock_wait
        new_job.call(*args)
      end
      expect(described_class.perform_now).to include("queued" => 1)
      expect { other.join }.not_to raise_error
    end
  end
end
