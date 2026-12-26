require "rails_helper"
require Rails.root.join("db/migrate/20261225529001_create_host_job_requests")

# The fill of #529 is also run by hand on a live server (docs/operations/upgrades.md). It must not hold a host's request while
# it waits for the host's row: a report holds the row and waits for the request (review of #531). Real, committed
# connections, no test transaction.
RSpec.describe CreateHostJobRequests do
  self.use_transactional_tests = false

  after do
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # hosts cannot be deleted otherwise
    [ HostJobRequest, HostPackageSet ].each { |model| model.where(host_id: @host.id).delete_all }
    Host.where(id: @host.id).delete_all
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  it "does not deadlock with a report of a host it stores a request for, and keeps the report's request" do
    @host = Host.create!(name: "fill-lock", hostname: "fill-lock.example.lan")
    package_set!(@host) # never matched
    fill = nil
    job = VulnerabilityMatchJob.new(host_ids: [ @host.id ])
    Host.transaction do
      Host.lock.find(@host.id)
      fill = Thread.new do
        Thread.current.report_on_exception = false
        ActiveRecord::Base.connection_pool.with_connection { ActiveRecord::Migration.suppress_messages { described_class.new.fill } }
      end
      wait_for_lock_wait
      HostJobRequest.request!("matching", @host.id, job)
    end
    expect { fill.join }.not_to raise_error
    expect(HostJobRequest.where(host_id: @host.id).pluck(:job_id)).to eq([ job.job_id ])
  end
end
