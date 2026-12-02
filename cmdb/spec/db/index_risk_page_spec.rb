require "rails_helper"
require "rake"
require Rails.root.join("db/migrate/20261202263001_add_risk_page")
require Rails.root.join("db/migrate/20261202263002_index_risk_page")

# The recount after the summaries gained vuln_kernel_not_running (VT-RISK-PAGE #263), as 20261123262002's: inline at
# container start when its estimate fits, otherwise refused with the upgrade step and done by the resumable rake task.
# The indexes are built CONCURRENTLY, which cannot run in the test's transaction, so this runs the migration's other
# steps; db/schema.rb holds the indexes.
RSpec.describe IndexRiskPage do
  include ActiveJob::TestHelper

  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "compliance_summaries:recount_kernels" } }

  let(:connection) { ActiveRecord::Base.connection }
  let!(:hosts) do
    Array.new(2) { enrolled_host.first.tap { |host| package_set!(host) && vulns_evaluated!(host) && findings!(host, "high", "low", rule: "I1", source: "linux") } }
  end

  def quiet(&) = ActiveRecord::Migration.suppress_messages(&)
  def counted = hosts.map { |host| HostComplianceSummary.find(host.id).vuln_kernel_not_running }
  def migration = @migration ||= described_class.new

  def rake
    Rake::Task["compliance_summaries:recount_kernels"].reenable
    output = StringIO.new
    $stdout = output
    Rake::Task["compliance_summaries:recount_kernels"].invoke
    output.string
  ensure
    $stdout = STDOUT
  end

  before do
    quiet { AddRiskPage.new.create_progress }
    HostComplianceSummary.update_all(vuln_kernel_not_running: nil) # as 20261202263001 leaves them
  end

  it "recounts every host inline when it fits, then drops its progress row" do
    quiet { migration.send(:recount) }
    expect(counted).to eq([ 2, 2 ])
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(false)
    expect(HostComplianceSummary.drift).to be_empty
  end

  it "leaves a long recount to the hourly job, online, and the rake task runs it with the server up" do
    stub_const("#{described_class}::INLINE_SECONDS", 0.000001)
    lines = []
    allow(migration).to receive(:say) { |message, *| lines << message }
    migration.send(:recount) # finishes: never refuses (review of #331, S3)
    expect(lines.last).to match(/would take more than .* s: ComplianceKernelRecountJob does it with the server up/)
    expect(counted).to eq([ nil, nil ])
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(true)

    # The job carries on from the last batch committed and stops at its time limit, then finishes on a later run.
    partial = ComplianceFixRecount.new(table: ComplianceKernelRecountJob::TABLE)
    expect(partial.run!(batch: 1, stop_at: 0)).to eq(1)
    expect(partial).not_to be_finished
    left = Host.where("id > ?", partial.last_host_id).count
    expect(ComplianceKernelRecountJob.perform_now).to eq(left)
    expect(counted).to eq([ 2, 2 ])
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(false)
    expect(ComplianceKernelRecountJob.perform_now).to be_nil # nothing left

    quiet { AddRiskPage.new.create_progress }
    HostComplianceSummary.update_all(vuln_kernel_not_running: nil)
    expect(rake).to end_with("every host recounted (#{Host.count} in this run)\nDone: every host's findings on kernels that are not running are counted.\n")
    expect(counted).to eq([ 2, 2 ])
    expect(rake).to eq("Nothing to recount: the upgrade's recount is finished.\n")
  end

  it "drops an index a failed concurrent build left INVALID, so it is built again, and keeps a valid one" do
    connection.execute("CREATE INDEX vt263_probe ON hosts (name)")
    sent = []
    allow(migration).to receive(:execute) { |sql| sent << sql }
    quiet { migration.send(:drop_invalid, "vt263_probe") }
    expect(sent).to eq([])
    connection.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'vt263_probe'::regclass")
    quiet { migration.send(:drop_invalid, "vt263_probe") }
    expect(sent).to eq([ %(DROP INDEX CONCURRENTLY IF EXISTS "vt263_probe") ])
  end

  it "says how long when it counted everything" do
    expect(migration.send(:too_long, ComplianceFixRecount::Estimate.new(seconds: 150.0, hosts: 1, findings: 1, complete: true))).to eq("about 3 min")
  end
end
