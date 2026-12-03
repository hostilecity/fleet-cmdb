require "rails_helper"
require "rake"
require Rails.root.join("db/migrate/20261202263001_add_risk_page")
require Rails.root.join("db/migrate/20261202263002_index_risk_page")

# The recount after the summaries gained vuln_kernel_not_running and vuln_decisions_suspended (VT-RISK-PAGE #263):
# inline at container start when its estimate fits; otherwise the migration finishes anyway and leaves it to
# ComplianceKernelRecountJob, online and resumable, or to the rake task with the server up, never both at once (review
# of #331, S3 and nit b). The indexes are built CONCURRENTLY, which cannot run in the test's transaction, so their
# statements are caught here; db/schema.rb holds the indexes. The quick wins' index is built at container start only on
# a findings heap within the limit (review of #331, S2 and R4).
RSpec.describe IndexRiskPage do
  include ActiveJob::TestHelper

  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "compliance_summaries:recount_kernels" } }

  let(:connection) { ActiveRecord::Base.connection }
  let!(:hosts) do
    Array.new(2) { enrolled_host.first.tap { |host| package_set!(host) && vulns_evaluated!(host) && findings!(host, "high", "low", rule: "I1", source: "linux") } }
  end

  def quiet(&) = ActiveRecord::Migration.suppress_messages(&)
  def counted = hosts.map { |host| HostComplianceSummary.find(host.id).vuln_kernel_not_running }
  def suspended = hosts.map { |host| HostComplianceSummary.find(host.id).vuln_decisions_suspended }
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

  def uncount! = HostComplianceSummary.update_all(vuln_kernel_not_running: nil, vuln_decisions_suspended: nil) # as 20261202263001 leaves them

  before do
    quiet { AddRiskPage.new.create_progress }
    # The second host's I1 advisory had an accepted risk, suspended since: due, since its finding is not in Needs
    # attention.
    finding = VulnerabilityFinding.where(host: hosts.last).order(:id).first
    FindingDecision.create!(host_id: finding.host_id, advisory_id: finding.advisory_id, kind: "accepted", reason: "Reviewed by the team", expires_on: Date.current + 30,
                            created_by: create(:operator), confirmed: false, evidence: {}).update_columns(ended_at: 1.day.ago, ended_why: "suspended")
    uncount!
  end

  it "recounts every host inline when it fits, then drops its progress row" do
    quiet { migration.send(:recount) }
    expect(counted).to eq([ 2, 2 ])
    expect(suspended).to eq([ 0, 1 ])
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
    expect(suspended).to eq([ nil, nil ])
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(true)

    # The job carries on from the last batch committed and stops at its time limit, then finishes on a later run.
    partial = ComplianceFixRecount.new(table: ComplianceKernelRecountJob::TABLE)
    expect(partial.run!(batch: 1, stop_at: 0)).to eq(1)
    expect(partial).not_to be_finished
    left = Host.where("id > ?", partial.last_host_id).count
    expect(ComplianceKernelRecountJob.perform_now).to eq(left)
    expect(counted).to eq([ 2, 2 ])
    expect(suspended).to eq([ 0, 1 ])
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(false)
    expect(ComplianceKernelRecountJob.perform_now).to be_nil # nothing left

    quiet { AddRiskPage.new.create_progress }
    uncount!
    expect(rake).to end_with("every host recounted (#{Host.count} in this run)\nDone: every host's findings on kernels that are not running are counted.\n")
    expect(counted).to eq([ 2, 2 ])
    expect(suspended).to eq([ 0, 1 ])
    expect(rake).to eq("Nothing to recount: the upgrade's recount is finished.\n")
  end

  it "keeps the progress table after a job run stopped at its time limit, and carries on at the next run (review of #331, R4)" do
    stub_const("ComplianceFixRecount::BATCH", 1)
    stub_const("ComplianceKernelRecountJob::RUN_FOR", 0)
    expect(ComplianceKernelRecountJob.perform_now).to eq(1) # one batch, then the time is up
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(true)
    expect(counted).to eq([ 2, nil ])
    expect(ComplianceKernelRecountJob.perform_now).to eq(1)
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(true) # stopped at the limit again, before seeing it was the last
    expect(counted).to eq([ 2, 2 ])
    expect(ComplianceKernelRecountJob.perform_now).to eq(0) # nothing after the last host: finished
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(false)
  end

  it "checks before each batch that it still holds the lock, and stops if it lost it (third re-check of #331, N1)" do
    stub_const("ComplianceFixRecount::BATCH", 1)
    checks = 0
    lost = -> { (checks += 1) > 1 ? raise(SessionLock::Lost, "the session holding advisory lock 263, 1 ended") : nil }
    allow(SessionLock).to receive(:hold).with(ComplianceKernelRecountJob::LOCK_KEY).and_yield(lost)
    expect { ComplianceKernelRecountJob.new.perform }.to raise_error(SessionLock::Lost)
    expect(counted).to eq([ 2, nil ]) # the first batch, then the check before the second stopped it
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(true)
  end

  it "never runs the job and the rake task at once: the second finds the lock held and does nothing (review of #331, nit b)" do
    info = ActiveRecord::Base.connection.raw_connection.conninfo_hash.compact.reject { |_, v| v.to_s.empty? }
    other = PG.connect(**info)
    other.exec("SELECT pg_advisory_lock(#{ComplianceKernelRecountJob::LOCK_KEY})") # the other one, recounting
    expect(ComplianceKernelRecountJob.perform_now).to eq(ComplianceKernelRecountJob::BUSY)
    expect(rake).to end_with("ComplianceKernelRecountJob is recounting now; nothing was done. It carries on hourly, or run this again when it stops.\n")
    expect(counted).to eq([ nil, nil ])
    expect(connection.table_exists?(AddRiskPage::PROGRESS)).to be(true)
    other.exec("SELECT pg_advisory_unlock(#{ComplianceKernelRecountJob::LOCK_KEY})")
    # The other one finished after this one looked, before it took the lock: nothing to do, and no error.
    recount = ComplianceFixRecount.new(table: ComplianceKernelRecountJob::TABLE)
    allow(ComplianceFixRecount).to receive(:new).and_return(recount)
    allow(recount).to receive(:needed?).and_return(true, false)
    expect(ComplianceKernelRecountJob.recount!(stop_at: nil, log: ->(_) { })).to be_nil
    expect(counted).to eq([ nil, nil ])
    allow(recount).to receive(:needed?).and_return(true, true, true, false) # the task's check, its estimate's, the job's, and under the lock
    expect(rake).to end_with("Nothing to recount: the upgrade's recount is finished.\n")
    expect(counted).to eq([ nil, nil ])
  ensure
    other&.close
  end

  it "builds the quick wins' index at container start only within the limit, and names the task above it (review of #331, R4)" do
    allow(VulnerabilityQuickWins).to receive(:index_ready?).and_return(false) # not built yet
    built = []
    allow(ApplicationRecord.connection).to receive(:execute).and_wrap_original do |original, sql, *rest|
      sql.include?(VulnerabilityQuickWins::INDEX) ? built << sql : original.call(sql, *rest)
    end
    allow(migration).to receive(:execute) # the other indexes' CONCURRENTLY statements
    allow(migration).to receive(:recount)
    lines = []
    allow(migration).to receive(:say) { |message, *| lines << message }

    stub_const("VulnerabilityTriage::Checks::INLINE_BYTES", -1) # a findings heap over the limit
    migration.up
    expect(built).to be_empty
    expect(lines).to include(match(/\Aindex_vulnerability_findings_fix_available: not built \(\d+ MB of findings\): run bin\/rails vulnerabilities:index_quick_wins/))
    expect(migration).to have_received(:recount)

    stub_const("VulnerabilityTriage::Checks::INLINE_BYTES", 2.gigabytes) # within it: built at container start
    lines.clear
    migration.up
    expect(built).to eq([ %(DROP INDEX CONCURRENTLY IF EXISTS "index_vulnerability_findings_fix_available"),
                          "CREATE INDEX CONCURRENTLY index_vulnerability_findings_fix_available ON #{VulnerabilityQuickWins::INDEX_ON}" ])
    expect(lines).to include("index_vulnerability_findings_fix_available: built")
    expect(migration).to have_received(:execute).with(/CREATE INDEX CONCURRENTLY IF NOT EXISTS host_compliance_summaries_suspended_due ON/).twice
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

  it "leaves the hosts there at the upgrade not counted, and starts a host enrolled later at 0 (review of #331, R2)" do
    connection.remove_column(:host_compliance_summaries, :vuln_kernel_not_running) # rolled back with the example
    connection.remove_column(:host_compliance_summaries, :vuln_decisions_suspended)
    quiet { AddRiskPage.new.add_summary_counts }
    HostComplianceSummary.reset_column_information
    expect(counted).to eq([ nil, nil ])
    expect(suspended).to eq([ nil, nil ])
    newcomer = enrolled_host.first
    expect(HostComplianceSummary.where(host_id: newcomer.id).pick(:vuln_kernel_not_running, :vuln_decisions_suspended)).to eq([ 0, 0 ])
  ensure
    HostComplianceSummary.reset_column_information
  end

  it "says how long when it counted everything" do
    expect(migration.send(:too_long, ComplianceFixRecount::Estimate.new(seconds: 150.0, hosts: 1, findings: 1, complete: true))).to eq("about 3 min")
  end
end
