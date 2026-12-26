require "rails_helper"
require Rails.root.join("db/migrate/20261225529001_create_host_job_requests")

# The upgrade of #529: a host whose job was lost before it gets a request, so the sweep queues the job; no other host does.
RSpec.describe CreateHostJobRequests do
  before do
    stub_const("#{described_class}::BATCH", 2)
    import_advisories(osv_record(id: "DSA-9001-1", package: "openssl"))
    define_cis_rules(cis_rule_hash)
  end

  def fill = ActiveRecord::Migration.suppress_messages { described_class.new.send(:fill) }

  def requests
    HostJobRequest.delete_all
    fill
    fill # a second run stores nothing more
    HostJobRequest.order(:host_id, :kind).pluck(:host_id, :kind)
  end

  def config(host, value) = record_config(host, { "sshd.permitrootlogin" => ok_fact(value) })

  def evaluate(*hosts)
    CisEvaluation.evaluate!(hosts.map(&:id))
    VulnerabilityMatcher.match!(hosts.map(&:id))
  end

  def host(evaluated: true)
    debian_host(packages: [ [ "openssl", "3.5.0-1", "openssl" ] ]).tap do |host|
      config(host, "no")
      evaluate(host) if evaluated
    end
  end

  it "stores one for the hosts whose latest report was never evaluated, due at once, and for no other" do
    current, changed, first, both, repackaged, retriage = host, host, enrolled_host.first, host(evaluated: false), host, host
    config(changed, "yes")
    record_inventory(first)
    CisEvaluation.evaluate!([ first.id ]) # "has not sent a config report"
    config(first, "no")
    report_packages(repackaged, [ [ "openssl", "3.5.0-2", "openssl" ] ])
    HostVulnerabilityEvaluation.request_retriage!(retriage.id)
    silent = enrolled_host.first
    record_inventory(silent)
    evaluate(silent)
    late = enrolled_host.first
    record_inventory(late)
    evaluate(late) # "has not reported its packages"
    report_packages(late, [ [ "openssl", "3.5.0-1", "openssl" ] ])

    expect(requests).to eq([ [ changed.id, "cis" ], [ first.id, "cis" ], [ both.id, "cis" ], [ both.id, "matching" ], [ repackaged.id, "matching" ],
                             [ retriage.id, "matching" ], [ late.id, "matching" ] ].sort)
    expect(HostJobRequest.pluck(:job_id, :attempts).uniq).to eq([ [ nil, 0 ] ])
    expect(HostJobRequest.where(check_at: ..Time.current).count).to eq(7)
    evaluate(changed, first, both, repackaged, retriage, late)
    expect(requests).to eq([])
    expect(current).to be_present
  end

  it "stores none for a host re-enrolled and still waiting for its new machine, or a retired one" do
    waiting, retired = host, host
    Enrollment::IssueToken.call(host: waiting, actor: Audit::SYSTEM).then { |token| Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1) }
    evaluate(waiting)
    config(retired, "yes")
    Host.where(id: retired.id).update_all(enrollment_state: "retired")
    expect(requests).to eq([])
  end

  it "stores them again with the documented command, after an older version ran in between" do
    lost = host
    config(lost, "yes")
    HostJobRequest.delete_all
    guide = Rails.root.join("../docs/operations/upgrades.md").read
    command = guide[/^ *docker exec fleet-cmdb bin\/rails runner '(.+CreateHostJobRequests.+)'$/, 1]
    ActiveRecord::Migration.suppress_messages { eval(command) } # rubocop:disable Security/Eval -- the operator's command, from the guide
    expect(HostJobRequest.pluck(:host_id, :kind)).to eq([ [ lost.id, "cis" ] ])
  end

  it "can be undone and run again" do
    ActiveRecord::Migration.suppress_messages do
      described_class.new.migrate(:down)
      expect(ActiveRecord::Base.connection.table_exists?(:host_job_requests)).to be(false)
      2.times { described_class.new.migrate(:up) }
    end
    expect(ActiveRecord::Base.connection.select_value("SELECT pending_config_snapshot_id(0)")).to be_nil
  end
end
