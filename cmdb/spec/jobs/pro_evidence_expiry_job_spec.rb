require "rails_helper"

# Hosts on a Ubuntu Pro profile whose evidence aged out with no report to say so are matched again (UB-PRO #389).
RSpec.describe ProEvidenceExpiryJob do
  include ActiveJob::TestHelper

  before { with_pro_facts }

  def standard = "Ubuntu:26.04:LTS"

  def pro_host(expires: nil, ecosystem: "#{standard}+pro", state: "evaluated")
    enrolled_host.first.tap do |host|
      record_inventory(host, os: UbuntuProHelpers::UBUNTU_OS)
      report_pro(host, expires:)
      vulns_evaluated!(host, ecosystem:, **(state == "evaluated" ? {} : { state:, reason: "no_package_report" }))
    end
  end

  it "queues the hosts whose contract expired or whose report is old, one job each, and no other" do
    stub_const("#{described_class}::BATCH", 2)
    current = pro_host
    expired = pro_host(expires: 2.days.from_now.utc.to_date.iso8601)
    silent = pro_host
    pro_host(ecosystem: standard) # not matched on a Pro profile: its next report moves it
    unmatched = pro_host(state: "not_evaluated") # matched when it can be, whatever its evidence
    expect(described_class.perform_now).to eq([])

    HostConfig.where(host_id: [ silent.id, unmatched.id ]).update_all(received_at: 4.days.ago)
    HostConfig.where(host_id: [ current.id, expired.id ]).update_all(received_at: 47.hours.from_now)
    later = 2.days.from_now
    clear_enqueued_jobs
    expect(described_class.perform_now(now: later)).to contain_exactly(expired.id, silent.id)
    expect(enqueued_jobs.select { |j| j["job_class"] == "VulnerabilityMatchJob" }.map { |j| j["arguments"].first["host_ids"] }).to eq([ [ expired.id ], [ silent.id ] ])
  end

  it "runs hourly in production" do
    task = YAML.safe_load_file(Rails.root.join("config/recurring.yml")).dig("production", "pro_evidence_expiry")
    expect(task).to eq("class" => "ProEvidenceExpiryJob", "schedule" => "every hour at minute 33")
  end
end
