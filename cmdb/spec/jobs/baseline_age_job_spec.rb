require "rails_helper"

# Old evidence is not known to match (UB-DEVIATIONS #388): stored for the fleet list's Baseline filter.
RSpec.describe BaselineAgeJob do
  before { allow(CisEvaluationJob).to receive(:perform_later) }

  def state(host) = HostComplianceSummary.find(host.id).baseline_state

  it "marks the matching hosts whose config report is 3 days old, and their next report sets them right" do
    quiet, reporting, deviating = Array.new(3) { enrolled_host.first }
    [ quiet, reporting, deviating ].each { |host| record_inventory(host) }
    record_config(quiet, baseline_facts, Time.current)
    record_config(deviating, baseline_facts("apt.sources" => [ "x.example.lan s main" ]), Time.current)
    travel 3.days + 1.second
    record_config(reporting, baseline_facts, Time.current)
    stub_const("BaselineAgeJob::BATCH_SIZE", 1)
    expect(FleetBroadcast).to receive(:refresh).once
    expect(described_class.perform_now).to eq(1)
    expect([ quiet, reporting, deviating ].map { |host| state(host) }).to eq([ 2, 0, 1 ])
    expect(described_class.perform_now).to eq(0)
    record_config(quiet, baseline_facts, Time.current)
    expect(state(quiet)).to eq(0)
  end
end
