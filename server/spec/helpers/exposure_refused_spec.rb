require "rails_helper"

# ADR 0036 honesty rule 9 on the fleet list and the Risk page (review of #423): a host's tier cell says "not fully
# checked" while its release's last full import refused records, from the page's freshness statuses (no statement more).
RSpec.describe ExposureHelper, type: :helper do
  let(:row) { Struct.new(:vuln_ecosystem, :kernel_not_matched).new("Ubuntu:26.04:LTS+pro", false) }

  def status(refused) = Advisories::Freshness::Status.new(ecosystem: "Ubuntu:26.04:LTS", updated_at: Time.current, stale: false, refused:)

  # Ubuntu's triage is not available on this server yet (UB-TRACKERS), so every Ubuntu row says so first.
  it "adds not fully checked to a row's qualifiers while its release had records refused" do
    expect(helper.send(:row_qualifiers, row, { signals: [], trackers: {}, advisories: [ status(2) ] }))
      .to eq([ "not checked against Ubuntu's triage", "not fully checked (2 Ubuntu 26.04 LTS (resolute) records could not be read)" ])
    expect(helper.send(:row_qualifiers, row, { signals: [], trackers: {}, advisories: [ status(0) ] })).to eq([ "not checked against Ubuntu's triage" ])
    expect(helper.send(:row_qualifiers, row, { signals: [], trackers: {} })).to eq([ "not checked against Ubuntu's triage" ])
    row.kernel_not_matched = true # UB-DEVIATIONS (#388)
    expect(helper.send(:row_qualifiers, row, { signals: [], trackers: {} })).to eq([ "not checked against Ubuntu's triage", "kernel findings may be incomplete" ])
  end
end
