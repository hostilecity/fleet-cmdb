require "rails_helper"

# How old each signal's data is (VT-S02, VT-S03): read-time only, and never a reason to rewrite anything (B1).
RSpec.describe Signals::Freshness do
  def stored(signal, at:, state: "succeeded", **attributes)
    SignalImport.create!(signal:, origin: "feed", source: "example.org/x", state:, started_at: at, finished_at: at, **attributes)
  end

  it "is never imported until an import succeeds, fresh after one, and stale past FLEET_SIGNAL_MAX_AGE_HOURS" do
    expect(described_class.status("kev")).to have_attributes(never?: true, stale: true, configured: true)
    stored("kev", at: 3.hours.ago, version: "2026.11.19")
    expect(described_class.status("kev")).to have_attributes(never?: false, stale: false, version: "2026.11.19")
    travel 8.days do
      expect(described_class.status("kev")).to have_attributes(stale: true, updated_at: be_present)
    end
  end

  it "is not refreshed by a held-back or failed import, and counts the failed refreshes since the last success" do
    stored("kev", at: 9.days.ago)
    stored("kev", at: 2.days.ago, state: "held_back")
    stored("kev", at: 1.day.ago, state: "failed")
    stored("kev", at: 1.hour.ago, state: "failed")
    expect(described_class.status("kev").stale).to be(true)
    expect(described_class.failed_refreshes("kev")).to eq(2)
    expect(described_class.held_import("kev").finished_at).to be_within(1.minute).of(2.days.ago)
    stored("kev", at: 1.minute.ago)
    expect(described_class.held_import("kev")).to be_nil
    expect(described_class.failed_refreshes("kev")).to eq(0)
    expect(described_class.failed_refreshes("epss")).to eq(0)
  end

  it "is stale for EPSS when the stored score date is past the limit, even after a recent not-modified answer" do
    stored("epss", at: 1.hour.ago, score_date: 10.days.ago.to_date, counts: { "not_modified" => true })
    expect(described_class.status("epss")).to have_attributes(stale: true, score_date: 10.days.ago.to_date)
    stored("epss", at: 1.minute.ago, score_date: Date.current)
    expect(described_class.status("epss").stale).to be(false)
  end

  it "says when a source is turned off, keeping its last data's date" do
    stored("epss", at: 1.hour.ago, score_date: Date.current)
    saved = Signals.config.epss_url
    Signals.config.epss_url = nil
    expect(described_class.statuses.last).to have_attributes(signal: "epss", off?: true, never?: false)
  ensure
    Signals.config.epss_url = saved
  end

  # Review of #352, B1: in the same statement, whether the findings may not reflect the stored data yet ("pending"), or
  # a run failed ("failed", which only a retry finishes; re-check N3).
  # Review of #362, S2: EPSS's status says whether an EPSS change waits (rules N2 and I5), which KEV's leaves out.
  it "says on KEV's status whether a re-triage waits, runs, or failed, and on EPSS's whether an EPSS change waits" do
    retriage = -> { described_class.statuses.map(&:retriage) }
    expect(retriage.()).to eq([ nil, nil ]) # never imported, nothing pending
    stored("kev", at: 1.hour.ago)
    advisory = Advisory.create!(advisory_id: "DSA-0001-1", source: "test", severity: "high", modified_at: Time.current)
    targets = { "kev" => { cve_ids: [ "CVE-2026-98001" ] }, "tracker" => { cve_ids: [ "CVE-2026-98001" ], tracker: "debian" }, "kev_all" => {}, "advisory" => { advisory_ids: [ advisory.id ] } }
    expect(targets.keys).to match_array(described_class::RETRIAGE_KINDS) # the SQL's one test per index covers each kind
    targets.each do |kind, target|
      TriageSignalChange.record!(kind, **target)
      expect(retriage.()).to eq([ "pending", nil ]), kind
      TriageSignalChange.delete_all
    end
    TriageSignalChange.record!(:epss, cve_ids: [ "CVE-2026-98001" ])
    expect(retriage.()).to eq([ nil, "pending" ]) # no KEV finding's bucket depends on it
    TriageSignalChange.delete_all
    run = EvaluationRun.create!(kind: "cis_rules", scope: {}, state: "running")
    expect(retriage.()).to eq([ nil, nil ]) # a CIS run changes no finding
    %w[triage advisories].product(%w[queued running failed]).each do |kind, state|
      run.update!(kind:, state:)
      expect(retriage.()).to eq([ state == "failed" ? "failed" : "pending", nil ]), "#{kind} #{state}"
    end
    TriageSignalChange.record!(:kev_all) # a failed run outranks a change waiting: only a retry finishes it
    expect(retriage.()).to eq([ "failed", nil ])
    run.update!(state: "superseded")
    expect(retriage.()).to eq([ "pending", nil ])
    TriageSignalChange.delete_all
    expect(retriage.()).to eq([ nil, nil ])
  end
end
