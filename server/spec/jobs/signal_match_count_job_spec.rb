require "rails_helper"

RSpec.describe SignalMatchCountJob do
  let(:import) do
    SignalImport.create!(signal: "kev", origin: "file", source: "kev.json", state: "succeeded", started_at: Time.current, finished_at: Time.current)
  end

  it "records the failure and reports it to the error tracker once the retries are used up (ADR 0035)" do
    error = RuntimeError.new("count failed")
    allow(Signals).to receive(:count_matching!).and_raise(error)
    allow(Signals).to receive(:record_count_failure!)
    allow(Rails.error).to receive(:report).and_call_original
    job = described_class.new(import.id)
    job.exception_executions = { "[StandardError]" => described_class::ATTEMPTS - 1 } # retry_on counts per exception

    job.perform_now

    expect(Signals).to have_received(:record_count_failure!).with(import, error)
    expect(Rails.error).to have_received(:report).with(error, hash_including(handled: true, source: "signals"))
  end
end
