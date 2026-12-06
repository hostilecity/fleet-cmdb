require "rails_helper"

RSpec.describe ErrorReportLimit do
  before { described_class.reset! }
  after { described_class.reset! }

  def error_from_app(klass = RuntimeError, line: 10)
    klass.new("boom").tap { |error| error.set_backtrace([ "#{Rails.root}/app/models/host.rb:#{line}:in 'run'", "/gems/x.rb:1" ]) }
  end

  it "sends the first ten of one kind of error in an hour, then drops the rest" do
    key = described_class.key_for(Object.new, { exception: error_from_app })

    results = Array.new(12) { |i| described_class.allow?(key, now: 100.0 + i) }

    expect(results).to eq([ true ] * 10 + [ false ] * 2)
  end

  it "sends again once the hour is over" do
    11.times { described_class.allow?("kind", now: 0.0) }

    expect(described_class.allow?("kind", now: 3_599.0)).to be(false)
    expect(described_class.allow?("kind", now: 3_600.0)).to be(true)
  end

  it "sends at most thirty of one kind a day, however the hours fall, and again the next day" do
    sent = (0...24).sum { |hour| Array.new(10) { described_class.allow?("kind", now: hour * 3_600.0) }.count(true) }

    expect(sent).to eq(30)
    expect(described_class.allow?("kind", now: 86_400.0)).to be(true)
  end

  it "counts each error class and place on its own" do
    keys = [ error_from_app, error_from_app(ArgumentError), error_from_app(line: 11) ].map { described_class.key_for(nil, { exception: _1 }) }

    expect(keys.uniq.size).to eq(3)
    expect(keys.first).to eq("RuntimeError@#{Rails.root}/app/models/host.rb:10")
  end

  it "keys a message event by its text" do
    event = Struct.new(:message).new("backlog")

    expect(described_class.key_for(event, {})).to eq("message:backlog")
  end

  it "drops an event over the cap from before_send" do
    hint = { exception: error_from_app }
    10.times { described_class.filter(:event, hint) }

    expect(described_class.filter(:event, hint)).to be_nil
  end
end
