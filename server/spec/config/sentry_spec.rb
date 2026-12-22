require "rails_helper"
require "sentry/rails/error_subscriber"

# ADR 0035: Sentry is off without SENTRY_DSN; with it, errors go out without personal data or messages, capped by
# ErrorReportLimit.
RSpec.describe "Sentry error reporting" do # rubocop:disable RSpec/DescribeClass
  let(:initializer) { Rails.root.join("config/initializers/sentry.rb") }

  after do
    Sentry.close if Sentry.initialized?
    ErrorReportLimit.reset!
  end

  it "is off in the test environment (no SENTRY_DSN)" do
    expect(ENV["SENTRY_DSN"]).to be_blank
    expect(Sentry.initialized?).to be(false)
  end

  context "with SENTRY_DSN set" do
    let(:transport) { Sentry::DummyTransport.new(Sentry.configuration) }

    before do
      stub_const("ENV", ENV.to_h.merge("SENTRY_DSN" => "https://key@sentry.example.test/1", "APP_REVISION" => "abc123"))
      load initializer
      Sentry.configuration.background_worker_threads = 0
      allow(Sentry.get_current_client).to receive(:transport).and_return(transport)
    end

    it "collects no personal data, no tracing and no local variables" do
      config = Sentry.configuration

      expect(config.send_default_pii).to be(false)
      expect(config.data_collection.user_info).to be_falsey
      expect(config.data_collection.http_bodies).to be_blank
      expect(config.include_local_variables).to be(false)
      expect(config.tracing_enabled?).to be(false)
      expect(config.auto_session_tracking).to be(false)
      expect(config.session_tracking?).to be(false) # with a release set, which it needs
      expect(config.release).to eq("abc123")
    end

    it "sends errors the app reports itself (Rails.error) as well as unhandled ones" do
      expect(Sentry.configuration.rails.register_error_subscriber).to be(true)
    end

    it "withholds exception messages: only the class and backtrace go out" do
      Sentry.capture_exception(RuntimeError.new("duplicate key value: (token_digest)=(abc123secret)"))

      expect(transport.events.first.exception.values.map(&:value)).to eq([ "(message withheld)" ])
      expect(transport.events.first.to_json_compatible.to_s).not_to include("abc123secret")
    end

    it "keeps request data out: no query string, cookies, body or user details" do
      collection = Sentry.configuration.data_collection

      expect(collection.url_query_params.mode).to eq(:off)
      expect(collection.cookies.mode).to eq(:off)
      expect(collection.http_bodies).to be_blank
      expect(collection.user_info).to be_falsey
      expect(collection.frame_context_lines).to be_nil
    end

    it "sends an error reported with Rails.error, its message withheld and its context filtered like the log" do
      subscriber = Sentry::Rails::ErrorSubscriber.new
      Rails.error.subscribe(subscriber)
      Rails.error.report(RuntimeError.new("token=abc123secret"), handled: true, source: "spec",
                                                                    context: { password: "hunter2", kind: "x" })

      event = transport.events.last
      expect(event.exception.values.map(&:value)).to eq([ "(message withheld)" ])
      expect(event.contexts["rails.error"]).to include(kind: "x", password: "[FILTERED]")
      expect(event.tags).to include(source: "spec")
      expect(event.to_json_compatible.to_s).not_to include("abc123secret", "hunter2")
    ensure
      Rails.error.unsubscribe(subscriber)
    end

    it "sends one kind of error at most ten times an hour" do
      12.times do
        error = RuntimeError.new("boom").tap { _1.set_backtrace([ "#{Rails.root}/app/models/host.rb:1:in 'x'" ]) }
        Sentry.capture_exception(error)
      end

      expect(transport.events.size).to eq(10)
      expect(transport.events.first.user).to be_blank
    end
  end
end
