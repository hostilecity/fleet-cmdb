require "rails_helper"

# What Sentry really receives (#433, ADR 0035), against what the privacy page says: the whole event of an error in a real
# request through the app, with everything a browser and Cloudflare Access send with it.
RSpec.describe "The payload of an error report", :signed_in, type: :request do
  let(:transport) { Sentry::DummyTransport.new(Sentry.configuration) }
  let(:headers) do
    { "Referer" => "http://fleet.example.lan/onboard/WXYZ-9999?q=typed-search", "User-Agent" => "Mozilla/5.0 (X11; Linux x86_64)", "Accept-Language" => "en-GB",
      "Accept" => "text/html", "Origin" => "http://fleet.example.lan", "Authorization" => "Bearer header-secret", "X-Forwarded-For" => "192.0.2.77",
      "Cf-Ray" => "ray-1", "Cf-Connecting-Ip" => "192.0.2.77", "Cf-Access-Authenticated-User-Email" => "operator@example.com", "Cf-Access-Jwt-Assertion" => "jwt-secret",
      "Cf-Region" => "Region-1", "Cf-Postal-Code" => "POST-1", "Cf-Timezone" => "Zone/One", "X-Added-Later" => "later-1",
      "Sentry-Trace" => "d4cda95b652f4a1592b449d5929fda1b-6e0c63257de34c92-1", "Baggage" => "sentry-trace_id=d4cda95b652f4a1592b449d5929fda1b,sentry-user_segment=baggage-1" }
  end

  before do
    stub_const("ENV", ENV.to_h.merge("SENTRY_DSN" => "https://key@sentry.example.test/1", "APP_REVISION" => "abc123"))
    load Rails.root.join("config/initializers/sentry.rb")
    Sentry.configuration.background_worker_threads = 0
    allow(Sentry.get_current_client).to receive(:transport).and_return(transport)
  end

  after do
    Sentry.close
    ErrorReportLimit.reset!
  end

  # The event of an error raised by the controller's action, as it is sent.
  def report(controller, action, path, method: :get, **options)
    allow_any_instance_of(controller).to receive(action).and_raise(ArgumentError, "message-secret")
    begin
      public_send(method, path, headers:, **options)
    rescue ArgumentError
      nil # raised again in the test environment
    end
    expect(transport.events.size).to eq(1)
    transport.events.sole.to_json_compatible
  end

  def scrub(url, referer: nil, transaction: nil)
    event = Sentry.get_current_client.event_from_exception(ArgumentError.new("x"))
    event.rack_env = Rack::MockRequest.env_for(url, **(referer ? { "HTTP_REFERER" => referer } : {}))
    event.transaction = transaction
    ErrorReportScrub.filter(event)
  end

  it "holds the page, the page before and the browser, and nothing typed, secret, or about who or where the operator is" do
    code = start_onboarding(hostname: "vm-08.example.lan", machine_id: "89abcdef0123456789abcdef01234567").record.user_code
    event = report(ApprovalsController, :prepare_review, "/onboard/#{code}?q=typed-query") # where the code box redirects to
    expect(event["request"]).to eq(
      "method" => "GET", "url" => "http://fleet.example.lan/onboard/[removed]", "cookies" => event["request"]["cookies"], "env" => { "SERVER_NAME" => "fleet.example.lan", "SERVER_PORT" => "80" },
      "headers" => { "User-Agent" => "Mozilla/5.0 (X11; Linux x86_64)", "Accept-Language" => "en-GB", "Referer" => "http://fleet.example.lan/onboard/[removed]" }
    )
    expect(event["request"]["cookies"]).to be_blank
    expect(event["transaction"]).to satisfy { |name| name == "ApprovalsController#show" || name == "/onboard/[removed]" }
    expect(event["user"]).to be_blank
    expect(event.to_json).not_to include(code)
    sent = event.to_json + transport.envelopes.sole.headers.to_json
    expect(sent).not_to match(/WXYZ|9999|typed|secret|192\.0\.2\.77|operator@|ray-1|Region-1|POST-1|Zone|later-1|baggage-1/)
  end

  it "holds no form data" do
    event = report(ApprovalsController, :lookup, "/onboard", method: :post, params: { code: "ABCD-2345" })
    expect(event["request"]).to include("url" => "http://fleet.example.lan/onboard")
    expect(event.to_json).not_to match(/ABCD|2345/)
  end

  it "sends nothing while nothing fails" do
    3.times { get "/privacy" }
    expect(Sentry.session_flusher).to be_nil
    expect([ transport.events, transport.envelopes ]).to all(be_empty)
  end

  it "keeps of an address only the words of the app's routes and numeric ids" do
    { "/hosts/12/vulnerabilities/decisions/3" => "/hosts/12/vulnerabilities/decisions/3", "/rules/import/tok-abc/apply" => "/rules/import/[removed]/apply",
      "/onboard/23456789/approve" => "/onboard/[removed]/approve", "/onboard//7654321" => "/onboard//[removed]", "/something/typed" => "/[removed]/[removed]", "/" => "/" }.each do |path, kept|
      event = scrub("https://fleet.example.com#{path}?q=x", referer: "https://fleet.example.com#{path}", transaction: path)
      expect([ event.request.url, event.request.headers["Referer"], event.transaction ]).to eq([ "https://fleet.example.com#{kept}" ] * 2 + [ kept ])
    end
  end

  it "keeps another site's Referer as its site, and nothing of one it cannot read; a job's name as it is" do
    expect(scrub("https://fleet.example.com/", referer: "https://accounts.example.org/signin/typed?x=1").request.headers["Referer"]).to eq("https://accounts.example.org")
    expect(scrub("https://fleet.example.com/", referer: "http://[typed").request.headers["Referer"]).to eq("[removed]")
    expect(scrub("https://fleet.example.com/", referer: "typed text").request.headers["Referer"]).to eq("[removed]")
    expect(scrub("https://fleet.example.com/", referer: "https://fleet.example.com").request.headers["Referer"]).to eq("https://fleet.example.com") # no path
    expect(scrub("https://fleet.example.com/", transaction: "VulnerabilityMatchJob").transaction).to eq("VulnerabilityMatchJob")
    expect(ErrorReportScrub.filter(nil)).to be_nil
    expect(ErrorReportScrub.filter(Sentry.get_current_client.event_from_exception(ArgumentError.new("x"))).request).to be_nil # a job's
  end
end
