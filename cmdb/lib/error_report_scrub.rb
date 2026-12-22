# What an error report to Sentry keeps of its request (ADR 0035, #433): what the privacy page says it does, and nothing
# else, whatever a browser or Cloudflare adds. Sentry's before_send runs it (config/initializers/sentry.rb).
#
# - Headers from an allow list: the browser's User-Agent and Accept-Language, and the Referer.
# - Addresses (the request's, the Referer's, and the transaction Sentry names after the address): their path only, with
#   just the words of this app's own routes and numeric ids. Anything else in a path can be typed or secret, such as the
#   onboarding code of /onboard/:code (redirected to from the box it is typed in) or an import's token, and becomes
#   [removed]. So a route added later is covered. A Referer from another site keeps its site only.
# - No trace context: Sentry copies what a request's own Baggage header says into the envelope.
module ErrorReportScrub
  HEADERS = %w[User-Agent Accept-Language].freeze
  SERVER = %w[SERVER_NAME SERVER_PORT].freeze
  REMOVED = "[removed]".freeze
  ID = /\A\d{1,18}\z/

  module_function

  # The event, scrubbed in place; nil stays nil.
  def filter(event)
    return event unless event

    event.dynamic_sampling_context = nil
    event.transaction = path(event.transaction) if event.transaction.to_s.start_with?("/")
    if (request = event.request)
      own = origin(request.url)
      headers = request.headers || {}
      request.headers = headers.slice(*HEADERS)
      request.headers["Referer"] = address(headers["Referer"], own) if headers["Referer"]
      request.env = (request.env || {}).slice(*SERVER)
      request.url = address(request.url, own)
    end
    event
  end

  # "https://fleet.example.com/onboard/ABCD-2345?x=1" -> "https://fleet.example.com/onboard/[removed]"; another site's
  # address -> its origin; one that cannot be read -> [removed].
  def address(text, own)
    from = origin(text)
    return REMOVED unless from

    from == own ? "#{from}#{path(URI.parse(text).path)}" : from
  end

  def origin(text)
    uri = URI.parse(text.to_s)
    uri.origin if uri.is_a?(URI::HTTP) && uri.host
  rescue URI::InvalidURIError
    nil
  end

  def path(text)
    before = nil
    text.split("?", 2).first.to_s.split("/", -1).map do |part|
      # An onboarding code is never read as an id, even one mistyped as digits.
      kept = part.empty? || words.include?(part) || (part.match?(ID) && before != "onboard")
      before = part unless part.empty? # /onboard//7654321 is the same route
      kept ? part : REMOVED
    end.join("/")
  end

  # The fixed words of every route's path.
  def words
    @words ||= Rails.application.routes.routes.flat_map { |route| route.path.spec.to_s.delete_suffix("(.:format)").split(%r{[/()]}) }
                    .grep(/\A[a-z0-9_-]+\z/i).to_set
  end

  private_class_method :address, :origin, :path, :words
end
