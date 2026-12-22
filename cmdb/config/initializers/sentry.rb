# Error reporting to Sentry (ADR 0035): on only when SENTRY_DSN is set, so never in development, test or CI.
# Errors only (no tracing, profiling or logs), without personal data: send_default_pii stays off, so Sentry gets no
# IP address, cookies, query string, request body or user details; of the request, ErrorReportScrub keeps the browser's
# User-Agent and Accept-Language, and the paths of the page and the one before it without anything typed. Unhandled request and job errors are caught by sentry-rails; errors the app handles
# itself are sent with Rails.error.report. ErrorReportLimit caps each kind of error at 10 an hour and 30 a day per
# process.
#
# Exception messages are withheld, as the agent API's production log already leaves them out: a database error can
# quote a column's value, a token digest among them. Sentry gets the class and the backtrace; the log keeps the rest.
if ENV["SENTRY_DSN"].present?
  context_filter = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
  Sentry.init do |config|
    config.dsn = ENV["SENTRY_DSN"]
    config.environment = ENV["SENTRY_ENVIRONMENT"].presence || Rails.env
    config.release = ENV["APP_REVISION"].presence
    config.send_default_pii = false
    config.include_local_variables = false
    config.data_collection.frame_context_lines = nil # no source lines either: file, line and method only
    config.traces_sample_rate = nil
    config.auto_session_tracking = false # no counts of requests either: something is sent only when something fails (#433)
    config.rails.register_error_subscriber = true
    config.before_send = lambda do |event, hint|
      event = ErrorReportLimit.filter(event, hint)
      event&.exception&.values&.each { |value| value.value = "(message withheld)" }
      event = ErrorReportScrub.filter(event) # the request: only what the privacy page names (#433)
      # Rails.error.report's context goes out as given: filter it like the log, in case a later call adds a secret.
      context = event&.contexts&.dig("rails.error")
      if context.is_a?(Hash)
        event.contexts["rails.error"] = context_filter.filter(context)
      end
      event
    end
  end
end
