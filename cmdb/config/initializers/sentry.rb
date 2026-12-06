# Error reporting to Sentry (ADR 0035): on only when SENTRY_DSN is set, so never in development, test or CI.
# Errors only (no tracing, profiling or logs), without personal data: send_default_pii stays off, so Sentry gets no
# IP address, cookies, query string, request body or user details; request headers go with credential and address
# headers filtered. Unhandled request and job errors are caught by sentry-rails; errors the app handles
# itself are sent with Rails.error.report. ErrorReportLimit caps each kind of error at 10 an hour and 30 a day per
# process.
#
# Exception messages are withheld, as the agent API's production log already leaves them out: a database error can
# quote a column's value, a token digest among them. Sentry gets the class and the backtrace; the log keeps the rest.
if ENV["SENTRY_DSN"].present?
  Sentry.init do |config|
    config.dsn = ENV["SENTRY_DSN"]
    config.environment = ENV["SENTRY_ENVIRONMENT"].presence || Rails.env
    config.release = ENV["APP_REVISION"].presence
    config.send_default_pii = false
    config.include_local_variables = false
    config.traces_sample_rate = nil
    config.rails.register_error_subscriber = true
    config.before_send = lambda do |event, hint|
      event = ErrorReportLimit.filter(event, hint)
      event&.exception&.values&.each { |value| value.value = "(message withheld)" }
      event
    end
  end
end
