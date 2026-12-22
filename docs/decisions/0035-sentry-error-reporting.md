# ADR 0035: Errors go to Sentry, without personal data or exception messages, capped per kind

- Status: Accepted (decided by the owner, 2026-12-06)
- Requirements: `NFR-4`, `NFR-1`

## Context

The server's errors reach only its log, which nobody watches. The owner decided (2026-12-06) that every app of theirs reports errors to Sentry, all to the one hosted account Shadetree already uses, as a project per app, with Sentry's standard scrubbing. That account's free plan has one quota of 5,000 errors a month for every app together.

## Decision

- **Off unless configured.** `sentry-ruby` and `sentry-rails` are set up only when `SENTRY_DSN` is set (`config/initializers/sentry.rb`), so never in development, test or CI. The deploy passes `SENTRY_DSN` from a GitHub secret, and `APP_REVISION` (the deployed commit) as the release. The environment is `SENTRY_ENVIRONMENT` or the Rails environment.
- **Errors only.** No tracing, profiling, logs, session counts (`auto_session_tracking` is off, #433: the SDK would send how many requests each minute had), local variables or source lines (file, line and method only).
- **What is sent.** Unhandled request and job errors (sentry-rails), and errors the app catches and handles through `Rails.error.report`: the agent and operator APIs' `500 internal_error` (tagged `agent_api` or `operator_api`), a release import that fails on the server, a feed refresh that cannot start its follow-up refreshes, and a signal match count whose retries are used up. `LiveRefresh` already reported through `Rails.error`.
- **Standard scrubbing (owner, 2026-12-06), messages withheld.** `send_default_pii` is off, so no IP address, cookies, query string, request body or user details are sent; of the request headers, only `User-Agent`, `Accept-Language` and `Referer` are. The addresses sent (the page's, the `Referer`'s and the transaction name) are paths in which only the words of the app's own routes and numeric ids are kept, since a path can hold a typed onboarding code or an import's token (`ErrorReportScrub`, #433). A `Referer` from another site is cut to that site. The context a `Rails.error.report` call gives is filtered with `config.filter_parameters`, like the log. In addition, every exception's message is replaced with "(message withheld)": the agent API's production log already leaves messages out, and a database error can quote a column's value, a token digest among them. Sentry gets the class and the backtrace, which names a file and line but no data. `spec/config/sentry_spec.rb` locks these settings, so a gem upgrade that changed its defaults fails the suite.
- **Capped per kind.** `ErrorReportLimit` (Sentry's `before_send`) sends at most 10 events of one kind an hour, and 30 a day, per process, keyed by the error class and the first frame in the app (a message event by its text), so one noisy error can't use up the quota every app shares. The log keeps everything.

## Consequences

- The server needs outbound HTTPS to Sentry to send events. Sending happens in Sentry's background thread, so a slow or unreachable Sentry never delays a request.
- Past the monthly quota, Sentry drops events until it resets; the log still has them. The cap bounds one kind of error in one process to about 900 a month; several noisy kinds at once can still reach the quota.
- Without messages, an event says what failed and where, not why; the log has the rest.
- Agent errors are not covered: the agent is not a Rails app and sends nothing to Sentry.
