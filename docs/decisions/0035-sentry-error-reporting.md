# ADR 0035: Errors go to Sentry, without personal data, capped per kind

- Status: Accepted (decided by the owner, 2026-12-06)
- Requirements: `NFR-4`, `NFR-1`

## Context

The server's errors reach only its log, which nobody watches. The owner decided (2026-12-06) that every app of theirs reports errors to Sentry, all to the one hosted account Shadetree already uses, as a project per app, with Sentry's standard scrubbing. That account's free plan has one quota of 5,000 errors a month for every app together.

## Decision

- **Off unless configured.** `sentry-ruby` and `sentry-rails` are set up only when `SENTRY_DSN` is set (`config/initializers/sentry.rb`), so never in development, test or CI. The deploy passes `SENTRY_DSN` from a GitHub secret, and `APP_REVISION` (the deployed commit) as the release. The environment is `SENTRY_ENVIRONMENT` or the Rails environment.
- **Errors only.** No tracing, profiling, logs or local variables.
- **What is sent.** Unhandled request and job errors (sentry-rails), and errors the app catches and handles through `Rails.error.report`: the agent and operator APIs' `500 internal_error`, a release import that fails on the server, and a feed refresh that cannot start its follow-up refreshes. `LiveRefresh` already reported through `Rails.error`.
- **Standard scrubbing (owner, 2026-12-06).** `send_default_pii` is off, so no IP address, cookies, request body, query string or user details are sent, and sentry-rails filters parameters with `config.filter_parameters`, like the log. Exception messages and backtraces go as they are: they can name a host, an address or a package. The owner chose this over Shadetree's stricter scrubbing, because no client data lives here.
- **Capped per kind.** `ErrorReportLimit` (Sentry's `before_send`) sends at most 10 events of one kind an hour per process, keyed by the error class and the first frame in the app (a message event by its text), so one noisy error can't use up the quota every app shares. The log keeps everything.

## Consequences

- The server needs outbound HTTPS to Sentry to send events. Sending happens in Sentry's background thread, so a slow or unreachable Sentry never delays a request.
- Past the monthly quota, Sentry drops events until it resets; the log still has them.
- Agent errors are not covered: the agent is not a Rails app and sends nothing to Sentry.
