# Operator API (v1)

The API that provisioning tools on the LAN use to pre-register, read, re-enroll, and retire the hosts they create ([ADR 0033](../../decisions/0033-operator-api.md), FR-S.6). Its conventions are the agent API's ([../README.md](../README.md), DEC-08), with the differences listed here. This contract is the source of truth: the server validates write bodies against the schemas in [`schemas/v1/`](schemas/v1/) at runtime, and the request specs load them and the examples in [`examples/v1/`](examples/v1/).

## Where

- `https://<agent hostname>/api/operator/v1/...`, the private agent hostname only (DEC-05), like `/api/v1`. The dashboard hostname, and any other name, answers every `/api/operator/...` path with an empty `404`. It is never routed through the tunnel.
- An unknown path on the agent hostname gets `404 not_found` in the error shape below, before authentication.

## Authentication

```
Authorization: Bearer svc_<20 letters and digits>.<43-character secret>
```

- A **service credential**, created by an operator in the dashboard (Settings, Service credentials) after the second factor, or with `bin/rails service_credentials:create` on the server. The secret is shown once; the server stores only its SHA-256 digest. The key id starts with `svc_`, so logs and secret scanners can tell it from an agent credential (`fa_`).
- A missing, malformed, unknown, wrong, expired, or revoked credential gets the same `401 unauthorized`. The secret is compared in constant time, against a dummy digest when the key id is unknown, so nothing tells which key ids exist.
- Expiry is chosen at creation: 90 days, 1 year, or never. It cannot be changed: replace the credential (below) to rotate.
- Revoking (dashboard after the second factor, or `bin/rails service_credentials:revoke KEY_ID=...`) takes effect on the next request.
- **Replacing** (dashboard after the second factor, or `bin/rails service_credentials:replace KEY_ID=... EXPIRES_IN=...`), of any credential not revoked, an expired one included, makes a new secret with the same name and scopes and revokes the old one, in one step. Update the tool straight away: the old secret gets `401` at once. The new credential manages every host the old one did at once: hosts belong to the credential's lineage, which the new credential inherits, so nothing about them changes. A write by the old credential that was in flight either completed first (and the new credential manages its host) or gets `401` with nothing written.

## Scopes

Fixed at creation; none implies another.

| Scope | Allows |
|---|---|
| `hosts:preregister` | Pre-register a host and receive its one-time enrollment token; issue a new token for its own pending host that has never enrolled |
| `hosts:read` | Read a host's enrollment state, liveness, agent version, first and last seen, tags, `managed`, and `distribution`. Never the machine identifier |
| `compliance:read` | Read a host's CIS-aligned summary and vulnerability bucket counts |
| `hosts:reenroll` | **High risk.** Issue a new enrollment token for its own **active** host, starting its re-enrollment |
| `hosts:retire` | Retire its own host, which revokes its agent credential |

No scope reaches tasks, rules, releases, rollouts, settings, operators, or any agent (DEC-14). Writes on an existing host act only on hosts the same credential pre-registered; any other host gets the same `404 not_found` as an unknown id.

## Order of checks

Every request: the failed-authentication lockout for the client address, then authentication, then the rate limit, then the scope check (`403 scope_required`), then the body (before any transaction), then any host lookup. A credential without the scope learns nothing about which ids exist.

## Endpoints

| Method and path | Scope | Success | Body / query | Response schema |
|---|---|---|---|---|
| `POST /hosts` | `hosts:preregister` | `201` | [`preregister.request`](schemas/v1/preregister.request.schema.json) | [`host-token.response`](schemas/v1/host-token.response.schema.json) |
| `POST /hosts/:id/enrollment_token` | `hosts:preregister` | `201` | `{}` ([`enrollment-token.request`](schemas/v1/enrollment-token.request.schema.json)) | `host-token.response` |
| `POST /hosts/:id/reenroll` | `hosts:reenroll` | `201` | `{}` ([`reenroll.request`](schemas/v1/reenroll.request.schema.json)) | `host-token.response` |
| `POST /hosts/:id/retire` | `hosts:retire` | `200` | [`retire.request`](schemas/v1/retire.request.schema.json): `{"hostname": ...}` | [`host.response`](schemas/v1/host.response.schema.json) |
| `GET /hosts?hostname=` | `hosts:read` | `200` | `hostname` (required), `include_retired=true\|false`, `after=<id>` | [`hosts.response`](schemas/v1/hosts.response.schema.json) |
| `GET /hosts/:id` | `hosts:read` | `200` | none | `host.response` |
| `GET /hosts/:id/compliance` | `compliance:read` | `200` | none | [`compliance.response`](schemas/v1/compliance.response.schema.json) |

`:id` is the host's numeric id. Each write is in the audit log with the service credential as actor; reads are not.

### Pre-register (`POST /hosts`)

- `name` and `hostname` are required; `tags`, `description` and `notes` are optional. The dashboard form's rules apply (`400 validation_failed`, with a `details` entry per field that names the rule, never the value sent). The hostname is stripped, lowercased, and loses a trailing dot before anything else.
- **One host per hostname, for the API:** if a host that is not retired has the hostname, whoever made it, the answer is `409 host_exists` with that host's id in `error.host_id`, and nothing is created. The dashboard still allows such hosts. The check and the insert run under a lock on the hostname, so two requests at once create one host.
- **Retry story:** the token is shown once. If a `POST /hosts` timed out, send it again: `409 host_exists` gives the id; if the host is yours (`GET /hosts/:id` says `managed: true`) and still pending, `POST /hosts/:id/enrollment_token` gives a new token.
- Past the credential's cap of never-enrolled pending hosts (below), `409 too_many_pending_hosts`. The hostname is checked first, so a retry still learns its host's id.
- Both refusals are in the audit log ("Pre-registration refused", with the hostname, the reason, and for `host_exists` whether the host is the credential's own), so probing hostnames leaves a trace, and a retry of your own host reads as one.
- If another pre-registration of the same hostname, or by the same credential, holds its lock for more than 2 seconds, the answer is `503 overloaded` with `Retry-After: 5`, and nothing is created. Retry after that many seconds (owner, 2026-12-05).
- The response: the host (as reads show it) and `enrollment_token` (`token`, `expires_at`; 24 hours by default), `Cache-Control: no-store`. Give the token to the VM's installer (`fleet-agent install --token`).

### Own hosts only

`enrollment_token`, `reenroll` and `retire` act only on the hosts this credential's lineage pre-registered (this credential, or one it replaced). Any other host, made in the dashboard, by onboarding, or by another credential, gets the same `404 not_found` as an id that does not exist. A host that is not yours is retired in the dashboard, or with the "Likely terminated" bulk retire.

### A new token (`POST /hosts/:id/enrollment_token`)

For your own pending host that has **never enrolled**: a new token, and every earlier unused token for the host stops working. A host that has ever had an agent credential (active, revoked, or pending in the middle of a re-enrollment) gets `409 host_enrolled`: a new token would hand over its identity, which only `hosts:reenroll` may do. A retired host gets `409 host_retired`.

### Re-enroll (`POST /hosts/:id/reenroll`), high risk

For your own **active** host only, exactly the dashboard's **Issue one-time token**: the host moves to pending, its unused tokens and any approved onboarding re-enrollment are cancelled, its unstarted tasks are cancelled, and a token is returned once. Its agent keeps authenticating but gets `403 reenrollment_required` until the token is redeemed at `POST /api/v1/enroll`; then the old agent credential gets `401`, and the new one starts a new machine identity. A pending, revoked, or retired host gets `409 host_not_active`: letting a revoked host back in is a dashboard action.

### Retire (`POST /hosts/:id/retire`)

The body must carry the host's hostname (compared after the same normalisation), as the dashboard asks the operator to type it; another hostname is `422 hostname_mismatch`, and a retired host `409 host_retired`. Retiring revokes the host's agent credential at once and cannot be undone. The response is the retired host.

### Reads

- `GET /hosts/:id`: any host, retired included.
- `GET /hosts?hostname=`: the hosts with exactly that hostname (after normalisation), ordered by id, 50 at most. `hostname` is required (`422 invalid_request`), so this endpoint never lists the fleet. That is not a confidentiality control: `GET /hosts/:id` reads any host, so a `hosts:read` credential can walk ids at the read limit. Retired hosts are left out unless `include_retired=true`. When there are more, `next_after` is an id: pass it as `after=` for the next page; it is `null` on the last. Any other query parameter is refused (`422 invalid_request`). A hostname no host could have (over 253 characters, or not RFC 1123 labels, a NUL included), a bad `after` or `include_retired`, and a query string that cannot be parsed (invalid %-encoding or UTF-8, or one name as both a value and a list) are `400 validation_failed`.
- A host is `id`, `name`, `hostname`, `enrollment_state` (`pending`, `active`, `revoked`, `retired`), `liveness` (`online`, `stale`, `offline` for an active host; `null` otherwise and before its first heartbeat), `agent_version`, `first_seen_at`, `last_seen_at`, `tags`, `managed` (whether your lineage pre-registered it, so your write scopes can act on it), and `distribution`. Never the machine identifier, an agent credential, or a token.
- **`distribution`** (owner decision 9 of [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md), 2026-12-07; UB-API, [#405](https://github.com/hostilecity/fleet-cmdb/issues/405)): `id` and `version_id` as the host's latest inventory reports them from os-release `ID` and `VERSION_ID` (self-reported, like every agent fact: a host can claim another distribution, and so mislead only about itself), and `in_fleet_profile`, whether that pair is a row of the fleet profile (`debian` `13`, `ubuntu` `26.04`; DEC-01, DEC-36), compared as vulnerability matching compares it: `version_id` exactly, never as a number, `id` without regard to case. It says only what is known of the host's **current** machine:
  - `null` before the host's first inventory (a pre-registered host, or an enrolled one that has not reported): nothing is known, so nothing is claimed.
  - `null` from a re-enrollment until the rebuilt machine's first inventory (review of #427): while the host is pending (every answer that carries a token is for a pending host), and once the token is redeemed, until the new machine reports, because the stored inventory is then the previous machine's (it was received before the host's newest agent credential). Do not compare `distribution` with a rebuilt image until it is no longer `null`.
  - A revoked or retired host keeps what its last machine reported: it no longer reports, and `enrollment_state` says so.
  - `id` or `version_id` is `null` when the inventory did not carry it (os-release could not be read); `in_fleet_profile` is then `false`, never `true`.
  - `in_fleet_profile: false` for any other release (`ubuntu` `26.10` or `24.04`, `debian` `14`), another distribution, or a missing value. Such a host is not evaluated for vulnerabilities. Its agent refuses the update and restart tasks once UB-TASKS is deployed (owner decision 16, 2026-12-07), which this API cannot create anyway. **Treat `false` as not accepted.** The compliance read marks such a host, and one whose `distribution` is `null`, with the host caveat `distribution_not_in_profile` on both parts.
  - `in_fleet_profile: true` says the release is in the fleet profile, not that it has been checked: a release with no CIS-aligned rules on this server (Ubuntu 26.04 until UB-CIS, #395) reads as evaluated with every rule not applicable. Gate on the compliance read's `score` as well (below).
  - Never `pretty_name`, the kernel, the matching profile, or anything about Ubuntu Pro: a host with Ubuntu Pro attached reads `ubuntu` `26.04`, `in_fleet_profile: true`, like any 26.04 host (ADR 0036 Amendment 1, owner 2026-12-08). A Pro host missing an ESM service has the compliance read's `pro_services_incomplete` caveat (UB-DEVIATIONS), not a field here.
  - **Present from the server release that contains UB-API** (the "Ubuntu 26.04 LTS" milestone), in every answer that carries a host and in the compliance read, and required by the v1 schemas from then on. A server from before that release leaves it out; the property was already declared, so a client that validated against the earlier schemas still validates. A client that may talk to an older server must not read a missing field as "in the fleet profile".

### Compliance (`GET /hosts/:id/compliance`)

Any host, retired included, like `GET /hosts/:id`: a read is not limited to your own hosts, and it is not audited. An unknown id is `404 not_found`. The answer carries the host's `distribution` at the top level, beside `host_id`, as the host read gives it (read in the same statement as the counts), and has two parts, each with its own `evaluated` flag, since a host can have one and not the other.

- **`cis`**, from the same rows as the host's Configuration tab in the dashboard, so the counts match it exactly: `passed`, `failed`, `not_readable`, `not_applicable`, and `not_evaluated` (a disabled rule, or one not evaluated on the host yet). `score` is `passed / (passed + failed + not_readable)`, the dashboard's pass rate: a rule that could not be read counts against the host, and not applicable and not evaluated rules are left out; `null` when that sum is 0. `failing_rules` is the sorted keys of the failing rules, never their text; the rule set is bounded, so there is no paging. `evaluated_at` is the latest evaluation of a rule on the host, and `config_report_received_at` when its latest config report arrived. Rules that cannot apply to the host's operating system (another distribution's or release's) count as `not_applicable` from its os, with no stored result ([UB-CIS-SKIP](../../backlog/specs/ub-cis-skip.md)): they never make a host that was never evaluated read as evaluated. A host none of whose rules can apply (every result not applicable) reads as evaluated once it has reported, and its `evaluated_at` is then the time of its latest config report.
- **`vulnerabilities`**, from the host's summary row, as the dashboard's fleet list and Risk page read it (no findings are read): the open findings per triage bucket, `fix` (Fix available), `attention` (Needs attention), `low_risk` and `ignorable`. `not_triaged` counts open findings that have no bucket yet and so are in none of the four. `evaluated_at` is when matching last evaluated the host, and `package_report_received_at` when its latest package report arrived.
- **Not evaluated:** a part never evaluated, or a host whose last matching run could not evaluate it, has `"evaluated": false` and `null` for every count, never zeros. A host that is not evaluated now may still have findings kept from an earlier evaluation; they are not counted here (the dashboard shows them).
- **A re-enrolled host** (#430) is not evaluated on both parts from the start of its re-enrollment, while it is pending, and once the token is redeemed until the new machine's own reports have been evaluated: its inventory and config report for `cis`, its inventory and package report for `vulnerabilities`. The stored reports are the previous machine's until then, and `config_report_received_at` and `package_report_received_at` still say when those arrived. The previous machine's findings stay open, uncounted here, until that evaluation resolves the ones that no longer apply.
- **The counts can lag.** The summary row is recounted when the host's findings change, but some changes reach it later: a new package report waits for its matching job, a KEV, EPSS, Debian tracker or advisory change waits for the re-triage run (EPSS and tracker changes once a day), an advisory's new severity or an accepted risk waits for the recount job, and a control past its last day keeps its findings in Low risk until the hourly expiry job ends it. CIS results likewise wait for a new config report's evaluation, or a rule change's fleet-wide run.
- **`caveats`** lists the states the server detects in which the part's counts may be behind the evidence, or lower than it would make them: one object per state, `{"code": ..., "scope": ...}`. `scope` is `host` when the state is about this host, and `fleet` when it is a fleet-wide state (stale data, a run in progress) that may or may not have reached this host. Nothing is withheld: the counts are their source's, with the caveats beside them. An empty list means none of the states below holds, not that the counts are certain: the states under "Not covered" are never listed.
- **A CIS part whose `score` is `null` has checked nothing:** no rule passed, failed or was unreadable (every rule not applicable or not evaluated). Refuse it, whatever `evaluated`, `failed` or `in_fleet_profile` say. This is the case for a release with no rules on this server, such as Ubuntu 26.04 until UB-CIS (#395).
- **Gating on caveats.** Decide which codes your tool accepts, and refuse anything else. **Treat a code your tool does not recognise as not accepted**: new codes are added as the server learns to detect more states, and an unknown one means a reason you have not reviewed. Fleet-wide codes are common on a busy server: with a Debian tracker feed, `retriage_pending` holds for most of every day (tracker changes wait for the daily re-triage run), and a server with no KEV or EPSS feed configured always reports `kev_data_stale` or `epss_data_stale`. A gate that accepts no caveat at all will rarely pass; a gate that accepts only the fleet-wide codes it has reviewed, and no host code, still never passes a host the server knows to have a reason of its own.

| Part | Caveat | Scope | Meaning |
|---|---|---|---|
| both | `not_evaluated` | host | The part is not evaluated; there are no counts |
| both | `distribution_not_in_profile` | host | The host's `distribution` is `null` (no current inventory, or a re-enrollment not yet reported) or not in the fleet profile: its CIS part can read as evaluated with every rule not applicable and no failures, and it is not evaluated for vulnerabilities. Decided by the owner on 2026-12-07 (ADR 0036, once-over default 1); served from the release with UB-API (#427) |
| `cis` | `config_report_overdue` | host | The latest config report is overdue (the dashboard's "overdue" for that report) |
| `cis` | `config_report_pending` | host | Some results come from a config snapshot older than the host's newest: a changed config has not been evaluated in full yet |
| `cis` | `rule_evaluation_pending` | fleet | A rule change is being evaluated on the fleet (it may have reached this host already) |
| `cis` | `rule_evaluation_failed` | fleet | A rule change's fleet-wide evaluation failed and waits for a retry in the dashboard |
| `vulnerabilities` | `kernel_not_matched` | host | Ubuntu: the running kernel is not one this server's kernel table knows, so kernel findings may be incomplete and none is triaged as the running kernel's (UB-KERNEL) |
| `vulnerabilities` | `snaps_installed` | host | Ubuntu: snap packages are installed; dpkg does not list them, so they are not checked |
| `vulnerabilities` | `apt_sources_outside_baseline` | host | An enabled apt source is outside the distribution's allow-list, on Debian and Ubuntu; packages from it are not checked, or are compared with the distribution's own versions |
| `vulnerabilities` | `security_source_missing` | host | No enabled apt source gives the distribution's security updates (its `-security` suite, `main`), on Debian and Ubuntu, so security fixes do not install. Ubuntu Pro's own suites do not count |
| `vulnerabilities` | `vendor_packages_untracked` | host | Packages from an allow-listed vendor repository (Docker, PostgreSQL's PGDG) are installed, on Debian and Ubuntu; no advisory data covers them. Not a deviation |
| `vulnerabilities` | `pro_services_incomplete` | host | Ubuntu Pro is attached without `esm-infra`, `esm-apps` or both, so the missing service's fixes do not install |
| `vulnerabilities` | `pro_contract_expired` | host | The Ubuntu Pro contract has expired (from 00:00 UTC of the day it names); given instead of `pro_services_incomplete` |
| `vulnerabilities` | `livepatch_active` | host | Ubuntu: Livepatch is on. It is never credited: a kernel fix still asks for the reboot |
| `vulnerabilities` | `auto_updates_off` | host | Ubuntu: automatic security updates are off |
| `vulnerabilities` | `needrestart_not_list` | host | Ubuntu: needrestart is not in list mode, so services can restart by themselves after unattended upgrades |
| `vulnerabilities` | `kernel_track_hwe` | host | Ubuntu: an HWE kernel metapackage is installed, not the GA kernel's |
| `vulnerabilities` | `baseline_unknown` | host | Something the baseline needs is not known: no config report from the current machine, one over 3 days old, a fact not reported (an older agent) or not readable, or, on Ubuntu, a running kernel not checked yet on this machine. The other codes can then be missing |
| `vulnerabilities` | `not_triaged` | host | Some open findings have no bucket yet (`not_triaged` above 0) |
| `vulnerabilities` | `packages_not_checked` | host | The last matching run could not compare some package and advisory pairs (a version it cannot parse), so findings can be missing; the host's Vulnerabilities tab lists them |
| `vulnerabilities` | `control_lapsed` | host | A compensating control on the host is past its last day; its findings stay in Low risk until the hourly expiry job ends it |
| `vulnerabilities` | `listener_evidence_unknown` | host | The host's listener evidence is not known now (no in-use report, the library scan off or failed, a kernel before 5.14, or a scan more than 24 hours old), so findings a listening process would move into Needs attention may be in a lower bucket |
| `vulnerabilities` | `package_report_old` | host | The latest package report is older than the dashboard's badge setting (3 days by default), or there is none, so the findings may not match what is installed |
| `vulnerabilities` | `package_report_pending` | host | A newer package report waits for its matching job; the counts are the previous report's |
| `vulnerabilities` | `retriage_queued` | host | A report changed the host's running kernel or its listener evidence, and the host's re-triage, queued as a job, has not run yet: findings the kernel rules or a listening process would move can be in a lower bucket. It stays until the re-triage runs, also when its job failed (the dashboard's Failed jobs page shows it) |
| `vulnerabilities` | `summary_recount_pending` | host | The host's summary row waits in the recount queue (an advisory's new severity, or an accepted risk) |
| `vulnerabilities` | `upgrade_recount_pending` | host | A server upgrade's recount of a column this endpoint returns has not reached this host yet (no current upgrade has one) |
| `vulnerabilities` | `advisory_data_stale` | fleet | The advisory data for the host's release is stale or was never imported |
| `vulnerabilities` | `tracker_data_stale` | fleet | The triage data of the host's distribution (Debian's tracker, Ubuntu's VEX data) is stale, was never imported, or is not available on this server (Ubuntu's, until its importer is built; UB-TRACKERS) |
| `vulnerabilities` | `kev_data_stale`, `epss_data_stale` | fleet | That exploitation signal is stale or was never imported, so findings it would move into Needs attention may be in a lower bucket |
| `vulnerabilities` | `retriage_pending` | fleet | A KEV, EPSS, Debian tracker or advisory change waits for the re-triage run, or a re-matching or re-triage run is queued or running |
| `vulnerabilities` | `retriage_failed` | fleet | A re-matching or re-triage run failed and waits for a retry in the dashboard |

**The baseline codes** (`kernel_not_matched` to `baseline_unknown` above; UB-DEVIATIONS, [#388](https://github.com/hostilecity/fleet-cmdb/issues/388), ADR 0036 section 9) compare the host with its distribution's baseline, a file on the server, by the rules of the host page's Baseline panel. They are worked out as you read, from the facts of the host's latest config report, in the statement that reads the counts, and are listed whether or not the part is evaluated. They change no count and no CIS result. A Debian host can have only `apt_sources_outside_baseline`, `security_source_missing`, `vendor_packages_untracked` and `baseline_unknown`. A host with `distribution_not_in_profile` has none, since it has no baseline. What is behind a code (the source, the package, the date) is on the host page, not in this API. Served from the release that contains UB-DEVIATIONS; an older server never lists them, which says nothing about the host.

**Not covered.** These states can leave the counts behind, and no caveat says so, because the server records nothing a read could check cheaply:
- a host's CIS re-evaluation queued after its operating system changed, until that job has run (it moves no vulnerability count; the owner decided on [#364](https://github.com/hostilecity/fleet-cmdb/issues/364), 2026-12-06, that it gets no marker);
- a host's re-triage queued before the server was upgraded to the version with `retriage_queued`, until that job has run (seconds, normally): the marker is recorded from the upgrade on;
- gaps in the advisory data for its backports (packages built from the next release, `~bpo`): data not imported, stale, or naming nothing for a backport's source. The host's Vulnerabilities tab shows these;
- on Ubuntu, a flaw in a universe package for which Ubuntu Pro has published no fix: Ubuntu's advisory data may not name it, so a universe package with no finding is not known to have no flaw;
- the flaws of packages from other sources: vendor repositories, snaps and software installed without apt. The caveats above say that a host has vendor packages, snaps or outside sources, never what is wrong with them. Software installed without apt gives no caveat at all;
- a deviation newer than the host's latest config report (every 6 hours).

### State checks

Every write checks the host's state after locking its row, in the transaction that makes the change. If the host changed while the request waited (its token redeemed, or an operator revoking, re-enrolling, or retiring it), the request gets the `409` for the new state and nothing is done.

## Requests and responses

- JSON over HTTPS, `Content-Type: application/json`. Every write sends a JSON object body, `{}` when it has no fields. A body is at most 64 KiB; a number longer than 32 digits outside a string is refused before parsing. The version is the path's (`v1`); bodies carry no `schema_version`.
- **Unknown fields are rejected** on writes (schemas here use only `properties`, `items`, and `additionalProperties`, so the check always applies; a composed schema is refused by the server and the contract spec) (`422 invalid_request`, with a `details` entry naming each one), unlike the agent API, which ignores and logs them: a typo such as `tag` for `tags` fails loudly. Wrong types and out-of-range values are `400 validation_failed`, as in the agent API.
- A response that carries an enrollment token sends it in the body only, once, with `Cache-Control: no-store`; never in a header, a log line, or an audit entry.
- Writes run in one transaction: a failed request leaves nothing half-written.

## Errors

The agent API's shape ([`schemas/v1/error.response.schema.json`](schemas/v1/error.response.schema.json)):

```json
{ "error": { "code": "scope_required", "message": "This credential does not have the scope this endpoint needs.", "request_id": "…" } }
```

| Status | Code | When |
|---|---|---|
| 400 | `validation_failed` | Not JSON, wrong type, value out of range (`details` lists each); a malformed query string |
| 401 | `unauthorized` | Missing, malformed, unknown, wrong, expired, or revoked credential; or revoked or replaced while a write waited |
| 403 | `scope_required` | The credential lacks the endpoint's scope |
| 404 | `not_found` | No such endpoint, an unknown id, or a host the credential may not act on (one answer for all) |
| 409 | `too_many_pending_hosts` | Pre-registering past the credential's cap of never-enrolled pending hosts |
| 409 | `host_exists` | Pre-registering a hostname a host that is not retired has; `error.host_id` names it |
| 409 | `host_enrolled` | A new token for a host that has enrolled (use `hosts:reenroll`) |
| 409 | `host_not_active` | Re-enrolling a host that is pending, revoked, or retired |
| 409 | `host_retired` | A new token for, or retiring, a retired host |
| 413 | `payload_too_large` | Body over the limit |
| 422 | `invalid_request` | An unknown field on a write (`details` names each); a list without `hostname` or with an unknown query parameter |
| 422 | `hostname_mismatch` | Retire, when the body's hostname is not the host's |
| 429 | `rate_limited` | Over a limit below; `Retry-After` says when to try again |
| 503 | `overloaded` | A pre-registration waited too long for its lock; `Retry-After` says when to try again |
| 500 | `internal_error` | A server fault; nothing internal is shown |

## Limits

All per server process, in memory, as the agent API's (with several processes, a client can get up to that many times each limit; a limit that must hold across processes belongs at the edge). Each is a setting ([configuration.md](../../operations/configuration.md), "Operator API"):

| Limit | Default | Setting |
|---|---|---|
| Reads per credential per minute | 120 | `FLEET_OPERATOR_API_RATE_LIMIT_PER_MINUTE` |
| Writes per credential per minute | 10 | `FLEET_OPERATOR_API_WRITE_LIMIT_PER_MINUTE` |
| Never-enrolled pending hosts per credential | 25 (then `409 too_many_pending_hosts`) | `FLEET_OPERATOR_API_MAX_PENDING_HOSTS` |
| Failed authentications per client address per minute (IPv6 per /64) | 60 | `FLEET_API_FAILED_AUTH_LIMIT_PER_MINUTE` (shared setting, separate counters) |

The failed-authentication lockout uses counters of its own, apart from the agent API's: a client probing this API from an agent's address does not lock that agent out, and the reverse. A key id that authenticated in the same process in the last 15 minutes still passes its address's lockout, so a client sharing the tool's address cannot lock the tool out.

## Audit and last use

Every write, every refused pre-registration, and every credential change is in the audit log, with the service credential as actor (shown with the operator who created it, or "command line"). Reads are not audited. Each credential records when and from which address it was last used: at most every 5 minutes, and at once when the address changes, so use from a new address shows on the credential page immediately.

## Example data

Examples use `*.example.lan` names, documentation addresses, and made-up ids, as the agent API's do.
