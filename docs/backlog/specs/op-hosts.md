# OP-HOSTS: Pre-register, read, re-enroll and retire hosts through the operator API

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-04** ([ADR 0033](../../decisions/0033-operator-api.md)). The second of three issues, built after [OP-CREDS](op-creds.md). Threat rows: [threat model 6.11](../../decisions/phase-3-threat-model.md#611-operator-api-adr-0033).

## Scope

| Endpoint | Scope | Result |
|---|---|---|
| `POST /api/operator/v1/hosts` | `hosts:preregister` | `201` with the host and its one-time enrollment token (FR-S.1 pre-registration: same lifetime, Pending state, audit entry). `409 host_exists` with the existing host's `id` if a non-retired host has that hostname (below) |
| `POST /api/operator/v1/hosts/:id/enrollment_token` | `hosts:preregister` | `201` with a new token for the credential's own pending host that has never enrolled; its earlier token expires. `409 host_enrolled` for a host that has ever had an agent credential (active, revoked, or pending mid re-enrollment); the message names `hosts:reenroll` |
| `POST /api/operator/v1/hosts/:id/reenroll` | `hosts:reenroll` | `201` with a new token for the credential's own **active** host, starting its re-enrollment (below). `409 host_not_active` for a pending, revoked, or retired host |
| `POST /api/operator/v1/hosts/:id/retire` | `hosts:retire` | `200`; retires the credential's own host and revokes its agent credential, as the dashboard does. The body must carry the host's `hostname` (below) |
| `GET /api/operator/v1/hosts?hostname=` | `hosts:read` | The hosts with that hostname (below) |
| `GET /api/operator/v1/hosts/:id` | `hosts:read` | One host, retired included |

- **Pre-register request:** name, hostname, optional tags, description and notes (same validation as the dashboard form; unknown fields refused, [OP-S02](op-creds.md#op-s02-the-apioperatorv1-boundary)). Example hostnames use `vm-01.example.lan`.
- **Read response:** id, name, hostname, enrollment state, liveness, agent version, first and last seen, tags, and `managed` (whether this credential pre-registered it, so the tool knows which hosts it may act on). Not the machine identifier: it is the clone-detection reference (FR-S.1), and the console does not need it (decided by the owner, 2026-12-04); adding it later is a new decision.
- A token is in the response body only, once, with `Cache-Control: no-store`; never in a header, a log line or an audit value.
- The audit actor is the service credential; the entry also names the operator who created it. Reads are not audited.

### Own hosts only

- `hosts.created_by_service_credential_id` and `hosts.created_by_lineage_id` (nullable, set only by API pre-registration, never changed) record the credential that created the host and its lineage; authorization reads the lineage.
- `enrollment_token`, `reenroll` and `retire` find the host only among the caller's managed hosts (`ServiceCredential#managed_hosts`): those whose `created_by_lineage_id` is the caller's lineage, that is, those the caller or a credential it replaced pre-registered ([OP-CREDS](op-creds.md#replace-owner-2026-12-04)). `managed` in reads and the pending-host cap use the same. Pre-registration sets both `created_by_service_credential_id` (the record) and `created_by_lineage_id` (`Host.register!` with `created_by_service_credential:`).
- A VM enrolled by hand or before the API is retired in the dashboard, or through the "Likely terminated" bulk retire (#343).
- Replacing a credential ([OP-CREDS](op-creds.md#replace-owner-2026-12-04)) passes its lineage to the new credential, so a rotated tool keeps managing its hosts with no change to them.

### State checks under the host lock

Every write checks the host's state after locking the host row, in the transaction that makes the change (after its credential row, [OP-CREDS](op-creds.md#replace-owner-2026-12-04)). A check made before the lock (in the controller) is not enough, since an agent may redeem a token, or an operator may revoke or re-enroll the host, in between.

- `Enrollment::IssueToken` gains a `require:` argument: `:pending_never_enrolled` (pending, and no `agent_credentials` row ever) for `enrollment_token`, `:active` for `reenroll`. It checks it after `@host.lock!`, before `supersede_enrollment_paths!`, and raises; the API maps that, and `HostRetired`, to `409`. The dashboard calls it with `:pending_never_enrolled` for a host that never enrolled, and with no `require:` after the TOTP step-up for any other (#344, which added the argument with that one value).
- `retire` locks the host, then checks it is not retired (`409 host_retired`) and that the body's `hostname`, normalised as the model does (stripped, lowercased, trailing dot removed), equals the host's (`422 hostname_mismatch`). Retiring cannot be undone, and the dashboard asks the operator to type the hostname for the same reason: one stale id in the tool must not retire the wrong host.

### One host per hostname, for the API (owner, 2026-12-04)

- The dashboard allows several hosts with one hostname (`index_hosts_on_hostname` is not unique, and FR-S.1 lets onboarding add a new host with a matching hostname). API pre-registration does not: it refuses a hostname that any non-retired host has, whoever created it.
- The check and the insert run in one transaction under `pg_advisory_xact_lock` on a key derived from the normalised hostname, so two concurrent API requests cannot both pass. Dashboard and onboarding creations do not take the lock, since they allow duplicates anyway.
- The `409 host_exists` body carries the existing host's `id`. That is the retry story: the token is shown once, so a client whose `POST /hosts` timed out and that retries gets `409` with the id, then, if the host is its own and still never enrolled, asks `POST .../enrollment_token` for a new token.

### List by hostname

- `hostname` is required (`422` without it): the endpoint never lists the fleet.
- It matches exactly after the model's normalisation. Retired hosts are left out unless `include_retired=true`.
- Hostnames are not unique, so it returns an array, ordered by id, at most 50 per page, with a keyset cursor (`after=<id>`, ADR 0026 style), served by `index_hosts_on_hostname`, which #347 makes `(hostname, id)` (below).

### Re-enrollment (`hosts:reenroll`)

A high-risk write ([ADR 0033, Threats](../../decisions/0033-operator-api.md#threats)). It calls `Enrollment::IssueToken` with `require: :active`, the service behind the dashboard's **Issue one-time token** ([P1-S05](p1-api-auth.md#p1-s05-enrollment-one-time-tokens-enroll-endpoint-re-enrollment), [P1-D04](p1-dash-actions.md#p1-d04-host-actions)), with the service credential as actor, so its effects are exactly the dashboard's:

- The host moves from active to pending ("Re-enrollment started"), and the token is issued ("Enrollment token issued"), both audited with the credential as actor.
- Its unused tokens expire and any approved onboarding re-enrollment of it is superseded, so only the newest path can enroll it.
- Its unstarted tasks are cancelled in the same transaction, with the credential as actor (`Host::TASK_CANCELLING_EVENTS`, threat model V9).
- Its current credential keeps authenticating, but gets `403 reenrollment_required` on every endpoint an active host needs, until the token is redeemed at `POST /api/v1/enroll`. Then the old credential is revoked in the same transaction, and the new credential starts a new machine identity.
- The token has the usual lifetime (24 hours by default).

Only the credential's own active host: letting a revoked host back in stays a dashboard action, since an operator revoked it on purpose (owner, 2026-12-04). The endpoint takes no other options; nothing about the dashboard's rules can be changed through the API. The dashboard's own "Issue one-time token" needs the TOTP step-up for a host that has enrolled before (#344), so the dashboard is no less strict than this scope.

## Delivered in #347

- `OperatorApi::V1::HostsController` on the OP-CREDS base: the six endpoints above, routed with `:id` as up to 18 digits (anything else is the catch-all's `404`). The contract is in `docs/api/operator/` (four request and three response schemas, examples, and `error.host_id` for `host_exists`).
- **Pre-register** takes, after the credential's share lock, a transaction-scoped advisory lock on the credential's lineage and then one on the normalised hostname, checks the hostname (`409 host_exists`) and then the cap (`409 too_many_pending_hosts`), and calls `Host.register!` and `Enrollment::IssueToken` with the credential as actor. The lineage lock makes the cap exact under concurrent requests; the hostname is checked first so a retry at the cap still learns its host's id.
  - Both locks use PostgreSQL's two-number form, in namespaces of their own (3471 for the lineage, 3472 for `hashtext` of the hostname), apart from every one-number app lock, so a chosen hostname can only wait for another pre-registration. Each wait is at most 2 s (`ScopedLockTimeout`), then `503 overloaded` with `Retry-After: 5`, nothing written (review of #357, S3; ADR 0031 lists them).
  - **Refusals are audited** (owner, 2026-12-05): a `409 host_exists` or `409 too_many_pending_hosts` writes "Pre-registration refused" (`service_credential.preregistration_refused`), with the credential as actor and target, the hostname, the code and the reason in words, and for `host_exists` the existing host's id and `managed` (whether it is the credential's own, so a retry reads differently from a probe; of another lineage's host, nothing beyond the id the 409 returns; review of #357). It is written in a transaction of its own once the request's has rolled back, never with a token. A request over the write limit is refused before and writes none. The form's rules are checked before any lock, as `400 validation_failed` with a fixed rule per field, never the value.
- **`Enrollment::IssueToken`** gains `require: :active` (`HostNotActive`), checked after `@host.lock!` like `:pending_never_enrolled`. `enrollment_token` maps `HostEnrolled` to `409 host_enrolled` and `HostRetired` to `409 host_retired`; `reenroll` maps `HostNotActive` and `HostRetired` to `409 host_not_active`, as the table says.
- **Retire** locks the host, then checks it is not retired and the hostname (`Host.normalize_hostname`, the setter's own normalisation), then calls `Host#retire!`.
- **Writes** find the host through `ServiceCredential#managed_hosts` only. The lineage never changes (`hosts_guard`), so that lookup needs no lock; every state check is after the row lock.
- **The list** takes only `hostname`, `include_retired` and `after`; any other query parameter is `422 invalid_request`, like an unknown field on a write. A hostname the model would refuse (over 253 characters, not RFC 1123, a NUL), a wrong `after` or `include_retired` is `400 validation_failed`, before any query. A query string Rails cannot parse gets the same `400` in the JSON envelope from `AgentApiRequestGuard`, on the operator API only (review of #357). Requiring `hostname` keeps the list from listing the fleet; `GET /hosts/:id` still reads any host, so it is no confidentiality control.
- **`index_hosts_on_hostname` becomes `(hostname, id)`** (migration `20261205347001`, built concurrently, same name). With the hostname alone, PostgreSQL served `ORDER BY id LIMIT 51` from the primary key and filtered the whole table when the matches had high ids: 14 ms at 100,000 hosts, growing with the fleet. The pair serves the equality, the order and the cursor in one range scan (0.2 ms), and every lookup by hostname as before, so no index is added.
- **Measured** at 100,000 hosts (2 CPUs shared with other work, test-mode Rails, through the whole Rack stack, median of 200): `GET /hosts/:id` 3 to 5 ms; `GET /hosts?hostname=` 3 to 6 ms with one match or none, 4 to 8 ms for a hostname 1,000 hosts share; with `include_retired=true`, a full page of 50 in 7.5 ms and the last page after a cursor in 5 to 9 ms; the pre-register checks (credential, both locks, the hostname, the cap) 1.9 to 2.4 ms. The queries themselves: 0.2 ms for the 1,000-host hostname, 0.03 ms for a page after a cursor.
- **Concurrency through the endpoints** (owner, #349 item 2): `spec/requests/api/operator/hosts_concurrency_spec.rb`, each request in its own thread through the whole stack: two pre-registrations of one hostname (one credential and two), the cap, a redemption, revoke, dashboard re-enrollment or retire landing while the request waits for the host lock, and a replace against pre-register, re-enroll and retire in either order.

## Acceptance criteria

- [ ] A host pre-registered, re-enrolled or retired through the API ends in exactly the state the dashboard's action leaves, with the same audit entries, except that the actor is the service credential (request specs)
- [ ] Writes act only on the credential's own hosts: a host made in the dashboard or by another credential gets the same `404` as an unknown id (request specs)
- [ ] Every state check is made under the host row lock: a host whose state changes between request and issue (its token redeemed, or an operator revoking or re-enrolling it) is refused with `409`, and `hosts:preregister` never moves an active host to pending (concurrency spec)
- [ ] `hosts:preregister` can never re-enroll a host that has enrolled; only `hosts:reenroll` can, and only for its own active host (request specs)
- [ ] Two concurrent `POST /hosts` with one hostname create one host; the other gets `409 host_exists` with its id (concurrency spec)
- [ ] Retiring needs the matching hostname (`422` otherwise); a retired host's agent credential stops working at once; the API never returns an agent credential (request specs)
- [ ] Issuing a new token for a pending host makes the old one fail at `POST /api/v1/enroll`
- [ ] After an API re-enrollment, the host's old credential gets `403 reenrollment_required` until the token is redeemed and `401` after, and its unstarted tasks are cancelled (request specs)
- [ ] The list read needs `hostname`, leaves out retired hosts by default, and pages at most 50 with a cursor (request specs)
