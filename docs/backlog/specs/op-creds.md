# OP-CREDS: Service credentials and the /api/operator/v1 boundary

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-04** ([ADR 0033](../../decisions/0033-operator-api.md)). The first of three issues built one after another, right after #343: OP-CREDS, then [OP-HOSTS](op-hosts.md), then [OP-COMPLIANCE](op-compliance.md). Threat rows: [threat model 6.11](../../decisions/phase-3-threat-model.md#611-operator-api-adr-0033).

## OP-D01: Mockup of the service credentials page

Static HTML in `docs/mockups/operator-api/`, reusing `phase-1/mockup.css`. The owner approves it before the page is built. It shows:

- **The list:** name, scopes, created by (an operator, or "command line"), expires, last used (time and client address), and state (active, expired, revoked). A credential with no expiry shows **"Never expires"** as a visible label in the expires column, never a blank or a dash, so it stands out in the list. Others show "expires in N days"; within 14 days the row and a dashboard notice warn that the tool will stop working. `hosts:reenroll` is marked as a high-risk scope wherever scopes are shown.
- **Create:** name; scopes as tick boxes, all unticked by default, with `hosts:reenroll` set apart with one line on what it allows (taking over the identity of the credential's own active hosts if it leaks); expiry as a choice of **90 days** (preselected), **1 year**, or **Never**, where choosing Never shows a short warning that the credential stays valid until it is revoked. Then the TOTP step-up.
- **The credential shown once,** with the note that it cannot be shown again.
- **Revoke** with confirmation and the TOTP step-up, available for every active credential, including one that never expires.
- **Replace** for every active credential: the name and scopes shown read-only, the expiry chosen anew (90 days preselected, 1 year, Never, with the same warning), the number of hosts that will move, a line saying the old secret stops working at once, then the TOTP step-up and the new secret shown once.
- **The expired and revoked states.**

## OP-S01: Service credential model and dashboard page

### Scope

- `ServiceCredential`: name, scopes (a fixed list: `hosts:preregister`, `hosts:read`, `compliance:read`, `hosts:reenroll`, `hosts:retire`; no scope implies another), digest and non-secret key id (same scheme as agent credentials, FR-S.1; the key id starts with `svc_`), created by (an operator, or none for the rake task), expires at (`null` means never), revoked at, last used at and from (the client address).
- Expiry is chosen at creation from a fixed list: 90 days (the default), 1 year, or never. Nothing else is accepted. Neither expiry nor scopes can be changed after creation; make a new credential instead.
- Created, revoked and listed under Settings. Create and revoke need the TOTP step-up (DEC-06; owner, 2026-12-04, for revoke too) and are audited. Revocation is always possible, whatever the expiry.
- **The secret is shown once** in the response to the create POST, the way `ShowsEnrollmentToken` shows an enrollment token: rendered directly with `Cache-Control: no-store`, kept out of Turbo's cache, and never put in the flash (which lives in the cookie session) or a redirect.
- **Last used** at and from: written at most every 5 minutes (as `AgentCredential::LAST_USED_RESOLUTION`), or at once when the client address differs from the stored one, so a new source address shows immediately. No audit entry for it.
- **Rake tasks,** for the first credential and for when the dashboard or Cloudflare Access cannot be reached:
  - `rake service_credentials:create NAME=... SCOPES=... EXPIRES_IN=90d|1y|never` prints the secret once. The default is `90d`. Audited with the `system` actor; the credential's "created by" shows "command line".
  - `rake service_credentials:revoke KEY_ID=svc_...` revokes at once, with no step-up (it needs a shell on the server). Audited with the `system` actor.
  - `rake service_credentials:replace KEY_ID=svc_... EXPIRES_IN=90d|1y|never` replaces (below) and prints the new secret once. Audited with the `system` actor.

### Replace (owner, 2026-12-04)

- `ServiceCredentials::Replace`, used by the dashboard action (after the TOTP step-up) and the rake task. **Batched (owner, 2026-12-04, review of #349)**, so a large replace never holds a fleet's host rows for long. First, **one short transaction**, which locks no host:
  1. lock the old credential row `FOR UPDATE`, and refuse (`ReplaceRefused`, nothing written) if it is revoked or expired;
  2. create the new credential: same name and scopes, `replaced_from_id` set to the old one, expiry chosen anew from the fixed list, created by the acting operator (or none for the rake task);
  3. count the hosts to move (the old credential's lineage's, over the partial index) into the successor's `hosts_to_move`;
  4. revoke the old credential and set its `replaced_by_id` (a check constraint: a replaced credential is revoked);
  5. write the audit entry "Service credential replaced", with both credential ids (key ids too), the expiries, and the number of hosts to move. The actor is the operator, or `system` for the rake task.
- **Authorization follows the lineage.** A credential manages the hosts that it, or any credential it replaced directly or not, created (`ServiceCredential#managed_hosts`, one recursive query over `replaced_from_id`); a replaced credential manages none. So from the short transaction's commit the successor manages every host, moved or not, and the old secret none (it is revoked too). OP-HOSTS finds hosts, the pending-host cap, and `managed` this way.
- **Then the move, in batches** (`ServiceCredentials::HostMove`): each batch is its own transaction that locks the successor's row `FOR SHARE` (the lock order of every write), then up to 1,000 host rows of one predecessor `FOR UPDATE` in id order (keyset by id; locked rows are waited for, never skipped), sets their `created_by_service_credential_id` to the successor, and commits. A heartbeat or a write on one of those hosts waits for one batch at most. A batch that finds the successor itself replaced stops; the newer replace's move takes the whole lineage. When none is left, under the successor's row `FOR UPDATE`, it sets `host_move_finished_at` and writes "Service credential's hosts moved" with the count, once.
  - **Where it runs:** the dashboard request moves hosts for up to 2 seconds (`Replace::INLINE_BUDGET`), then enqueues `ServiceCredentialHostMoveJob` for the rest; the secret page says how many moved and that the rest move in the background. The rake task moves them all before it returns. A failure while moving in the request is logged, and the job carries on: the new secret is still shown.
  - **Resume:** `ServiceCredentialHostMoveJob` also runs every 5 minutes with no argument (`config/recurring.yml`) and finishes any move a lost job or a crash left. Moving is safe to run twice at once and to run again from where it stopped.
  - The finishing entry's actor is the replacing actor when the request finishes the move, and `system` when the job does.
  - **Measured** (#349, 2 CPUs, test-mode Rails, one round each, half as many other hosts again): 50,000 hosts on one credential: short transaction 30 ms, batches median 46 ms and longest 107 ms, total 2.5 s. 1,000,000 hosts: short transaction 113 ms (mostly the count), batches median 38 ms, p99 117 ms, longest 240 ms, total 47 s. In one transaction, as first built, 50,000 hosts held every row for about 2 to 3 s, and a million would hold them for about a minute.
- The new secret is shown once, as at creation. Scopes cannot change through replace; a different set of scopes means a new credential.
- **Lock order, so replace and in-flight writes never interleave.** Every operator API write runs in one transaction that locks its credential row `FOR SHARE` and re-checks that it is neither revoked nor expired, *before* it locks any host (the host lock and the state checks of [OP-HOSTS](op-hosts.md) follow), or takes the hostname lock for pre-registration. Replace takes the same row `FOR UPDATE` first, in its short transaction. So a write by the old credential either holds its share lock first, and replace waits for it to commit (the move then takes the host it created or changed), or arrives after replace has the row and, once replace commits, finds the credential revoked and gets `401`, with nothing written. A batch takes the successor's row `FOR SHARE` before its hosts, as the successor's own writes do. Nothing takes a host before a credential, so they cannot deadlock.
- **Last used** is written in its own statement after the request's transaction, never inside it: two writes by one credential each holding `FOR SHARE` would deadlock if both then updated that row.

### The new audit actor and the audit guard

- The audit log gains `service_credential` as an actor type, shown with the operator who created the credential ("command line" for one the rake task made). It is used by every operator API write and by the task cancellations those writes cause (`Task#transition!` records the same actor).
- Widening `audit_entries_actor_type_valid` (and `AuditEntry::ACTOR_TYPES`) is DDL on an audit table. Once `ops/postgres/audit-guard.sql` has run, its `fleet_audit_guard_ddl` event trigger refuses that DDL, so CD's migration step would fail. The deploy needs a superuser step: `ALTER EVENT TRIGGER fleet_audit_guard_ddl DISABLE` and `fleet_audit_guard_drop` (the migration drops the old constraint), deploy so CD runs the migration, then run `audit-guard.sql` again, which recreates both triggers. Put this in the PR's delivery note, in `docs/operations/install-server.md` ("The audit log's guard"), and in the release's upgrade notes. `/health` warns while the guard is off.
  - **Found while building (#346):** disabling the triggers is not enough. A constraint on the partitioned parent recurses into every partition, including `audit_entries_default`, which the guard gives to the superuser, so the app's role gets "must be owner of table audit_entries_default". The superuser therefore also drops that partition (always empty: it refuses every row) in the same transaction as the two `DISABLE`s, and `audit-guard.sql` makes a new one when it runs again. The migration checks first and refuses with `fleet-cmdb upgrade step needed`, changing nothing, while the guard is in the way. The exact statements are in `docs/operations/upgrades.md`, and `spec/db/audit_guard_spec.rb` runs them from there. `audit-guard.sql`'s header now says so too.
- `spec/db/audit_guard_spec.rb` keeps passing with the new constraint.

## OP-S02: The /api/operator/v1 boundary

### Scope

- Routes under `/api/operator/v1`. `HostSeparation` already limits `/api/*` to the agent hostname (P1-S13); a request spec proves `404` on the dashboard hostname and on unknown hosts.
- `Authorization: Bearer <key id>.<secret>`. The secret is compared in constant time against the stored digest, and against a dummy digest when the key id is unknown (as `AgentCredential::UNKNOWN_KEY_DIGEST`), so timing does not reveal which key ids exist. Expired or revoked credentials get `401` with the shared error shape.
- **Order:** authentication, then the scope check (`403 scope_required`), then any host lookup. A credential without the scope learns nothing about which ids exist. An unknown host id, and a host the credential may not act on, is `404 not_found` ([OP-HOSTS](op-hosts.md)).
- **Validation:** strict, as DEC-08, except that **unknown fields are rejected** on writes (`422 invalid_request`, naming the field), so a typo fails loudly.
- **Limits:**
  - The defaults below are decided by the owner (2026-12-04); each is a setting.
  - Reads: a per-credential limit, `FLEET_OPERATOR_API_RATE_LIMIT_PER_MINUTE` (default 120), counted per process in memory like the agent API's (FR-S.2).
  - Writes: a separate, lower per-credential limit, `FLEET_OPERATOR_API_WRITE_LIMIT_PER_MINUTE` (default 10). A leaked `hosts:preregister` credential cannot create hosts at the agent API's rate.
  - Never-enrolled pending hosts a credential pre-registered are capped, `FLEET_OPERATOR_API_MAX_PENDING_HOSTS` (default 25); beyond it, `409 too_many_pending_hosts`.
  - Over a limit: `429 rate_limited` with `Retry-After`.
  - The failed-authentication lockout per client address (FR-S.2, S-5: `FLEET_API_FAILED_AUTH_LIMIT_PER_MINUTE`, IPv6 per /64) applies, with the recent-key-id exemption, using **its own counters**, separate from the agent API's: a client probing the operator API from an agent's address does not lock that agent out, and the reverse.
  - All limits are per process, as the agent API's; the residual is the same (threat model V4, V11).
- Responses that carry an enrollment token are `Cache-Control: no-store`. No secret or token appears in logs (`filter_parameters` already covers `authorization`, `bearer`, `secret` and `token`; a spec proves it for these endpoints).
- `docs/api/operator/README.md` with the endpoint table, error codes and limits, and schemas and examples under `docs/api/operator/schemas/v1/` and `examples/v1/`, used by request specs as the agent API's are.

## OP-S03: Operations

- `docs/operations/fleet-operations.md` gains "Service credentials": create one, give it to the tool, rotate (**Replace**, or `rake service_credentials:replace`, then give the new secret to the tool; the tool's hosts move with it, and the old secret stops working at once, so update the tool straight away), revoke a leaked one (dashboard, or the rake task; replace also works when the tool must keep its hosts), and read its last use.

### Delivered in #346, and what OP-HOSTS builds on

- **The boundary is built; the endpoints are OP-HOSTS's and OP-COMPLIANCE's.** `OperatorApi::V1::BaseController` does everything in OP-S02 for every endpoint a controller declares with `requires_scope` (and `write: true` for writes): the lockout, authentication, the read and write limits, the scope check before any lookup, unknown fields refused, the write transaction under the credential's share lock (`OperatorApi::Write`), last use after it, and `render_with_token` (`no-store`). `/api/operator/v1` has only its JSON catch-all until OP-HOSTS adds routes. The request specs prove the boundary through spec-only endpoints shaped like OP-HOSTS's, on the real base controller.
- **Replace is batched** (owner, 2026-12-04): see "Replace" above. OP-HOSTS finds hosts through `ServiceCredential#managed_hosts`, never through `created_by_service_credential_id` directly.
- **The concurrency criterion** is proven with `OperatorApi::Write`, the transaction every write runs in, around writes of the shape of pre-register, re-enroll, and retire, through the dashboard's own services (`Host.register!`, `Enrollment::IssueToken`, `Host#retire!`) with the credential as actor. OP-HOSTS repeats it through its endpoints.
- **The pending-host cap** (`FLEET_OPERATOR_API_MAX_PENDING_HOSTS`) is a setting and `ServiceCredential#pending_host_cap_reached?`; OP-HOSTS's pre-register calls it under the credential's share lock and answers `409 too_many_pending_hosts`.
- `Host.register!` takes `created_by_service_credential:` for OP-HOSTS's pre-register; `hosts.created_by_service_credential_id` is indexed (partial, `(created_by_service_credential_id, id) WHERE ... IS NOT NULL`) for the move's keyset batches, the lineage lookups, and the cap.
- **The mockup (OP-D01)** is in `docs/mockups/operator-api/`, delivered with the page in the same pull request rather than approved first; the owner reviews both together.

### Acceptance criteria

- [ ] A credential is shown once, stored only as a hash, refused after expiry or revocation, and refused for any endpoint outside its scopes, before any host lookup (request specs)
- [ ] `/api/operator/v1` on the dashboard hostname returns 404; creating or revoking a credential in the dashboard needs the TOTP step-up, and every change is audited with the new actor type
- [ ] The credential list shows "Never expires" for a credential with no expiry, "expires in N days" for the others, and when and from where each was last used
- [ ] A credential that never expires is accepted until it is revoked, and refused at once after, including after `rake service_credentials:revoke` (request specs)
- [ ] Last used is written at most every 5 minutes, and at once from a new address (model spec)
- [ ] An unknown field on a write is refused with `422`; writes over their limit get `429` with `Retry-After`; failed authentication from one address is locked out without touching the agent API's counters (request specs)
- [ ] No secret appears in logs, and the secret page and token responses are `no-store` (spec over captured log output and headers)
- [ ] Replace, in the dashboard after the TOTP step-up and through the rake task, creates a credential with the same scopes and the chosen expiry, shows its secret once, moves every host the old one created, and revokes the old one, in one transaction with one audit entry naming both credential ids; a revoked or expired credential cannot be replaced, and a failure leaves nothing changed (request and service specs)
- [ ] A write by the old credential in flight during a replace either commits first and its host moves to the new credential, or is refused with `401` after it and writes nothing; no host is left on the revoked credential and nothing deadlocks (concurrency spec, for pre-register, re-enroll and retire)
- [ ] Replace moves hosts in batches of at most 1,000 per transaction; mid-move the successor acts on hosts not moved yet and the old credential on none; a move interrupted by a crash is finished by the job (service, concurrency, and job specs; measured at 50,000 and 1,000,000 hosts)
