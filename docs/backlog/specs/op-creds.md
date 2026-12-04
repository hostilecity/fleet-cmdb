# OP-CREDS: Service credentials and the /api/operator/v1 boundary

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-04** ([ADR 0033](../../decisions/0033-operator-api.md)). The first of three issues built one after another, right after #343: OP-CREDS, then [OP-HOSTS](op-hosts.md), then [OP-COMPLIANCE](op-compliance.md). Threat rows: [threat model 6.11](../../decisions/phase-3-threat-model.md#611-operator-api-adr-0033).

## OP-D01: Mockup of the service credentials page

Static HTML in `docs/mockups/operator-api/`, reusing `phase-1/mockup.css`. The owner approves it before the page is built. It shows:

- **The list:** name, scopes, created by (an operator, or "command line"), expires, last used (time and client address), and state (active, expired, revoked). A credential with no expiry shows **"Never expires"** as a visible label in the expires column, never a blank or a dash, so it stands out in the list. Others show "expires in N days"; within 14 days the row and a dashboard notice warn that the tool will stop working. `hosts:reenroll` is marked as a high-risk scope wherever scopes are shown.
- **Create:** name; scopes as tick boxes, all unticked by default, with `hosts:reenroll` set apart with one line on what it allows (taking over the identity of the credential's own active hosts if it leaks); expiry as a choice of **90 days** (preselected), **1 year**, or **Never**, where choosing Never shows a short warning that the credential stays valid until it is revoked. Then the TOTP step-up.
- **The credential shown once,** with the note that it cannot be shown again.
- **Revoke** with confirmation and the TOTP step-up, available for every active credential, including one that never expires.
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

### The new audit actor and the audit guard

- The audit log gains `service_credential` as an actor type, shown with the operator who created the credential ("command line" for one the rake task made). It is used by every operator API write and by the task cancellations those writes cause (`Task#transition!` records the same actor).
- Widening `audit_entries_actor_type_valid` (and `AuditEntry::ACTOR_TYPES`) is DDL on an audit table. Once `ops/postgres/audit-guard.sql` has run, its `fleet_audit_guard_ddl` event trigger refuses that DDL, so CD's migration step would fail. The deploy needs the superuser step that file's header describes: `ALTER EVENT TRIGGER fleet_audit_guard_ddl DISABLE` (and `fleet_audit_guard_drop`, if the migration drops the old constraint), deploy so CD runs the migration, re-enable them, then run `audit-guard.sql` again. Put this in the PR's delivery note, in `docs/operations/install-server.md` ("The audit log's guard"), and in the release's upgrade notes. `/health` warns while the guard is off.
- `spec/db/audit_guard_spec.rb` keeps passing with the new constraint.

## OP-S02: The /api/operator/v1 boundary

### Scope

- Routes under `/api/operator/v1`. `HostSeparation` already limits `/api/*` to the agent hostname (P1-S13); a request spec proves `404` on the dashboard hostname and on unknown hosts.
- `Authorization: Bearer <key id>.<secret>`. The secret is compared in constant time against the stored digest, and against a dummy digest when the key id is unknown (as `AgentCredential::UNKNOWN_KEY_DIGEST`), so timing does not reveal which key ids exist. Expired or revoked credentials get `401` with the shared error shape.
- **Order:** authentication, then the scope check (`403 scope_required`), then any host lookup. A credential without the scope learns nothing about which ids exist. An unknown host id, and a host the credential may not act on, is `404 not_found` ([OP-HOSTS](op-hosts.md)).
- **Validation:** strict, as DEC-08, except that **unknown fields are rejected** on writes (`422 invalid_request`, naming the field), so a typo fails loudly.
- **Limits:**
  - Reads: a per-credential limit, `FLEET_OPERATOR_API_RATE_LIMIT_PER_MINUTE` (default 120), counted per process in memory like the agent API's (FR-S.2).
  - Writes: a separate, lower per-credential limit, `FLEET_OPERATOR_API_WRITE_LIMIT_PER_MINUTE` (default 10). A leaked `hosts:preregister` credential cannot create hosts at the agent API's rate.
  - Never-enrolled pending hosts a credential pre-registered are capped, `FLEET_OPERATOR_API_MAX_PENDING_HOSTS` (default 25); beyond it, `409 too_many_pending_hosts`.
  - Over a limit: `429 rate_limited` with `Retry-After`.
  - The failed-authentication lockout per client address (FR-S.2, S-5: `FLEET_API_FAILED_AUTH_LIMIT_PER_MINUTE`, IPv6 per /64) applies, with the recent-key-id exemption, using **its own counters**, separate from the agent API's: a client probing the operator API from an agent's address does not lock that agent out, and the reverse.
  - All limits are per process, as the agent API's; the residual is the same (threat model V4, V11).
- Responses that carry an enrollment token are `Cache-Control: no-store`. No secret or token appears in logs (`filter_parameters` already covers `authorization`, `bearer`, `secret` and `token`; a spec proves it for these endpoints).
- `docs/api/operator/README.md` with the endpoint table, error codes and limits, and schemas and examples under `docs/api/operator/schemas/v1/` and `examples/v1/`, used by request specs as the agent API's are.

## OP-S03: Operations

- `docs/operations/fleet-operations.md` gains "Service credentials": create one, give it to the tool, rotate (create a new one, update the tool, revoke the old one; hosts stay bound to the credential that created them, see [OP-HOSTS](op-hosts.md)), revoke a leaked one (dashboard, or the rake task), and read its last use.

### Acceptance criteria

- [ ] A credential is shown once, stored only as a hash, refused after expiry or revocation, and refused for any endpoint outside its scopes, before any host lookup (request specs)
- [ ] `/api/operator/v1` on the dashboard hostname returns 404; creating or revoking a credential in the dashboard needs the TOTP step-up, and every change is audited with the new actor type
- [ ] The credential list shows "Never expires" for a credential with no expiry, "expires in N days" for the others, and when and from where each was last used
- [ ] A credential that never expires is accepted until it is revoked, and refused at once after, including after `rake service_credentials:revoke` (request specs)
- [ ] Last used is written at most every 5 minutes, and at once from a new address (model spec)
- [ ] An unknown field on a write is refused with `422`; writes over their limit get `429` with `Retry-After`; failed authentication from one address is locked out without touching the agent API's counters (request specs)
- [ ] No secret appears in logs, and the secret page and token responses are `no-store` (spec over captured log output and headers)
