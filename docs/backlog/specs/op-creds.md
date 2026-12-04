# OP-CREDS: Service credentials and the /api/operator/v1 boundary

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-04** ([ADR 0033](../../decisions/0033-operator-api.md)). The first of three issues built one after another: OP-CREDS, then [OP-HOSTS](op-hosts.md), then [OP-COMPLIANCE](op-compliance.md).

## OP-D01: Mockup of the service credentials page

Static HTML in `docs/mockups/operator-api/`, reusing `phase-1/mockup.css`. The owner approves it before the page is built. It shows:

- **The list:** name, scopes, created by, expires, last used (time and client address), and state (active, expired, revoked). A credential with no expiry shows **"Never expires"** as a visible label in the expires column, never a blank or a dash, so it stands out in the list. `hosts:reenroll` is marked as a high-risk scope wherever scopes are shown.
- **Create:** name; scopes as tick boxes, all unticked by default, with `hosts:reenroll` set apart with one line on what it allows (taking over an active host's identity if the credential leaks); expiry as a choice of **90 days** (preselected), **1 year**, or **Never**, where choosing Never shows a short warning that the credential stays valid until it is revoked. Then the TOTP step-up.
- **The credential shown once,** with the note that it cannot be shown again.
- **Revoke** with confirmation, available for every active credential, including one that never expires.
- **The expired and revoked states.**

## OP-S01: Service credential model and dashboard page

### Scope

- `ServiceCredential`: name, scopes (a fixed list: `hosts:preregister`, `hosts:read`, `compliance:read`, `hosts:reenroll`, `hosts:retire`; no scope implies another), digest and non-secret key id (same scheme as agent credentials, FR-S.1), created by (operator), expires at (`null` means never), revoked at, last used at and from (the client address).
- Expiry is chosen at creation from a fixed list: 90 days (the default), 1 year, or never. Nothing else is accepted. Neither expiry nor scopes can be changed after creation; make a new credential instead.
- Created, revoked and listed under Settings. Create and revoke need the TOTP step-up (DEC-06) and are audited. Revocation is always possible, whatever the expiry.
- The audit log gains the service credential as a kind of actor, shown with the operator who created it. Reads are not audited; last used at and from are updated on every authenticated request, without an audit entry.
- `rake service_credentials:create NAME=... SCOPES=... EXPIRES_IN=90d|1y|never` for the first one, printing the secret once. The default is `90d`.

## OP-S02: The /api/operator/v1 boundary

### Scope

- Routes under `/api/operator/v1` constrained to the agent hostname, like `/api/v1` (P1-S13); `404` on the dashboard hostname and on unknown hosts.
- `Authorization: Bearer <key id>.<secret>`; constant-time digest compare; expired or revoked credentials get `401` with the shared error shape; a missing scope gets `403 scope_required`.
- Per-credential rate limits, counted like the agent API's (FR-S.2).
- `docs/api/operator/README.md` with the endpoint table, and schemas and examples under `docs/api/operator/schemas/v1/` and `examples/v1/`, used by request specs as the agent API's are.

### Acceptance criteria

- [ ] A credential is shown once, stored only as a hash, refused after expiry or revocation, and refused for any endpoint outside its scopes (request specs)
- [ ] `/api/operator/v1` on the dashboard hostname returns 404, and creating or revoking a credential needs the TOTP step-up and writes an audit entry
- [ ] The credential list shows "Never expires" for a credential with no expiry, and when and from where each credential was last used
- [ ] A credential that never expires is accepted until it is revoked, and refused at once after (request specs)
- [ ] No secret appears in logs (spec over captured log output)
