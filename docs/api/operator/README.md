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
| `hosts:read` | Read a host's enrollment state, liveness, agent version, first and last seen, tags, and `managed`. Never the machine identifier |
| `compliance:read` | Read a host's CIS-aligned summary and vulnerability bucket counts |
| `hosts:reenroll` | **High risk.** Issue a new enrollment token for its own **active** host, starting its re-enrollment |
| `hosts:retire` | Retire its own host, which revokes its agent credential |

No scope reaches tasks, rules, releases, rollouts, settings, operators, or any agent (DEC-14). Writes on an existing host act only on hosts the same credential pre-registered; any other host gets the same `404 not_found` as an unknown id.

## Order of checks

Every request: the failed-authentication lockout for the client address, then authentication, then the rate limit, then the scope check (`403 scope_required`), then the body (before any transaction), then any host lookup. A credential without the scope learns nothing about which ids exist.

## Endpoints

| Method and path | Scope | Issue |
|---|---|---|
| `POST /hosts` | `hosts:preregister` | OP-HOSTS |
| `POST /hosts/:id/enrollment_token` | `hosts:preregister` | OP-HOSTS |
| `POST /hosts/:id/reenroll` | `hosts:reenroll` | OP-HOSTS |
| `POST /hosts/:id/retire` | `hosts:retire` | OP-HOSTS |
| `GET /hosts?hostname=` | `hosts:read` | OP-HOSTS |
| `GET /hosts/:id` | `hosts:read` | OP-HOSTS |
| `GET /hosts/:id/compliance` | `compliance:read` | OP-COMPLIANCE |

None is served yet: OP-CREDS (#346) builds the boundary every endpoint goes through (credentials, scopes, limits, errors); OP-HOSTS and OP-COMPLIANCE add the endpoints above, with their request and response schemas and examples in this folder ([specs](../../backlog/specs/op-hosts.md)).

## Requests and responses

- JSON over HTTPS, `Content-Type: application/json`. A body is at most 64 KiB; a number longer than 32 digits outside a string is refused before parsing. The version is the path's (`v1`); bodies carry no `schema_version`.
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
| 400 | `validation_failed` | Not JSON, wrong type, value out of range (`details` lists each) |
| 401 | `unauthorized` | Missing, malformed, unknown, wrong, expired, or revoked credential; or revoked or replaced while a write waited |
| 403 | `scope_required` | The credential lacks the endpoint's scope |
| 404 | `not_found` | No such endpoint, an unknown id, or a host the credential may not act on (one answer for all) |
| 409 | `too_many_pending_hosts` | Pre-registering past the credential's cap of never-enrolled pending hosts |
| 409 | `host_exists`, `host_enrolled`, `host_not_active`, `host_retired` | OP-HOSTS's state checks |
| 413 | `payload_too_large` | Body over the limit |
| 422 | `invalid_request` | An unknown field on a write (`details` names each) |
| 422 | `hostname_mismatch` | OP-HOSTS's retire, when the body's hostname is not the host's |
| 429 | `rate_limited` | Over a limit below; `Retry-After` says when to try again |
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

Every write and every credential change is in the audit log, with the service credential as actor (shown with the operator who created it, or "command line"). Reads are not audited. Each credential records when and from which address it was last used: at most every 5 minutes, and at once when the address changes, so use from a new address shows on the credential page immediately.

## Example data

Examples use `*.example.lan` names, documentation addresses, and made-up ids, as the agent API's do.
