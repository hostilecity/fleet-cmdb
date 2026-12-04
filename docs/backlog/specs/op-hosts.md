# OP-HOSTS: Pre-register, read, re-enroll and retire hosts through the operator API

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-04** ([ADR 0033](../../decisions/0033-operator-api.md)). The second of three issues, built after [OP-CREDS](op-creds.md).

## Scope

| Endpoint | Scope | Result |
|---|---|---|
| `POST /api/operator/v1/hosts` | `hosts:preregister` | `201` with the host and its one-time enrollment token (FR-S.1 pre-registration: same lifetime, Pending state, audit entry). `409 host_exists` if a non-retired host has that hostname |
| `POST /api/operator/v1/hosts/:id/enrollment_token` | `hosts:preregister` | `201` with a new token for a pending host that has never enrolled; its earlier token expires. `409 host_enrolled` for any host that has ever had an agent credential (active, revoked, or pending mid re-enrollment): that is re-enrollment |
| `POST /api/operator/v1/hosts/:id/reenroll` | `hosts:reenroll` | `201` with a new token for an **active** host, starting its re-enrollment (below). `409 host_not_active` for a pending, revoked, or retired host |
| `GET /api/operator/v1/hosts?hostname=` and `GET /api/operator/v1/hosts/:id` | `hosts:read` | Enrollment state, liveness, agent version, machine identifier, first and last seen, tags |
| `POST /api/operator/v1/hosts/:id/retire` | `hosts:retire` | `200`; retires and revokes, as the dashboard does |

- Request: name, hostname, optional tags, description and notes (same validation as the dashboard form). Example hostnames use `vm-01.example.lan`.
- A token is in the response body only, once; never in a header, a log line or an audit value.
- The audit actor is the service credential; the entry also names the operator who created it. Reads are not audited.

### Re-enrollment (`hosts:reenroll`)

A high-risk write ([ADR 0033, Threats](../../decisions/0033-operator-api.md#threats)). It calls `Enrollment::IssueToken`, the service behind the dashboard's **Issue one-time token** ([P1-S05](p1-api-auth.md#p1-s05-enrollment-one-time-tokens-enroll-endpoint-re-enrollment), [P1-D04](p1-dash-actions.md#p1-d04-host-actions)), with the service credential as actor, so its effects are exactly the dashboard's:

- The host moves from active to pending ("Re-enrollment started"), and the token is issued ("Enrollment token issued"), both audited with the credential as actor.
- Its unused tokens expire and any approved onboarding re-enrollment of it is superseded, so only the newest path can enroll it.
- Its unstarted tasks are cancelled in the same transaction, with the credential as actor (`Host::TASK_CANCELLING_EVENTS`, threat model V9).
- Its current credential keeps authenticating, but gets `403 reenrollment_required` on every endpoint an active host needs, until the token is redeemed at `POST /api/v1/enroll`. Then the old credential is revoked in the same transaction, and the new credential starts a new machine identity.
- The token has the usual lifetime (24 hours by default).

Only an active host: letting a revoked host back in stays a dashboard action, since an operator revoked it on purpose. The endpoint takes no other options; nothing about the dashboard's rules can be changed through the API.

## Acceptance criteria

- [ ] A host pre-registered, re-enrolled or retired through the API ends in exactly the state the dashboard's action leaves, with the same audit entries, except that the actor is the service credential (request specs)
- [ ] `hosts:preregister` can never re-enroll a host that has enrolled; only `hosts:reenroll` can, and only for an active host (request specs)
- [ ] The API never returns an agent credential, and a retired host's credential stops working at once (request specs)
- [ ] Issuing a new token for a pending host makes the old one fail at `POST /api/v1/enroll`
- [ ] After an API re-enrollment, the host's old credential gets `403 reenrollment_required` until the token is redeemed and `401` after, and its unstarted tasks are cancelled (request specs)
