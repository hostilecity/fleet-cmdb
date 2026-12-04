# ADR 0033: A scoped operator API for provisioning tools

- Status: Accepted (approved by the owner, 2026-12-04; PR #279)
- Decision issue: DEC-33
- Requirements: `FR-S.6`, `FR-S.1`, `FR-S.3`, `NFR-1`

## Context

A provisioning tool on the LAN (the owner's homelab console in `hostilecity/op-works`, its ADR 0008) creates VMs that should enroll their agent on first boot with no one at a terminal. FR-S.1 already supports this through pre-registration, but only a signed-in operator in the dashboard can pre-register a host, and the only API is the agent API. The same tool needs to read a host's state and its CIS-aligned results (to gate a new VM image), to start a re-enrollment when it rebuilds a VM under the same name, and to retire the host when it deletes the VM.

Section 1 puts VM provisioning out of scope. This decision does not change that: fleet-cmdb still provisions nothing. It lets an outside tool do through an API things an operator already does in the dashboard.

The owner accepted this ADR on 2026-12-04 and decided to build all of it, so that the op-works console can pre-register hosts, read their state, and retire VMs when it deletes them. The owner's four decisions of that day are folded in below: the scope (all of it, in three issues built one after another), audit (writes only), expiry (chosen per credential), and re-enrollment (allowed for an active host, under its own scope).

## Decision

- **Where.** A second API, `/api/operator/v1`, served only on the private agent hostname, like `/api/v1`, and refused on the dashboard hostname. It is never routed through the tunnel. (Extends DEC-05's host separation to a third kind of route.)
- **Who.** Callers authenticate with a **service credential**: a named, long random secret, stored only as a hash with the same scheme as agent credentials (FR-S.1), with a non-secret identifier for lookup. A signed-in operator creates one in the dashboard after the TOTP step-up (DEC-06) and sees it once. The first one may also be created by a rake task, like the first operator.
- **Expiry.** Chosen per credential when it is created, from a fixed list: **90 days** (the default), **1 year**, or **never**. It cannot be changed afterwards; make a new credential instead. The dashboard's credential list shows a credential that never expires clearly as "Never expires", never as a blank. Any credential, including one that never expires, can be revoked at once, and a revoked or expired credential is refused on its next request.
- **What.** Each credential carries a fixed set of scopes, chosen at creation and never changed later. No scope implies another:
  - `hosts:preregister`: create a pre-registered host and receive its one-time enrollment token, or issue a new token for a pending host that has never enrolled (its earlier token is expired).
  - `hosts:read`: read a host's enrollment state, liveness, agent version, machine identifier, first and last seen, and tags.
  - `compliance:read`: read a host's CIS-aligned summary (score, counts, failing rule ids, evaluated at) and its vulnerability bucket counts.
  - `hosts:reenroll`: issue a new enrollment token for an **active** host, which starts its re-enrollment. A high-risk write (see Threats). Never implied by `hosts:preregister`.
  - `hosts:retire`: retire a host, which, as in the dashboard, also revokes its credential.

  There is no scope for tasks, rules, releases, rollouts, settings or operators. The operator API can never create a task or reach an agent (DEC-14).
- **Re-enrollment follows the dashboard's rules exactly.** It calls the same service as the dashboard's **Issue one-time token** (P1-S05, P1-D04), with the service credential as actor, so the effects cannot differ: the host moves from active to pending; its unused tokens expire and any approved onboarding re-enrollment of it is superseded, so only the newest path can enroll it; its unstarted tasks are cancelled (threat model V9); its current credential still authenticates but is told `403 reenrollment_required` on every endpoint an active host needs, until the new token is redeemed; at that moment the old credential is revoked in the same transaction, and the new credential starts a new machine identity. The token has the same lifetime (24 hours by default) and is shown once. Only an active host can be re-enrolled through the API: a revoked host was refused by an operator on purpose, so letting it back in stays a dashboard action, and a pending or retired host gets `409`.
- **Audit.** Every write (pre-register, new token, re-enroll, retire) and every credential change is an audit entry. The actor is the service credential, and the operator who created it is shown with it. A re-enrollment writes the same entries as the dashboard's ("Re-enrollment started", "Enrollment token issued", and each task cancelled), with the credential as actor. Reads are not audited (the console polls host state, so they would flood the log). Each credential records when and from where (the client address) it was last used, and the dashboard shows both.
- **Shape.** Same conventions as the agent API (DEC-08): JSON, versioned, strict validation, one error shape, per-credential rate limits. The contract lives in `docs/api/operator/`.

Rejected:
- **Calling the dashboard as a user** with a stored browser session: it is meant for people, sits behind Cloudflare Access, and has no scopes.
- **Exposing the operator API on the dashboard hostname** with an Access service token: it would put a host-creating API on the tunnel for a caller that is on the LAN anyway.
- **One all-powerful API key:** no least privilege, and a leaked key could do anything an operator can.
- **Folding re-enrollment into `hosts:preregister`:** a credential meant only to add new VMs could then take over the identity of any existing host. It gets its own scope, so a tool asks for it only when it needs it.
- **Auditing reads:** every poll of host state would be an entry. "Last used at and from" on the credential is kept instead.
- **A fixed maximum expiry:** the owner chose to allow "never" for a homelab service account, shown clearly and always revocable.

## Threats

What a leaked service credential can do depends on its scopes. Every case needs network access to the private agent hostname as well, since the API is not on the tunnel.

- **`hosts:read`, `compliance:read`:** read fleet state and which CIS-aligned rules fail on which host. Useful reconnaissance; no change to anything. Reads are not audited, but "last used at and from" shows use from an unexpected address.
- **`hosts:preregister`:** create pending hosts, and replace the token of a pending host that has never enrolled. Noise in the fleet list and a way to enroll a machine the attacker controls as a new host, which then reports false data about itself only. Every creation is audited with the credential as actor. It cannot touch a host that has enrolled.
- **`hosts:retire`:** retire hosts, which revokes their agents. A denial of service for monitoring those hosts, and retiring cannot be undone (the VMs must be enrolled again as new hosts). Audited.
- **`hosts:reenroll` (the highest risk):** start the re-enrollment of any active host and receive its token. If the attacker redeems the token first, from a machine they control, that machine takes over the host's identity: the real VM's agent is refused (`401` after redemption, `403 reenrollment_required` before), so the host stops reporting real state, and the attacker can send false inventory, configuration and package reports for it, for example to hide a vulnerable host. Tasks an operator creates for that host later would go to the attacker's machine, which could read their parameters (catalog entries only, never a command line), and nothing would run on the real VM. It still cannot run anything on any VM, read another host's data, or reach the dashboard. Controls:
  - It is its own scope, never implied by another, so a tool that only adds VMs never holds it.
  - Every use is audited with the credential as actor ("Re-enrollment started", "Enrollment token issued"), and the host page shows the host as Pending, then a new credential key id and machine identity.
  - Unstarted tasks are cancelled when it starts, as in the dashboard, so tasks meant for the real VM never reach the new machine.
  - Only active hosts: a host an operator revoked cannot be let back in through the API.
  - The per-credential rate limit applies, the credential list marks the scope as high risk, the create form leaves it unticked, and expiry and revocation bound the credential.
  - Recovery is the dashboard's: revoke the service credential, then re-enroll the real VM with `fleet-agent install --reenroll`.

## Consequences

- A provisioning tool can pre-register, watch, re-enroll and retire hosts with no dashboard step, so unattended enrollment works for every new and rebuilt VM.
- A leaked service credential can never run anything on a VM. Without `hosts:reenroll` it cannot touch an existing host's credential; with it, it can take over an active host's identity as described under Threats. Scopes, audit, expiry and revocation bound it.
- A credential that never expires stays valid until an operator revokes it. The dashboard shows it plainly so it is not forgotten.
- op-works' ADR 0008 says each use of the credential is audited. It will be changed to match this ADR (writes only, with last use recorded), in op-works, separately.
- The dashboard gains a Settings page for service credentials (mockup first, OP-D01).
- Implemented by three issues, built one after another: OP-CREDS (credentials and the API boundary), then OP-HOSTS (pre-register, read, re-enroll, retire), then OP-COMPLIANCE (the CIS-aligned summary), in the "Operator API" milestone, gated by Phase 2 acceptance like the vulnerability triage work, and not gating Phase 3.
