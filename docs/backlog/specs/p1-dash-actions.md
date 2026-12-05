# P1-DASH-ACTIONS: Dashboard: onboarding approval, pre-registration, and host actions

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Onboarding is decided in [ADR 0017](../../decisions/0017-agent-onboarding.md): an onboarding request approved here is the default way to enroll, and "create host" becomes pre-registration for unattended installs.

## P1-D06: Mockups for onboarding, pre-registration, install, and rollouts

### Scope

Static mockups in `docs/mockups/phase-1/`, delivered as their own pull request (`Refs` this issue) and approved by the owner before any of these views is built:

- **Onboarding approval page:**
  - the user code to confirm against the terminal;
  - the reported facts (hostname, OS, machine ID, agent version) and the client address;
  - the host fields, prefilled;
  - when the machine ID or hostname matches an existing host, the choice between re-enrolling that host and adding a new one; Re-enrolling is chosen by default only for a host with the same machine ID and the same hostname; a machine-ID match under another hostname (a VM cloned from the same template) defaults to a new host (UX assessment, November 2026);
  - approve and reject;
  - expired, already-decided, and unknown-code states.
- **The "Awaiting approval" list,** with a fleet-page notice linking to it.
- **"Pre-register host",** replacing `host-new.html` and `host-token.html`: the one-time token and the exact `fleet-agent install --token-stdin` command, shown once.
- **The agent install page** ([P1-D08](p1-releases.md)), **the agent versions and rollout page** ([P1-D09](p1-updates.md)), and the "Agent updates" section on host detail.
- **Updates to the existing pages:** the re-enroll dialog now explains both ways to re-enroll, and the top-bar navigation gains Agents.

### Acceptance criteria

- [ ] Owner has reviewed and approved the mockups in the PR
- [ ] Every screen named above, including its error and empty states, is represented, with example values only

## P1-D04: Host actions

### Scope

- **Pre-register host** form (name, hostname, description, tags). It shows the one-time enrollment token and the exact `fleet-agent install --token-stdin` command, once, with a clear warning that it cannot be shown again.
- Edit name, description, notes, and tags, with errors shown in place and before/after values recorded in the audit log.
- Revoke credential with explicit confirmation; immediate effect, visible state change.
- Re-enroll: issue a new token for a revoked or active host, with explanation of what happens to the old credential (for a host that has enrolled before, after the TOTP step-up, DEC-06; owner, 2026-12-04, #344); or re-run the installer with `--reenroll` and approve the request as a re-enrollment ([P1-D07](p1-dash-actions.md)).
- Retire host with explicit confirmation that explains it revokes the credential and removes the host from the fleet counts.
- All actions are audited with the signed-in operator as actor.

### Acceptance criteria

- [ ] Every destructive action requires confirmation (retire, revoke) and is not reachable by a simple link
- [ ] Validation errors appear in place without losing input
- [ ] The token and command are shown once and never retrievable afterwards
- [ ] Each action creates the expected audit entry with before/after values
- [ ] AC-1.5: after Revoke in the UI, the agent's next request is rejected
- [x] Issuing a one-time token for a host that has enrolled before (active, revoked, or pending a re-enrollment), or approving an onboarding request as its re-enrollment, needs a recent TOTP step-up, checked on the server; without one, or with the window run out, nothing is done (owner, 2026-12-04, #344)

## Likely terminated hosts and bulk retire (#343)

The owner decided on 2026-12-04 to add this as a safety net. The main fix, op-works retiring the VMs it deletes through the operator API, is tracked separately (#279, ADR 0033).

### Scope

- **Setting** `liveness.likely_terminated_days`: 7 by default, 1 to 365, 0 turns the flag off. It is on Settings beside the liveness thresholds, and in `bin/rails settings:likely_terminated DAYS=`. Changes are audited.
- **The flag** (`LikelyTerminated`): an active host that is offline and whose last heartbeat is older than the setting. It shows as "Likely terminated" beside the offline lamp on the fleet list and the host page. The host page adds a notice with the next step, and the fleet list adds a note under the counts with a link to the filter. It is not an enrollment state or a liveness status, and every place it appears says it is a guess from silence. A heartbeat makes the host online, which clears it at once. Hosts awaiting first contact, pending, revoked, and retired hosts are never flagged. A re-enrolled host's liveness row is removed when it enrolls on the new credential (`Host#enroll!`), so it is awaiting first contact until that agent's first heartbeat (review of #345, S1).
- **Outage warning** (review of #345, S2; owner decision 2026-12-04: warn only, no automated retiring). When half or more of the active hosts are flagged (`LikelyTerminated::WIDESPREAD_SHARE`), the fleet list, its filter, and the confirmation page show a warning: so many silent hosts at once usually means the server or the network could not be reached, not that the VMs were deleted. The fleet list reuses the counts it already reads; the confirmation page reads the flag's count and the fleet counts. Nothing is held back.
- **Filter** `?terminated=likely` on the fleet list, shown only while the flag is on. It reads `host_compliance_summaries.offline_last_seen_at`, the last heartbeat of an offline host. That column is copied when the liveness status changes (`host_compliance_summaries_sync` v03, `_flush` v04) and read through the partial index `host_compliance_summaries_likely_terminated`. No view reads `host_liveness` for the whole fleet, and a heartbeat never writes the index (ADR 0026, ADR 0029).
- **Bulk retire:** under the filter, each row has a box, and a "Select every host on this page" box appears with JavaScript. **Retire selected hosts** opens the confirmation page (`GET /hosts/retire-likely-terminated`, which changes nothing). It shows the count and every name with its last heartbeat, and leaves out hosts no longer flagged, naming them. The operator types the count. Then a CSRF-protected `POST` retires each host still flagged through `Host#retire!`, under its row lock and in its own transaction. So every host gets the single Retire's credential revocation, task cancellation, and one `host.retired` audit entry with the operator as actor. A host that sent a heartbeat in the meantime is left as it was and named in the message. At most 100 hosts a request (one page). Same authorization as Retire. Cancel changes nothing. Nothing is retired automatically.

- **Measured** at 100,000 hosts (`bin/benchmark seed`, 7,000 offline, 2,000 of them for 8 to 30 days; shared 2-CPU container, PostgreSQL 16 defaults). The count is an index-only scan: 0.4 ms (9 ms before a vacuum). A filtered page takes 9 to 13 ms of database time on any sort, and its total 4 to 7 ms. Written inline, the filter walked the sort's index past 50,000 hosts (31 to 37 ms), and its total scanned `hosts` (30 to 52 ms). The page grows with the flagged hosts, not the fleet: with 20,000 flagged it takes 77 to 96 ms. Moving 10,000 hosts offline at once took 1.91 to 2.21 s before and 1.92 to 2.19 s after (best of 3, two alternating pairs). Migrations (review of #345, S3; 100,000 hosts, 30,000 offline, three alternating pairs, with a summary read and a host row lock each probed every 10 ms): the first version ran the column, functions, and backfill in one transaction (1.45 to 1.94 s), and every summary read was blocked for its whole length (1.43 to 1.91 s). Now `20261204343001` is DDL only, with `lock_timeout` 3 s (4 ms); `20261204343002` copies the offline hosts in batches of 1,000 under their host row locks (1.8 to 2.4 s in all), and summary reads are never blocked (at most 5.6 ms); a heartbeat waits at most for one batch (47 to 135 ms); `20261204343003` builds the index concurrently (0.1 s). The outage warning adds no query to the fleet list; the confirmation page reads the flag's count and the fleet counts, 1.6 ms and 7.6 ms with 20,000 flagged, 6.5 ms and 12.5 ms with 60,000.

### Acceptance criteria

- [ ] A host offline for more than N days shows the flag; a host back online loses it
- [ ] The filter lists exactly those hosts, from the summaries' partial index
- [ ] Bulk retire, after confirmation with the count and names, retires the selected hosts, revokes their credentials, and writes one audit entry each; cancelling changes nothing
- [ ] The setting can be changed or turned off

## P1-D07: Onboarding approval

### Scope

- **`/onboard`** (the `verification_uri`):
  - Asks for the user code; `/onboard/<user code>` (the `verification_uri_complete`) prefills it.
  - Both require sign-in, and the code is carried through the sign-in redirect.
  - Code lookups are rate-limited per operator (20 a minute). The code box and `/onboard/<code>` URLs that find nothing share the budget; once it is spent, `/onboard/<code>` stops resolving too.
- **Approval page** as in P1-D06, built on `Onboarding::Approve` and `Onboarding::Reject` ([P1-S14](p1-onboard.md)).
  - Approve and reject are POST forms with CSRF protection.
  - A request that expired or was decided while the page was open shows that state instead of an error.
- **"Awaiting approval" list** of open requests, newest first, with their expiry. A notice on the fleet page appears while any are open, and updates live over the fleet stream ([P1-D05](p1-dash-fleet.md)).
- **Escaping.** All reported facts are agent-supplied and rendered escaped.

### Acceptance criteria

- [ ] AC-1.8 (dashboard half): approving with the matching code enrolls the waiting installer as a host with the entered fields, and rejecting leaves no host
- [ ] A matching machine ID or hostname is never attached to an existing host without the operator choosing it
- [ ] Anonymous requests to `/onboard` redirect to sign-in and return to the same request afterwards
