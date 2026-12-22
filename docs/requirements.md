# Fleet Security — Requirements

Inventory, vulnerabilities, hardening and patching for Linux virtual machines (VMs) in a homelab, with a Ruby on Rails server, a monitoring dashboard, and a Rust agent on each VM.

This document is the product source of truth: it defines the requirement IDs (`FR-*`, `NFR-*`, `AC-*`) that issues, specs, and pull requests cite. Decisions are recorded as ADRs in [`docs/decisions/`](decisions/README.md) (referenced here as `DEC-nn`). How work is run (issues, specs, pull requests, delivery notes, phase gates) is in [`AGENTS.md`](../AGENTS.md) and [`CONTRIBUTING.md`](../CONTRIBUTING.md); implementation details are in [`docs/backlog/specs/`](backlog/specs/).

## 1. Product summary

The system answers three questions about a small fleet of homelab VMs:

1. What machines exist, what are they running, and are they alive? — Phase 1
2. Are they configured safely, and are their packages vulnerable? — Phase 2
3. Can an operator run a small set of approved maintenance actions on them remotely, with a full audit trail? — Phase 3

The Rails application is the system of record. It stores inventory, evaluates policy, and presents the dashboard. The Rust agent is deliberately thin: it collects facts and, in Phase 3, executes only allowlisted tasks. Evaluation logic lives on the server so benchmark rules and vulnerability data can change without redeploying agents.

### Out of scope

- OTA firmware or operating system image updates, A/B partitions, and signed firmware bundles — removed from scope; do not build them. Signing **agent releases** for the agent update channel (FR-S.5, DEC-18) is a separate, in-scope mechanism
- Support for physical or embedded devices, including ESP32 — not part of this project
- Arbitrary shell commands sent from the server to agents
- Container orchestration, VM provisioning, or hypervisor management
- Multi-tenancy, public sign-up, or use as a commercial software-as-a-service product (revisited only by a later scale-up decision; see DEC-19)
- Agent support for non-Linux operating systems in Phases 1–3, unless the owner approves it later
- Automatic remediation of CIS or vulnerability findings — Phase 2 reports and scores findings; it does not fix them

## 2. Design principles

- **Server evaluates, agent reports.** Agents send raw, structured facts. The server decides what those facts mean.
- **Pull, do not push, to agents.** Agents initiate all connections to the server. No inbound ports are opened on VMs.
- **Least privilege by default.** An agent can only act on its own host record and its own tasks.
- **Every state change is auditable.** Enrollment, inventory changes, evaluation results, and task actions leave a record with a timestamp and an actor. High-volume derived events (heartbeats, liveness transitions) are recorded in their own tables, not the audit log.
- **Idempotent reporting.** Re-sending the same report must not create duplicates or corrupt state.
- **Boring, inspectable technology.** Prefer Rails conventions, a relational database, background jobs inside the Rails stack, and a single static Rust binary for the agent.
- **Homelab scale, production discipline.** Build and accept at tens of VMs, but keep authentication, validation, tests, and backups at a standard that would survive real use.
- **Built to grow.** The intended end state is enterprise scale, millions of devices. Nothing is built for that scale early, but choices that are hard to undo (above all the agent protocol and the trust model) must not block it. (decided, DEC-19)

## 3. Architecture

| Component | Technology | Responsibility |
|---|---|---|
| Server and dashboard | Ruby on Rails | Host records, dashboard, application programming interface (API), evaluation, task dispatch, audit log |
| Database | Relational, via Rails | All persistent state; no state held only in agent or server memory |
| Agent | Rust, single static binary | Self-install and enrollment, heartbeat, fact collection, signed self-update with rollback, task polling and execution (Phase 3) |
| Background jobs | Rails job system | Liveness transitions, Phase 2 evaluations, vulnerability matching, stale-data cleanup. The every-minute jobs have a queue and worker of their own, so long jobs never delay them (proposed, ADR 0025) |

Stack (decided, DEC-02): Ruby 3.4 and Rails 8.1, PostgreSQL, Solid Queue and Solid Cable, Hotwire (Turbo and Stimulus) for the dashboard, RSpec for server tests. The agent builds as a static `musl` binary with `rustls`.

### Repository layout

```
docs/
  requirements.md
  backlog/        # issues.yml (short issue stubs) and specs/ (implementation details; source of truth)
  mockups/
  decisions/      # architecture decision records, one per DEC-nn
  api/            # agent API spec, JSON Schemas, example payloads
server/             # Rails server and dashboard
agent/            # Rust agent
```

### Data flow

1. One install command on the VM starts onboarding; an operator approves the request in the dashboard and the agent collects its per-host credential (FR-S.1). For unattended installs, an operator pre-registers the host and the installer redeems a one-time token instead.
2. The agent on the VM sends heartbeats and reports to the Rails API over HTTPS.
3. Rails validates, stores, and derives status and findings from those reports.
4. The operator reads everything from the dashboard. In Phase 3, the operator also creates tasks there; agents poll for, run, and report back on their own tasks.

### Deployment assumptions

- The Rails server runs in Docker on one homelab machine and is reachable by agents on the local network. (decided, DEC-05) By default one container runs the web server and the background jobs; the jobs may run in a second container from the same image, and the number of web and job processes and threads are settings, sized in `docs/operations/scaling.md`. (proposed, ADR 0025, #198) Past one VM, optional settings, all off by default, let the app run behind a transaction-mode pooler (with a direct connection for its session-level locks), read the dashboard's report pages from a caught-up replica, and run as an agent-API-only or dashboard-only node; running those services is not part of the deployment yet. (decided, ADR 0031, #198)
- The dashboard is published to the operator through a Cloudflare tunnel, which terminates TLS, with Cloudflare Access in front of it. (decided, DEC-05)
- The **agent API is private**: it is served only on a separate hostname that resolves to a private address, and is never routed through the tunnel. The server serves HTTPS on that hostname with a Cloudflare Origin CA certificate, which the tunnel also connects to, and agents trust Cloudflare's Origin CA roots compiled into their build (decided, ADR 0024, superseding the Let's Encrypt certificate). Rails enforces this with host-based route constraints, so dashboard routes answer only on the dashboard hostname and `/api/v1` only on the agent hostname. (decided, DEC-05)
- Each agent runs as a systemd service on a Debian or Ubuntu VM. The fleet profile is **Debian 13 or Ubuntu 26.04 LTS, on x86_64, with systemd and dpkg/apt** (decided, DEC-01; amended by DEC-36, owner decision of 2026-12-07, [ADR 0036](decisions/0036-ubuntu-2604-lts.md), accepted). Ubuntu means 26.04 LTS only: no interim release and no other LTS. A Ubuntu host may have Ubuntu Pro attached, ESM only (owner, 2026-12-08; ADR 0036 Amendment 1); Pro is not a distribution of its own. Other distributions, releases and architectures are out of scope until the owner adds them (FR-S.7).
- Time on the server is authoritative for `last_seen_at` and all audit timestamps. Agent-reported times are stored separately and never trusted for liveness.

## 4. Shared foundations — all phases

Build these in Phase 1 and reuse them unchanged in Phases 2 and 3.

### FR-S.1 Enrollment and agent identity

- Each host has one agent identity, created through an enrollment flow the operator controls. Every enrolled host was approved or pre-registered by an operator, or pre-registered by a service credential an operator created (FR-S.6); there is no automatic self-registration. (decided, DEC-04, DEC-17, DEC-33)
- **Onboarding (default, interactive).** The installer requests onboarding from the agent API and shows an approval URL and a short user code. A signed-in operator confirms the code, reviews the facts the VM reported, fills in the host's name, tags, description, and notes, and approves or rejects. The installer then collects its credential exactly once. An onboarding request is not a host: it expires (default 10 minutes), and a rejected, expired, or uncollected request leaves no host behind. When the reported machine identifier or hostname matches an existing host, the operator chooses between re-enrolling that host and adding a new one; nothing is attached to an existing host automatically. (decided, DEC-17)
- **Pre-registration (unattended).** An operator creates the host record first, which issues a single-use enrollment token that expires (default 24 hours). The installer redeems the token once for the permanent credential. (decided, DEC-04, DEC-17)
- Enrollment issues a unique, revocable, per-host credential. Credentials are never shared between hosts.
- The server stores only a hash of each credential, never the credential itself. Credentials are long random values, so a keyed or plain SHA-256 digest with constant-time comparison is appropriate; they must not be stored in plaintext (for example with Rails `has_secure_token`) and need not use a password hash. Each credential carries a non-secret identifier so lookup does not require scanning.
- The agent stores its credential in a configuration file readable only by the agent's service account (mode `0600`) and sends it on every request.
- Revoking a credential immediately blocks that agent's requests and marks the host's credential as revoked in the dashboard.
- Re-enrollment replaces the old credential. The operator triggers it by issuing a new enrollment token for the existing host, or by approving an onboarding request as a re-enrollment of that host; the old credential stops working at the moment the new credential is issued.
- In the dashboard, issuing a new enrollment token for a host that has enrolled before (active, revoked, or pending after a re-enrollment started), or approving an onboarding request as a re-enrollment of such a host, requires a recent second factor: the same TOTP step-up as tasks (FR-3.4, DEC-06), checked on the server for every request, before anything changes. Whoever redeems the token, or the VM that collects the approved request (matched on a hostname it reports itself), takes over the host's identity, and the operator API's path to the same action needs a credential created behind the step-up. A host that has never enrolled (pre-registered, pending) needs no code, as pre-registering needs none; that is checked again after the host row is locked, so a host that enrolls at the same moment is refused and nothing is done. An open step-up window from any purpose passes, as for tasks. (decided by the owner, 2026-12-04, #344)
- Where the agent can identify the machine (for example `machine-id`), the server warns when the same credential is used from a machine that does not match the host's recorded identity, which catches cloned VMs.

### FR-S.2 API rules

- The agent API is versioned, starting at `/api/v1`, and speaks JSON over HTTPS.
- The agent API is reachable only on the private agent hostname; a request to `/api/v1` on the dashboard hostname is rejected, and a dashboard route on the agent hostname is rejected. (decided, DEC-05)
- Every request is authenticated as a specific host. An agent cannot read or write another host's data, even if it guesses an identifier.
- The server validates every field: type, length, and allowed values. Unknown fields are ignored and logged; unknown values for enumerated fields and wrong types are rejected. (decided, DEC-08)
- Reports carry a stable report identifier and a schema version (an integer) so retries are safe and future changes are detectable.
- Errors return a consistent JSON shape with a machine-readable code and a human-readable message. A failed request must never leave a half-written record.
- The server applies per-host rate limits generous enough for normal reporting but tight enough to stop a malfunctioning agent from filling the database. Request bodies have a maximum size per endpoint.
  - The per-credential limit is counted in each server process's memory, with no database write per request, so with several web processes a client can get up to that many times the limit; a limit that must hold across processes belongs at the edge, in front of the agent hostname. A client address that fails authentication too often is refused before authentication, also per process (60 failures a minute by default; an IPv6 client per /64), except for requests whose key id authenticated in that process in the last 15 minutes, so a client sharing the agents' address cannot lock them out. Behind a load balancer the server must trust it to report the client's address. (proposed, #191, server finding S-5, review of #211)
- When an agent is older than the server's supported minimum, the server returns a dedicated error code (decided: HTTP 426, code `agent_version_unsupported`) that the agent logs plainly. (decided, DEC-08)

### FR-S.3 Audit log

- Record at minimum: host created, enrolled, credential revoked, host edited or retired, and — in later phases — evaluation rule changes and every task action.
- Each entry records actor (operator or agent host), action, target, timestamp, and relevant before/after values for operator edits.
- Audit entries are append-only in normal use, and the application provides no update or delete path. The dashboard exposes them read-only. The database refuses updates, deletes, and truncation; once the PostgreSQL superuser has run `ops/postgres/audit-guard.sql` (a one-time provisioning step, repeated after a restore), the application's own role can no longer remove or bypass those guards either, nor detach or drop a month of the log ([ADR 0027](decisions/0027-time-partitioned-history.md), #195).
- Audit retention is independent of snapshot retention (NFR-2): audit entries are not pruned by default.

### FR-S.4 Dashboard access

- The dashboard requires operator sign-in. There is no public or anonymous view of fleet data.
- A privacy page (`/privacy`) is public, on the dashboard hostname only: in plain words, what the dashboard keeps about the people who sign in, which other services are involved, and how to have access removed. Google's OAuth consent screen links to it, and the sign-in page links to it. It holds no fleet data and must be kept accurate when what the dashboard stores changes.
- Operators sign in with Google OAuth against an allowlist of operator email addresses held by the server; there are no application passwords and no public sign-up. The first operator is added to the allowlist from the command line. An operator is a user record keyed by their Google account, so a second operator is an additional allowlist entry. (decided, DEC-06)
- A single-operator setup is acceptable for Phases 1–3, but the design must not hard-code one user in a way that blocks adding a second operator later.
- All dashboard forms validate input and show errors in place. Destructive actions — retire host, revoke credential, cancel task — require explicit confirmation.

### FR-S.5 Agent installation and updates

- **One-command install.** A single command run as root on the VM installs the agent binary, its configuration, and its systemd unit, enrolls it (FR-S.1), starts the service, and confirms the first heartbeat. Every step prints what it did, and every failure prints what to do next. Re-running the command is safe; `fleet-agent uninstall` removes everything the install created. The dashboard shows the exact commands. They check the release signature with the release public key from the repository on GitHub, then the binary against the signed manifest, before anything runs; never against a checksum the server shows (owner, 2026-11-15, #181).
- **Signed releases.** Agent releases are signed by a key that is never on the server. The agent installs only a binary whose signed manifest and checksum it has verified itself, and never moves to an older version than the one it runs. (decided, DEC-18)
- **Remote updates.** Operators set a target agent version and run staged rollouts: canary hosts first, then the rest. Agents learn the target from the heartbeat response and download the release from the server. A rollout halts on any failure or rollback until an operator resumes it, and when a host it updated restarts more than 3 times in 24 hours (both settings; #251, owner decision 2026-11-23). Agents below the minimum supported version can still receive updates: heartbeats, update results, and release downloads are exempt from the minimum-version check, and every other endpoint still refuses them. (decided, DEC-18)
- **Automatic rollback.** An update counts as successful only once the new version has completed an authenticated heartbeat within a deadline. Otherwise, or if it crash-loops, or if the VM restarts before it is confirmed, the agent returns to the previous version without operator action. (decided, DEC-18)
- **Recovery mode.** An agent that keeps failing on a version it has already confirmed, so that nothing can be rolled back, is never stopped for good. It runs in a minimal recovery mode that only authenticates, heartbeats with a "recovery" status and the reason, and installs a signed update through the usual path, with no reports and no tasks, under the same sandbox or a tighter one. Only systemd on the VM starts it, never the server. It ends when a new version confirms, when an operator starts the agent on the VM, or when the agent tries normal mode again by itself, about every hour; it never starts an agent a person disabled, masked, or reset with `reset-failed` (a plain `systemctl stop` of a failed agent is not seen; stopping the recovery unit is). If recovery mode itself fails it is restarted after a long, growing delay. The dashboard shows the host as recovering, with the reason and the next step. (owner decision 2026-11-15, #180, ADR 0030)
- **Restart loops.** Heartbeats say how often systemd restarted the agent and how its last process stopped (for example killed at its memory limit), from systemd's own restart count and a record the unit writes when the agent stops. The server stores them only when they change, shows them on the host page, and lists the hosts that restarted more than 3 times in the last 24 hours (both settings). A host in a rollout that does so after the update counts as failed for its stage, unless it was already looping before the update. A confirmed stage stays open 30 minutes (a setting) before the next one opens, so a slow leak halts at the canaries. (#251, owner decisions 2026-11-23, ADR 0018)
- **Units after an update.** A confirmed remote update installs the new version's systemd units too, as the installer does: the supervisor runs the new, confirmed, signed binary as `fleet-agent install --refresh-units`, which writes only the unit files the installer wrote (a local copy is left alone), reloads systemd, and changes nothing else. A refresh that fails is noted in the update's result, and the update still succeeds. Heartbeats say whether recovery mode is set up, and the dashboard lists the hosts where it is not, with the next step. (#232)
- Update requests, outcomes, and rollbacks are audited and visible per host. A manual upgrade by re-running the installer remains documented.

### FR-S.6 Operator API for provisioning tools (DEC-33, accepted by the owner 2026-12-04)

- A second API, `/api/operator/v1`, serves tools on the LAN that create and remove VMs. It is served only on the private agent hostname and refused on the dashboard hostname. There is no per-credential source network allow-list. (decided, ADR 0033)
- Callers authenticate with a service credential: named, shown once, stored only as a hash, with a key id starting `svc_`, and created by a signed-in operator after the second factor (or the first one by a rake task).
- Each credential's expiry is chosen when it is created: 90 days (the default), 1 year, or never. It cannot be changed later. The dashboard's credential list shows "Never expires" plainly for a credential with no expiry, and "expires in N days" for the others, with a notice 14 days ahead.
- Any credential can be revoked at any time: in the dashboard after the second factor, or with a rake task from a shell on the server.
- A credential can be replaced, in the dashboard after the second factor or with a rake task: in one audited transaction, a new credential with the same scopes (expiry chosen anew, secret shown once) takes over the old one's lineage, and with it every host the lineage pre-registered, and the old one is revoked. A write by the old credential in flight either completes before the replace, and the new credential manages its host, or is refused.
- Each credential has fixed scopes, none implying another: `hosts:preregister` (create a pre-registered host and receive its one-time token; issue a new token for its own pending host that has never enrolled), `hosts:read` (not the machine identifier; `managed` says whether this credential created the host; `distribution` gives the host's self-reported `id` and `version_id` and whether they are in the fleet profile, or null before its first inventory, owner decision 9 of DEC-36, 2026-12-07, built by UB-API), `compliance:read`, `hosts:reenroll` (issue a new enrollment token for its own active host), `hosts:retire` (retire its own host). No scope reaches tasks, rules, releases, rollouts, settings, operators, or any agent.
- Writes on an existing host act only on hosts the same credential, or one it replaced, pre-registered; any other host gets the same `404` as an unknown id. A host enrolled by hand, before the API, or by another credential is retired in the dashboard or by the bulk retire (#343). Replacing a credential passes its hosts to the new one with its lineage.
- Pre-registering through the API behaves like the dashboard's pre-registration (FR-S.1): the same token lifetime, the same Pending state, the same audit entry, with the service credential as actor. One difference: the API refuses a hostname a non-retired host already has (`409 host_exists`, with that host's id), checked under a lock on the hostname. The dashboard still allows such hosts.
- Re-enrolling through the API behaves exactly like the dashboard's **Issue one-time token** for an active host (FR-S.1, FR-1.1): the host moves to pending, its other enrollment paths and unstarted tasks are cancelled, its current credential keeps authenticating until the new token is redeemed and is then revoked, and the same audit entries are written with the service credential as actor. A pending, revoked, or retired host is refused (`409`); letting a revoked host back in stays a dashboard action. Every state check is made after the host row is locked, in the transaction that makes the change.
- Retiring through the API needs the host's hostname as well as its id, as the dashboard asks the operator to type it.
- Reading a host's compliance (`compliance:read`, any host, retired included) returns its `distribution` (as the host read gives it, `null` until the host's current machine has reported; UB-API), its CIS-aligned counts, score, failing rule keys and evaluation time from the rows its Configuration tab shows, and its vulnerability bucket counts from its summary row (FR-2.2, FR-2.6, ADR 0026). Each part has its own evaluated flag; a part not evaluated has no counts, never zeros. Open findings with no bucket yet are counted apart, and caveats, each a fixed code marked host or fleet, name each detected state in which the counts may be behind the evidence (an old or not yet evaluated report, unchecked package and advisory pairs, a lapsed control, unknown listener evidence, stale or never-imported advisory, tracker, KEV or EPSS data, a re-triage, re-evaluation or recount that has not reached the host, or one that failed), and mark a host whose distribution is unknown or outside the fleet profile (`distribution_not_in_profile`, ADR 0036 once-over default 1, decided by the owner 2026-12-07; UB-API) and each deviation of a host from its distribution's baseline, with one code when something the baseline needs is not known (FR-S.7; UB-DEVIATIONS). The states it does not detect (queued per-host re-triages, #355; backport data gaps) are listed in the contract. A tool treats a code it does not recognise as not accepted. (OP-COMPLIANCE, #348)
- Writes and credential changes are audited, with the service credential as actor; reads are not, but each credential records when and from where it was last used.
- The contract (schemas and examples) lives in `docs/api/operator/` and follows the agent API's conventions (DEC-08), except that unknown fields are rejected on writes. Writes have their own, lower per-credential rate limit (10 a minute; reads 120; at most 25 never-enrolled pending hosts per credential; all settings), and the failed-authentication lockout per address applies with its own counters.

### FR-S.7 Supported distributions and the op-works baseline (DEC-36)

Decided by the owner on 2026-12-07: "Full feature support for 26, vulns and cis, x86_64 and LTS. We can be opinionated as we will be building the hardened images in opworks." Design: [ADR 0036](decisions/0036-ubuntu-2604-lts.md); the owner took its sixteen decisions and approved every default on 2026-12-07, and amended decision 1 on 2026-12-08 ("i decided to allow enabling PRO, so we should support that in our agent"; Amendment 1: Ubuntu Pro allowed, ESM only). Built in the milestone "Ubuntu 26.04 LTS" (`UB-SPIKE` to `UB-ACCEPT`).

- **Full parity.** A Ubuntu 26.04 LTS host on x86_64 gets everything a Debian 13 host has: install, onboarding and signed self-update (FR-S.1, FR-S.5), inventory and liveness (FR-1.3, FR-1.4), configuration and package reports (FR-2.1, FR-2.3), CIS-aligned checks from a rule file of its own (FR-2.2), vulnerability matching and the triage buckets (FR-2.4, FR-2.6), the update and restart tasks (FR-3.1), and the operator API (FR-S.6).
- **Identified from os-release.** A host's distribution and release come from the `ID` and `VERSION_ID` its inventory already reports, matched exactly against the fleet profile's table. A host outside the profile (an interim release, another LTS) is shown as not in the fleet profile and not evaluated, never as having no findings. The installer refuses to install there and changes nothing. A host upgraded in place to such a release keeps reporting, with that caveat, but its agent refuses the update and restart tasks (owner decision 16 of DEC-36, 2026-12-07).
- **Keyed per ecosystem.** Advisories, chunk verdicts, triage data, kernel applicability, signed sources and CIS rules are keyed by distribution and release (`Debian:13`, `Ubuntu:26.04:LTS`), so a Ubuntu import never touches Debian data and the reverse.
- **Ubuntu's data.** Advisories come from Ubuntu's OSV records; Ubuntu's own triage (needed, deferred, ignored, needs-triage, released, not affected) is imported beside them as Debian's tracker is (DEC-22), and decides buckets, never a finding's state, severity or counts. A fix published only for Ubuntu Pro is never shown as Fix available on a host without evidence of Ubuntu Pro, or of the ESM service whose pocket carries it, nor ever for a fix from a non-ESM pocket: it is Needs attention, named as a Pro-only fix, and counted apart (owner decision 6, 2026-12-07; Amendment 1, 2026-12-08). Both Ubuntu feeds come from Canonical's `security-metadata.canonical.com`, so OSV and the triage come from one publisher (owner decision 8).
- **One fleet view.** Debian and Ubuntu hosts are one fleet with one triage view (owner decision 3, 2026-12-07; "I want a unified view regardless of the distro", the owner, 2026-12-07): every page and operator API answer that lists or counts hosts, findings or results covers both distributions and shows each host's distribution (the operator API's `distribution`, owner decision 9, 2026-12-07); the fleet list and the Compliance page filter by it, and the Risk page and Data sources give totals and data freshness per distribution. No page assumes Debian: reasons, notes, defaults and instructions name the host's own distribution, or both.
- **A stated baseline.** The images op-works builds follow a baseline written down in ADR 0036 (GA kernel; Ubuntu's archive suites plus named vendor repositories, whose packages are shown as "vendor, not tracked"; Ubuntu Pro optional, ESM only: when attached, both esm-infra and esm-apps enabled, and no Livepatch, which ships only as a snap; automatic security updates on; needrestart in list mode; no snaps; owner decisions 5 and 7 of 2026-12-07, and Amendment 1 of 2026-12-08, which replaced decision 1's "no Ubuntu Pro or Livepatch"). **Package sources on Debian too** (owner decision 10, 2026-12-07): a Debian host's apt sources are checked against Debian's own allow-list, its vendor packages are shown as "vendor, not tracked", and any other repository is a deviation; snaps stay a Ubuntu-only caveat. The agent reports read-only evidence for each assumption, and a host that deviates shows each deviation on its page and as a caveat in the operator API's compliance read. Evidence that cannot be read is shown as unknown, never as matching the baseline.

### Ubuntu 26.04 LTS acceptance criteria

- [ ] **AC-4.1** On a clean Ubuntu 26.04 LTS x86_64 VM built from the op-works image, one install command plus one dashboard approval leaves a running, enrolled agent; on Ubuntu 26.10 or 24.04 the installer refuses with the reason and changes nothing
- [ ] **AC-4.2** A Ubuntu host's package report matches `dpkg-query`; importing Ubuntu's advisory data for an installed version opens a finding and upgrading the package resolves it; a fix only for Ubuntu Pro is Needs attention, named, and never Fix available on a host without Pro evidence
- [ ] **AC-4.3** Each Ubuntu triage status lands in the bucket ADR 0036's table gives, and a running Ubuntu kernel's fix is shown as K1 or K2 with one work item per kernel, its module packages included (specs over fixtures from a real 26.04 host)
- [ ] **AC-4.4** The Ubuntu 26.04 CIS-aligned starter set imports and evaluates with pass, fail and not readable on a Ubuntu host, and is not applicable on Debian hosts, and the reverse; importing one distribution's file never disables the other's rules
- [ ] **AC-4.5** On a Ubuntu 26.04 VM with needrestart in Ubuntu's default mode, `apply_package_updates` upgrades packages and reboots nothing; neither the agent nor needrestart restarts a service (a service whose own package was not upgraded but which uses an upgraded library keeps its PID and is listed; packages' own maintainer scripts may restart their daemons, as on Debian); held-back and phased packages are reported; a signed agent update and a forced rollback work as on Debian
- [ ] **AC-4.6** A host that deviates from the baseline (Ubuntu Pro attached without both esm-infra and esm-apps enabled, snaps installed, a backports, proposed or non-allow-listed repository enabled, an HWE or unknown kernel, Livepatch active, automatic updates off, needrestart not in list mode) shows each deviation on its page and as an operator API caveat; a Pro host with both ESM services shows no Pro deviation; a Debian host with a package from an allow-listed vendor repository shows it as "vendor, not tracked", and one with any other repository shows the deviation; nothing is shown as matching the baseline without evidence

## 5. Phase 1 — Fleet inventory

Phase 1 is complete when an operator can install and enroll a VM with one command and one approval, see it appear in the dashboard within one heartbeat interval, watch it go stale and then offline when the agent stops, and trust that the inventory shown matches the VM.

### FR-1.1 Host record

Each host record stores at minimum:

- Display name and hostname
- Description and free-form notes, editable by the operator
- Tags, editable by the operator — for example `web`, `media`, `lab` — usable as dashboard filters
- Enrollment state: pending, active, revoked, or retired
- First seen and last seen timestamps
- Agent version and agent schema version
- Current liveness status, as defined in FR-1.4

Enrollment state transitions:

| From | To | Trigger |
|---|---|---|
| (none) | pending | Operator pre-registers the host, or the agent collects the credential for an approved onboarding request (then immediately active, in the same transaction) |
| pending | active | Agent redeems the enrollment token, or collects the credential for an approved onboarding request |
| active | revoked | Operator revokes the credential |
| revoked | pending | Operator issues a new enrollment token, or approves an onboarding request as a re-enrollment of this host |
| active | pending | Operator issues a new enrollment token, or approves an onboarding request as a re-enrollment; the old credential keeps working until the new credential is issued |
| any | retired | Operator retires the host; retiring also revokes the credential |

A new enrollment token, or an onboarding approval as a re-enrollment, for an active or revoked host (the two rows above), or for a pending host that has enrolled before, needs the second factor (FR-S.1, #344).

From a re-enrollment until the new machine's own reports have been evaluated, the host is not evaluated for CIS-aligned rules or vulnerabilities, on every page and in the operator API: its stored reports are the previous machine's. Its findings are kept, and the next evaluation resolves those that no longer apply (#430). The re-enrollment adds nothing to the history of its check results; afterwards only a check whose result differs from the previous machine's last one gets an entry, which says so.

Retired is terminal in Phase 1. Liveness applies to active hosts only; pending, revoked, and retired hosts show their enrollment state instead of a liveness status. Fleet counts cover active hosts by liveness status and show pending and revoked counts separately.

Retiring a host keeps its history and audit trail but removes it from the active fleet counts. Deleting a host outright is not offered in Phase 1.

**Likely terminated** (owner decision 2026-12-04, #343). A terminated VM's agent just stops reporting, so its host stays offline until an operator retires it. As a safety net, an active, offline host whose last heartbeat is older than a setting (FR-1.4) is flagged **Likely terminated** on the fleet list, the host page, and in the fleet counts. The flag is a note on an offline host: it is not an enrollment state or a liveness status, and the host stays offline. It says plainly that it is a guess from silence, since a powered-off VM looks the same. A heartbeat clears it at once. A re-enrolled host shows as awaiting first contact until its first heartbeat on the new credential, so it is never flagged in that time (review of #345). When half or more of the active hosts are flagged at once, the fleet list, its filter, and the bulk retire's confirmation page warn that this usually means the server or the network could not be reached, not that the VMs were deleted; the warning holds nothing back (owner decision 2026-12-04). An operator may retire flagged hosts in bulk (FR-1.5): each one exactly as a single retire, with one audit entry per host and its credential revoked. Nothing is ever retired automatically, and retired stays terminal. The main fix is op-works retiring the VMs it deletes through the operator API (#279, ADR 0033).

### FR-1.2 Agent heartbeat

- The agent sends a heartbeat at a configurable interval, defaulting to 60 seconds, and sends the first heartbeat immediately on start.
- A heartbeat contains the host identity, agent version, agent uptime, and the agent's current time. Since #251 it may also carry the agent process: its start, systemd's restart count, and how the process before it stopped.
- Heartbeats are cheap: they update `last_seen_at` and liveness only. Full inventory travels in the separate report in FR-1.3. Heartbeats do not write audit entries.
- The heartbeat response carries the server time and an extensible envelope for server-to-agent signals: `directives`, an object keyed by directive name in which every directive is optional and agents ignore names they do not know, so new directives never break older agents. In Phase 1 it carries the agent-update directive (FR-S.5) and the heartbeat and report intervals the server wants, which the agent adopts so fleet-wide load can be adjusted without an agent release. (decided, DEC-08, DEC-18, DEC-19, DEC-20)
  - A change to the intervals, or to the task poll hint, reaches agents within 10 seconds: each server process keeps these values for at most 10 seconds, and the process that saves a change uses it at once. (proposed, #189)
- On failure, the agent retries with exponential backoff and full jitter (a random wait anywhere up to the current backoff, so a fleet that failed together comes back spread out), caps the backoff, and keeps running. When the server rate-limits (`429 rate_limited` with `Retry-After`), the agent waits at least that long, up to 15 minutes, in every loop; a `429` with another code or none (for example from a proxy, load balancer, or CDN in front of the server) is an ordinary transient failure (#223). When it sheds report load (`503 overloaded` with `Retry-After`, #200), the agent's report loops wait at least that long, up to 15 minutes; heartbeats, task calls, and update results treat every `503` as transient (review of #208). A server outage must never crash or exit the agent. The agent does not queue or replay missed heartbeats or reports; it sends current state once the server is reachable again.

### FR-1.3 Inventory report

- The agent sends a full inventory report on startup, on a configurable interval defaulting to 15 minutes, and when a stable field changes (see below). On a restart (an inventory report was accepted before), each startup report waits a random startup splay first, so a fleet restarted together does not report together: up to 1 minute for inventory and up to 10 minutes for the configuration and package reports (FR-2.1, FR-2.3), each at most its interval. A newly enrolled host's first start, the heartbeat, and reports answering an operator's request are never delayed (#200).
- Required fields: hostname, operating system name and version, kernel version, architecture, central processing unit (CPU) model and core count, total and available memory, disk size and free space per mount, primary network addresses, uptime, agent version, and a boot identifier so the server can detect reboots. The report also carries the machine identifier where readable.
- Fields are classed as **stable** (hostname, OS, kernel, architecture, CPU, total memory, disk size and mount list, network addresses, boot identifier, machine identifier, agent version) or **volatile** (available memory, free disk space, uptime). Only stable-field changes trigger an extra report and create a new snapshot. Volatile values update the host's current state on every report. (decided, DEC-07)
- Collection must degrade gracefully: if one field cannot be read on a given VM, the report still sends, with that field null and a collection warning attached.
- The server stores the latest inventory as the host's current state and keeps dated inventory snapshots so an operator can see what changed and when.
- Idempotency has two layers: a retried report (same report identifier) is discarded as a duplicate, and a new report whose stable fields are unchanged does not create a new snapshot.

### FR-1.4 Liveness

- Status is derived on the server from `last_seen_at`, never reported by the agent.
- Default thresholds, configurable by the operator: **online** if the last heartbeat is under 3 minutes old, **stale** if it is 3–15 minutes old, **offline** if older than 15 minutes.
- A recurring server job evaluates liveness at least every 60 seconds. Other jobs cannot delay it: it runs on a queue with a worker of its own. (proposed, ADR 0025, S-7)
- The dashboard updates a host's status without a manual page reload, within 30 seconds of the transition being recorded. (proposed)
- Every status change is recorded in a host status history table (not the audit log) so an operator can see when a host went offline and returned.
- **Likely terminated after N days offline** (owner decision 2026-12-04, #343): an operator setting, 7 days by default, from 1 to 365, or 0 to turn the flag off (FR-1.1). It is read when a page is shown, so a change applies at once. The fleet list's filter and count read each host's summary, never every host's heartbeat row ([ADR 0026](decisions/0026-dashboard-summaries-and-keyset-pages.md)).

### FR-1.5 Dashboard — Phase 1

- **Fleet list:** every active host with name, hostname, tags, distribution, agent version, liveness status, and last seen. Sortable, searchable by name and hostname, and filterable by tag, status, and distribution. The distribution is the fleet profile's name ("Debian 13", "Ubuntu 26.04 LTS", a Pro host under its release), "<release>: not in the fleet profile" outside it, or "Not reported" (UB-DASH #392, ADR 0036 decision 3, owner 2026-12-07; it replaced the operating system column). Fleet counts by status appear at the top, with a note counting the offline hosts that are likely terminated (FR-1.1, #343). A "Likely terminated" filter lists those hosts. A fleet larger than 100 hosts is shown in pages of 100, with Previous and Next keeping the sort and filters (#193, scope change: owner approval needed).
- **Host detail:** full current inventory, inventory history with field-level change highlighting, enrollment and credential state, status history, and the host's audit entries.
- **Operator actions:** approve or reject onboarding requests (with the host's name, tags, description, and notes), pre-register a host for an unattended install, edit name, description, notes and tags, revoke a credential, issue a new enrollment token, and retire a host. From the "Likely terminated" filter, retire several selected hosts in one action (#343): at most one page (100) a request, after a confirmation page that shows their count and names and asks for the count to be typed. A host that sent a heartbeat in the meantime is left as it was.
- **Agent install and updates:** the install commands for the current release, the target agent version and rollout progress, and each host's update history (FR-S.5).

### FR-1.6 Agent packaging and operation

- The agent ships as a single signed, static Rust binary that installs itself (FR-S.5): the systemd unit and an example config are built in, and versions are installed side by side so a previous version is always available for rollback.
- Configuration covers server URL, credential, heartbeat and inventory intervals, log level, and an optional path to an additional certificate authority bundle for servers using a private certificate authority. There is no option to disable certificate verification. No recompilation is needed to change any of these.
- The agent keeps persistent state (for example the last boot identifier and, in Phase 3, task records) in a dedicated state directory owned by its service account. Losing the directory must not break enrollment.
- The agent runs as a systemd service under the privilege model chosen in DEC-03. The unit file applies systemd sandboxing appropriate to that model.
- The agent logs to the systemd journal with structured, timestamped lines, and logs each report's outcome without logging the credential.
- The agent must run for days without leaking memory, file handles, or disk.
- The unit also bounds the agent's memory and tasks (#182: `MemoryMax=128M`, no swap, `TasksMax=64`; the heaviest path, a refresh on a host with 20,000 packages, peaks at about 81 MiB, and the agent runs one package listing at a time), so a leak or a runaway loop in a release is stopped in the agent's own cgroup and handled as a crash (restart, rollback, recovery mode), not at the cost of the VM's workload. (proposed figures)

### Phase 1 acceptance criteria

- [ ] **AC-1.1** Enrolling a new VM makes it appear in the dashboard within one heartbeat interval
- [ ] **AC-1.2** Stopping the agent moves the host through stale to offline at the configured thresholds; restarting it returns the host to online
- [ ] **AC-1.3** Inventory on the host detail page matches `hostnamectl`, memory, and disk figures read manually on the VM
- [ ] **AC-1.4** Re-sending an identical inventory report creates no duplicate snapshot
- [ ] **AC-1.5** A revoked credential receives authentication errors and cannot report, even with correct payloads
- [ ] **AC-1.6** One host's credential cannot read or modify another host's record
- [ ] **AC-1.7** Automated tests cover enrollment, heartbeat, inventory validation, liveness transitions, and credential revocation
- [ ] **AC-1.8** On a clean Debian 13 VM, one install command plus one dashboard approval leaves a running, enrolled agent; a rejected or expired request leaves no host record
- [ ] **AC-1.9** A rollout updates a canary VM to a newly signed release; a tampered, unsigned, or older release is refused by the agent and reported
- [ ] **AC-1.10** A release that cannot complete a heartbeat (for example one that exits at start) is rolled back automatically to the previous version, the rollback is reported in the dashboard, and the rollout halts

## 6. Phase 2 — Config, CIS, package, and vulnerability reporting

Phase 2 adds two fact feeds from the same agent and two evaluations that run entirely on the server. Agents never judge their own compliance or vulnerability state.

Phase 2 starts only after Phase 1 is accepted.

### FR-2.1 Configuration reporting

- On a configurable interval, defaulting to 6 hours, and on operator request via the dashboard, the agent collects a defined set of configuration facts and sends them as structured key–value data with a schema version.
- On-demand collection works without a general task system: the dashboard sets a "report requested" flag on the host, the agent sees it in the next heartbeat response, and collects and reports once. Phase 3's re-collect task reuses this mechanism. (decided, DEC-13)
- The initial fact set must cover, where the VM exposes them: secure shell (SSH) server settings, password and login policy values, firewall enabled state, automatic updates enabled state, file permissions on a defined list of sensitive files, running and enabled services, and local user accounts with login shells.
- The fact set is defined by a versioned manifest the server publishes, so adding a fact is a server-side change plus agent support for reading it — not a new ad hoc payload per check.
- Facts the agent cannot read are reported as unreadable with a reason, never silently omitted and never guessed.
- A fact may be for one distribution only. The agent does not read it on another one, and the dashboard leaves it out there by default, saying how many it leaves out (owner, 2026-12-08, UB-AGENT-EVIDENCE).
- The server stores each config report as a dated snapshot, creates a new snapshot only when facts change, and can diff two snapshots for one host.

### FR-2.2 CIS benchmark evaluation — server side

- The server evaluates config snapshots against Center for Internet Security (CIS) benchmark rules expressed as data — rule identifier, CIS reference, title, severity, applicability (which distributions and versions the rule applies to), the fact it inspects, the expected value or condition, and remediation guidance text. Conditions use a small declarative format with no code evaluation. (DEC-12)
- Rules ship as a starter set for the Linux distributions actually used in the fleet, imported from a file the operator controls. The agent must not need an update when a rule changes. The content of the starter set must respect CIS licensing; see DEC-10.
- Each evaluation produces one result per rule per host: pass, fail, not applicable, or not readable, with the observed value that produced the result.
- Rules are versioned. Editing a rule creates a new version, and each result records the rule version that produced it, so history is never rewritten.
- The dashboard shows per-host and per-rule results, a compliance summary per host (passed / failed / not evaluated), and result history so an operator can see a failure appear and clear.
- Editing, disabling, or adding a rule re-evaluates each host's latest config snapshot without contacting agents. Fleet-wide re-evaluation is split into batches that several background workers share, and the rule's page shows its progress until it is done, or that it stopped, with a way to start it again (#197). A run whose worker is killed is resumed from where it was, and stops with a reason if it keeps being killed with no progress (#278).
- Before an edit or a new rule is saved, the server can show which hosts would change result under it (a dry run that writes nothing), so an operator sees the effect first.

### FR-2.3 Package reporting

- On the same reporting cadence as FR-2.1, the agent reports every installed package as structured data: package name, installed version (including any epoch), architecture, the package manager it came from, and the name of the source package where the package manager records one.
- Support the package managers present in the fleet; detect the manager rather than assuming one. A VM whose manager is unsupported reports that state explicitly, and so does one whose package database exists but cannot be listed (unreadable): neither is shown as having no packages, and an unreadable report does not discard the last known set. A package that is not installed in full (an interrupted installation) is reported as skipped, not as installed.
- The server stores the latest package set per host plus dated snapshots (new snapshot only on change), and can diff package sets to show installs, removals, and version changes; a package that was installed and is reported as skipped is shown as skipped or incomplete, never as removed.

### FR-2.4 Vulnerability matching — server side

- The server matches stored package sets against vulnerability data imported by the operator or fetched from a configured advisory source: advisory identifier, affected package, affected version range, fixed version where known, severity, and a link to the advisory. Advisories are scoped to a distribution release, and matching uses the host's distribution and release from its inventory and the source package name where the feed uses it. A package built by a signed-template source package (Debian's `linux-signed-amd64` kernel images, `shim-signed`) is also matched as the source package the advisories name, with that source's version, from a table in the repository (#270); it is still matched under its own source at its own version, so the mapping only adds findings. A binary built by the kernel's own source with a version of its own before the kernel's (`bpftool`, Debian's `usbip`) is compared at the kernel's version instead (#465). A backport (a version with the release's `~bpo` marker, `7.0.9-1~bpo13+1` from trixie-backports) is also matched against the advisories of the release it is built from (`Debian:14`), at its own version, and still against its own release's, once that data is complete. Its findings resolve only on that release's evidence; a fix only that release records is shown but is not a fix for the host's release; and the release's own triage neither shows beside it nor clears it (#274, owner decision 2026-11-23, and its rules approved the same day; ADR 0011). After forky's release, trixie-backports-sloppy builds carry the same marker; Debian allows no trixie-backports build above forky's version of the source, so a backport above it (or of a source whose forky version is not known) is also matched against `Debian:15` once its data is complete, in the same union (owner decision of 2026-11-23 on PR #309); a release that stops coming keeps its last data rather than resolving findings; Data sources shows those releases' freshness, and says when full imports arrive without them (#304). (DEC-11)
- Matching produces one finding per host, package, and advisory, with state: open, resolved (package updated or removed), or reopened.
- When a new package snapshot arrives or vulnerability data is refreshed, matching re-runs automatically in a background job. Agents are not involved. After an import, only the hosts it affects are re-matched, in batches that several background workers share, and the data sources page shows the progress, or that it stopped, with a way to start it again (#197). A run whose worker is killed is resumed from where it was, and stops with a reason if it keeps being killed with no progress (#278). That holds while it is being prepared too: preparation records how far it got, so a resume or a retry carries on from there, and each step forward counts as progress (#295).
- The dashboard shows findings per host and per package, filterable by severity, with fleet-wide counts of open findings by severity (on the Risk page, each linking to the fleet list's hosts with open findings of that severity, since the owner's decision of 2026-12-03, #335). A host's findings are grouped by package, worst first, one row per package with how many advisories affect it, the worst severity, and how many of its findings have a fix available for the host's release; the advisories are collapsed under the row (owner request). Whether an open finding has a fix is stored on the finding and counted per host (VT-FIXABLE, #256; folds in #252); the fleet list and the Risk page show and filter by the triage buckets and work items instead since VT-SCORES (#262, FR-2.6); the Compliance page did too until the owner's decision of 2026-12-03 made it CIS-aligned checks only, and the fleet list's Vulnerabilities filter now has each bucket and each severity (#335). On the host tab, the triage buckets (FR-2.6) replace its "Fix available" and "No fix available" filter (VT-HOST-TAB, #260), and its `?fix=available` filter is removed (#301); an old link opens the tab with it ignored.
- Matching must handle version comparison using the package manager's own version rules. String comparison of versions is not acceptable.
- Where the distribution publishes its own triage of a CVE for a release (for Debian, the Security Tracker's status, urgency, and no-DSA or postponed notes), the server imports it beside the advisory data and the dashboard shows it next to each finding, saying when it is not available. It never changes a finding's state, its normalised severity, or any count. (DEC-22)
- **Ubuntu (DEC-36).** Ubuntu 26.04 LTS hosts are matched against Ubuntu's OSV data for `Ubuntu:26.04:LTS` with the same dpkg version order, and Ubuntu's own triage is imported beside it in DEC-22's role. Ubuntu's signed kernel images (source `linux-signed`) are matched as `linux`. Ubuntu has no backports matching: a backport cannot be told from the release's own packages, so the baseline keeps the backports suite off and a host that enables it shows the deviation. A fix published only for Ubuntu Pro is Needs attention on a host without Ubuntu Pro evidence, and counts as the host's fix only on a host with the ESM service whose pocket carries it (Amendment 1, 2026-12-08; [ADR 0036](decisions/0036-ubuntu-2604-lts.md), FR-S.7). That evidence is the host's own latest config report, less than three days old, with no expired contract and no expiry date it could not read (owner, 2026-12-22); when it changes, the host is matched on its other profile and its findings follow (UB-PRO, #389). An advisory's CVE ids, which join KEV, EPSS, the distribution's triage and decisions, are its id and every alias with a distribution prefix (`DEBIAN-`, `UBUNTU-`) removed, so a USN, which names its CVEs as `UBUNTU-CVE-…` ids, joins them as a DSA does (one rule in Ruby and SQL, [UB-CVE-IDS](backlog/specs/ub-cve-ids.md)).

### FR-2.5 Dashboard — Phase 2 additions

- Host detail gains three views: configuration (latest facts, CIS results, snapshot diff), packages (current set, snapshot diff), and vulnerabilities (open and resolved findings).
- A fleet compliance view lists every host with its CIS pass rate and open CIS failures by severity, in pages of 100 with Previous and Next (#193). It shows CIS-aligned checks only (owner decision 2026-12-03, #335): open vulnerability findings by severity and by triage bucket are on the Risk page and the fleet list (FR-2.6).
- Rules are managed in the dashboard: list and filter, view versions, add one rule from a form and edit a rule, each with a preview of the hosts that would change result before saving, enable and disable, and import a file with a preview of what would change. Rules with several conditions are added by importing a file.
- Advisory data is managed in the dashboard: sources per distribution (OSV and each distribution's triage source, with their freshness shown per distribution, DEC-36), last import, an upload, and a manual feed refresh that is limited to one every 5 minutes.

### FR-2.6 Vulnerability triage and risk exposure

Approved by the owner on 2026-11-19 ([VT-EPIC](backlog/specs/vt-epic.md), [ADR 0032](decisions/0032-vulnerability-triage-buckets.md), PR #265); built in slices #256 to #263. Built after Phase 2 acceptance (milestone "Vulnerability triage", gated by P2-ACCEPT) and does not gate Phase 3.

- Every open finding is in exactly one triage bucket (fix available, needs attention, low risk, ignorable), decided by published rules over stored data, with a reason the operator can read. The bucket never changes a finding's state, its normalised severity, or the open counts, and the bucket counts add up to the open count. A kernel fix is shown as its own work (install the new kernel package, or reboot into the installed one). Stale data is still used, and missing or stale data never puts a finding in a less cautious bucket or lowers a score.
- The server imports exploitation signals (CISA's Known Exploited Vulnerabilities catalog and FIRST's EPSS scores) on a schedule, with the same safeguards as the advisory feeds, and the agent reports what is needed to judge applicability: listening services and a pending reboot, and, where the VM enables it, which libraries are in use. Agents need no internet access and gain no new privilege in their main service.
- Operators can record that a compensating control is in place or accept a risk for a finding, with a reason and an expiry; every decision is audited, never removes a finding from the open count, and is suspended when the evidence gets worse. Accepting a risk never lowers a finding's bucket, points, or tier.
- The dashboard shows per-host exposure (a tier, then a published points table), work remaining and progress in work items (package upgrades, a new kernel, a reboot; progress counts only actions the host's reports show), and a fleet risk page with a burn-down, the most exposed hosts and the most work, quick wins, and the decisions due, with a fleet-wide, paged list of them (host, advisory, why it is due, a link to decide; #329, owner decision 2026-12-03). No badge or streak implies a host is safe, and fleet views read precomputed summaries, as NFR-3 requires.

### Phase 2 acceptance criteria

- [ ] **AC-2.1** A config snapshot taken before and after an SSH setting change shows the changed value in the diff and flips the related CIS rule between pass and fail
- [ ] **AC-2.2** Editing a CIS rule's expected value and re-evaluating changes results for each host's latest snapshot with no agent contact
- [ ] **AC-2.3** A package report matches the VM's own package manager listing, with no missing or invented packages
- [ ] **AC-2.4** Importing an advisory for an installed package version creates an open finding; updating that package on the VM and re-reporting resolves it
- [ ] **AC-2.5** Unreadable facts appear as not readable with a reason in both the snapshot and the affected CIS results
- [ ] **AC-2.6** Automated tests cover config validation, CIS rule evaluation (pass, fail, not applicable), package version comparison, and vulnerability matching and resolution

## 7. Phase 3 — Remote tasks from an allowlist

Phase 3 lets an operator ask agents to perform maintenance. It is the highest-risk phase: a compromised server or a careless implementation becomes remote code execution across the fleet. The controls in this section are requirements, not suggestions.

Phase 3 starts only after Phase 2 is accepted, and the task catalog starts small — patch updates and service restart are the expected first entries.

### FR-3.1 Allowlisted task catalog — no arbitrary shell

- Tasks are chosen from a fixed catalog defined in agent code and mirrored on the server. Each catalog entry has a stable task type identifier, a plain-language name, a description of exactly what it runs, and a fixed parameter schema. The server's mirror and the agent's catalog are checked against one shared catalog definition file in tests, so they cannot drift.
- **The server can never send a command line, shell string, script, or executable name to an agent.** It sends only a task type identifier plus parameters that validate against that type's schema.
- The agent maps the task type to its own pre-defined implementation. If the type is unknown, or any parameter fails validation, the agent refuses the task and reports the refusal.
- Adding a new task type requires a new agent release and a matching server catalog entry. It is never a dashboard-only change.
- The agent reports the task types and catalog version it supports, and the server offers only supported types for each host.
- Initial catalog, at minimum: apply operating system package updates, restart a named service, and re-collect inventory, config, and package reports on demand.
- The service name for restart validates against a server-configured allowlist **and** an allowlist in the agent's own local configuration; the agent refuses a restart unless both permit it. The agent's own units, every SSH unit (`ssh`, `sshd`, `sshd-*`), systemd's own units, networking, and D-Bus are always refused, even if listed, and so is any other name (an alias) for one of them, which the agent checks; restarting them is a job for the console (DEC-15, owner 2026-11-08).

### FR-3.2 Task lifecycle

- An operator creates a task for one host, or for many hosts at once by tag or explicit selection. Bulk creation creates one independent task record per host so each can succeed or fail on its own.
- Task states: queued, claimed, running, succeeded, failed, timed out, cancelled, refused, expired.
  - A task that cannot start because another is running stays claimed or queued; there is no separate "blocked" state. An interrupted task ends as failed with the reason `interrupted`.
- Every task has an expiry time (default 24 hours, configurable per task type). A task still queued at expiry becomes expired and is never delivered, so a host that returns after a long outage does not suddenly run stale instructions.
- A claim is a lease. If a claimed task shows no progress before the lease runs out, the server returns it to queued (if the agent never started it) or marks it failed with reason `lease_expired` (if the agent reported that it started).
- Agents receive tasks only by polling the server, on the heartbeat path or a dedicated poll at a configurable interval. The server does not connect to agents.
  - The dedicated poll runs every 5 minutes by default. The heartbeat tells the agent when a task is waiting, and the agent polls at once, so a task normally starts within one heartbeat of being created; the poll interval only bounds how late a task starts when that signal is missed. (#190)
- Claiming is atomic: if an agent restarts and polls again, it must never run the same task twice. Each task carries a unique identifier the agent records before execution, and a task already recorded as started is reported, not re-run.
- The agent reports progress where a task type supports it, and always reports a final result: exit status mapped to succeeded or failed, start and finish times, and captured output truncated to a server-defined limit with truncation clearly marked.
- The server sets a per-task timeout by task type. A task exceeding it is marked timed out, and the agent terminates its own over-running task and reports that it did so.
- An operator can cancel a queued or claimed task. A running task is cancelled only if its type supports safe interruption; otherwise the task runs to completion, anything further in the same batch is not started, and the dashboard says so plainly. (decided, DEC-14)

### FR-3.3 Execution safety on the agent

- Each task type declares the privilege it needs. The agent runs tasks with the minimum privilege that works, and the delivery note for Phase 3 must state, per task type, what privilege it uses and why.
- Tasks run with a clean, fixed environment — no operator-supplied environment variables — and a fixed working directory. Non-interactive behaviour is set by the agent, not the server.
- Concurrent task execution on one host is limited to one task at a time by default. A second claimed task waits, never runs in parallel without the operator knowing.
- If the agent is shutting down mid-task, it reports the interruption on its next start rather than leaving the task silently in running state.
- Task output is treated as untrusted text: it is truncated, stored, and rendered escaped. Tasks never receive secrets in their environment or arguments, so there are none to leak into output.

### FR-3.4 Dashboard and audit — Phase 3

- Create-task flow: choose task type, see exactly what it will do in plain language, set validated parameters, choose target hosts, confirm.
- Creating or cancelling a task, and changing task allowlists, requires a recent second factor (a TOTP code enrolled in the application, independent of Google, because Google sign-in cannot be forced to re-authenticate). The check is enforced on the server for every relevant endpoint, and a hijacked operator session is otherwise one click from fleet-wide execution. (decided, DEC-06, DEC-14) The same step-up guards a new enrollment token for a host that has enrolled, and approving an onboarding request as its re-enrollment (FR-S.1, owner 2026-12-04, #344).
- Task list and task detail: state, target host, parameters, timeline, output, and result, filterable by host, type, and state.
- Every task creation, claim, cancellation, expiry, and result is written to the audit log with the operator who created it.
- Fleet-wide task actions show per-host progress counts — for example, 6 succeeded, 1 running, 1 failed — not just a single aggregate state.

### Phase 3 acceptance criteria

- [ ] **AC-3.1** Sending a task with an unknown type, or with a parameter outside its schema, results in a refused task and no execution on the VM — verified by attempting it against the API directly, not only through the dashboard
- [ ] **AC-3.2** No API path exists by which a caller can supply a shell string or command name; a code review note in the delivery confirms the check was performed
- [ ] **AC-3.3** Killing and restarting the agent mid-poll and mid-task never causes the same task to run twice
- [ ] **AC-3.4** Applying package updates on a test VM updates the packages, reports success with output, and the following package report reflects the new versions
- [ ] **AC-3.5** A task that exceeds its timeout is terminated on the VM and marked timed out on the server
- [ ] **AC-3.6** Cancelling a queued task means the agent never runs it
- [ ] **AC-3.7** Automated tests cover catalog validation, atomic claiming, idempotent execution, timeout, cancellation, and result reporting
- [ ] **AC-3.8** A task left queued past its expiry is never delivered to a returning agent
- [ ] **AC-3.9** The agent refuses to restart a service that is on the server allowlist but absent from its own local allowlist

## 8. Non-functional requirements

### NFR-1 Security

- All agent–server traffic uses HTTPS; the agent verifies the server certificate against the distribution's system store (`ca-certificates`, on Debian and Ubuntu), the certificate authorities compiled into its signed build (Cloudflare's Origin CA roots, ADR 0024), and an optional `ca_file`, and does not offer a mode that disables verification.
- Dashboard sessions use secure, HTTP-only cookies. The OAuth flow validates `state` and the ID token, and only verified email addresses on the allowlist can sign in. The dashboard sends a restrictive Content Security Policy.
- All agent input is treated as untrusted and validated before storage or display. Inventory and output text rendered in the dashboard is escaped, so a compromised VM cannot inject markup into an operator's browser.
- Secrets — agent credentials, enrollment tokens, onboarding device codes, operator credentials, advisory source keys — never appear in logs or error messages. Agent credentials and enrollment tokens are shown to the operator at most once; onboarding shows no secret to any person.
- The release signing key is never stored on the server or a VM. The unauthenticated onboarding endpoint is rate-limited, capped in open requests, and creates no host until an operator approves.

### NFR-2 Reliability and data safety

- The server database is backed up by a documented, restorable procedure before Phase 1 is considered done. The procedure also covers the Rails master key and any private certificate authority material, without which a restored database is unusable. The restore is tested.
- Snapshots and host status history are retained for at least 90 days by default (DEC-07); audit entries follow FR-S.3 and are not pruned by default. Pruning is a configurable job. The history tables are partitioned by time and pruned by dropping whole partitions past the window, so rows are kept for the window plus up to one partition (a day for report ids, a week for the rest), and pruning costs about the same whatever the fleet size ([ADR 0027](decisions/0027-time-partitioned-history.md), #195). Resolved vulnerability findings are pruned after the window, except findings of removed packages (resolution `removed`), which are kept for `vulnerabilities.removed_retention_days` after they were resolved (unset by default, and then the retention window, as before), and findings an operator decision names (host and advisory), which are kept while the decision is active and, once it ended, for the same period counted from the later of their resolution and the decision's end (#320, owner decisions 2026-12-02).
- A failed background job retries with backoff and surfaces persistent failures somewhere an operator will see them, rather than failing silently.

### NFR-3 Performance and scale

- The system stays responsive with 50 hosts reporting on the default intervals: dashboard fleet list loads in under 2 seconds on the homelab server, and heartbeat handling stays under 200 ms at the 95th percentile and does not degrade as snapshots accumulate. (proposed figure)
- The fleet list and the compliance page cost about the same whatever the fleet size: they read precomputed per-host summaries in pages, never every host's results and findings on a view ([ADR 0026](decisions/0026-dashboard-summaries-and-keyset-pages.md), #193). Acceptance stays at 50 hosts (ADR 0019); `bin/benchmark` measures larger fleets.
- Snapshot growth is bounded by retention settings, not by manual database cleanup.
- Package storage and vulnerability matching grow with the distinct package chunks a fleet has, not with hosts times packages: each distinct package set is stored once, in content-addressed chunks, and each chunk is matched once; a host keeps only a reference to its set and its findings' lifecycle ([ADR 0028](decisions/0028-content-addressed-package-sets.md), #196).

### NFR-4 Observability and operability

- Server and agent both emit structured logs with timestamps, host identity where relevant, and request or report identifiers that let one report be traced end to end.
- The server sends its errors to an error tracker (Sentry, ADR 0035) when `SENTRY_DSN` is set: unhandled request and job errors and errors it handles itself, without personal data or exception messages, at most 10 of one kind an hour and 30 a day per process. Off without the setting (development, test, CI).
- A simple health endpoint on the server reports application, database, release-file, backup, background job, and history partition status for monitoring, each check as ok, warning (shown, still healthy), or failing (#195).
- Installation is documented well enough that the owner can set up the server and enroll a new VM from the documentation alone: server setup, agent install, enrollment, remote and manual upgrade, rollback, and uninstall. A newcomer can install an agent by following the dashboard's install page without other documentation.
- Continuous integration runs server and agent tests and linting on every pull request, and builds release agent binaries for the fleet's architectures.

### NFR-5 Maintainability

- The agent API is covered by contract-style tests shared in spirit across phases: a payload accepted in Phase 1 stays readable after Phase 2 and 3 changes, or its schema version increments with a migration path. Example payloads and JSON Schemas live in one place that both the server and agent tests consume.
- Agent and server versions are independent. The server accepts reports from the previous agent release, or returns the minimum-version error from FR-S.2 that the agent logs plainly.
- The update channel is part of the contract: every released agent must be able to update to any later release, so its directive, manifest format, and signature scheme change only through a new schema version with a migration path.
- **Not before the end of Phase 3** (owner, 2026-11-08): backward compatibility with earlier agents and payloads is not required while Phases 1 to 3 are built. Schemas, payloads, and the update channel may change without a new schema version or migration path, and no phase's acceptance runs an earlier agent release or checks earlier fixtures. The three bullets above apply from the first release after Phase 3 is accepted.

## 9. Build order and definition of done

0. Phase 0 — repository scaffolding, continuous integration, and the API contract workspace (the decisions are already recorded as ADRs).
1. Shared foundations (section 4) and Phase 1 — install and onboarding, heartbeat, inventory, liveness, dashboard, signed updates with rollback.
2. Phase 2 — config facts, CIS evaluation, package reporting, vulnerability matching.
3. Phase 3 — task catalog, lifecycle, dashboard, with the safety checks in FR-3.1 and FR-3.3 verified last and most carefully.

A phase is done only when all of these hold:

- Every acceptance criterion for the phase passes, and the delivery note maps each criterion to the test or manual check that proved it
- Automated tests for the phase pass in a clean run, and no earlier phase's tests were broken
- Database migrations run forward cleanly from the previous phase's state
- Documentation is updated: setup, configuration, and any new operator workflow
- No out-of-scope feature was added, and any recommended default taken instead of a decision is named in the delivery note

## 10. Decisions and traceability

- DEC-33 (operator API for provisioning tools, [ADR 0033](decisions/0033-operator-api.md)) was accepted by the owner on 2026-12-04. It is built by OP-CREDS, OP-HOSTS, and OP-COMPLIANCE, one after another, after #343, with no Phase 2 gate.
- DEC-36 (Ubuntu 26.04 LTS in the fleet profile, [ADR 0036](decisions/0036-ubuntu-2604-lts.md)) was decided by the owner on 2026-12-07 and amends DEC-01; the owner took its sixteen decisions the same day and approved its 11 defaults and the plan once-over's. On 2026-12-08 the owner amended its decision 1 and baseline B4 (Amendment 1: Ubuntu Pro allowed, ESM only, with esm-infra and esm-apps both enabled and no Livepatch). It is built by the 24 issues of the milestone "Ubuntu 26.04 LTS", `UB-SPIKE` to `UB-ACCEPT`, with no gate (nine added by the plan once-over of 2026-12-07 and the reviews of #394 and #395).
- All twenty decisions (`DEC-01` to `DEC-20`) are recorded as ADRs; see the index in [`docs/decisions/README.md`](decisions/README.md). To change one, add an ADR that supersedes it.
- Every `FR-*`, `NFR-*`, and `AC-*` ID in this document is covered by at least one issue in [`docs/backlog/issues.yml`](backlog/issues.yml), and every `DEC-*` has an ADR. `ruby docs/backlog/import.rb check` verifies both.
