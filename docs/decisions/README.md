# Architecture decision records

One file per decision, numbered in the order decided. Copy `0000-template.md` to add one. An accepted ADR is not edited to reverse it; add a new ADR that supersedes it.

ADRs before [0038](0038-fleet-security.md) use the project's old names: "Fleet CMDB" or "fleet-cmdb" is Fleet Security, and `cmdb/` is `server/`.

| ADR | Decision | Issue |
|---|---|---|
| [0001](0001-fleet-profile.md) | Fleet profile: Debian 13, x86_64 (amended by 0036: Ubuntu 26.04 LTS too) | DEC-01 |
| [0002](0002-server-stack.md) | Server stack baseline | DEC-02 |
| [0003](0003-agent-privilege.md) | Agent runs as root under a hardened unit | DEC-03 |
| [0004](0004-enrollment.md) | Single-use enrollment token (amended by 0017: now pre-registration) | DEC-04 |
| [0005](0005-hosting-tls-deployment.md) | Docker Compose; Cloudflare tunnel for the dashboard; private agent API (deployment superseded by 0023, the agent certificate by 0024) | DEC-05 |
| [0006](0006-operator-authentication.md) | Google OAuth allowlist; app-level second factor for tasks | DEC-06 |
| [0007](0007-snapshots-and-retention.md) | Snapshot semantics and retention | DEC-07 |
| [0008](0008-api-conventions.md) | Agent API conventions (amended by 0020: named directives) | DEC-08 |
| [0009](0009-repository.md) | Public repository, MIT license, hygiene | DEC-09 |
| [0010](0010-cis-rules.md) | CIS rules: own wording, "CIS-aligned" | DEC-10 |
| [0011](0011-vulnerability-data.md) | OSV data for Debian 13 | DEC-11 |
| [0012](0012-rule-condition-format.md) | Declarative rule condition format | DEC-12 |
| [0013](0013-on-demand-reports.md) | Report-request directive in the heartbeat response | DEC-13 |
| [0014](0014-task-trust-model.md) | Task trust model and safeguards | DEC-14 |
| [0015](0015-restartable-services.md) | Restartable services allowlist | DEC-15 |
| [0016](0016-package-update-policy.md) | Package update task policy | DEC-16 |
| [0017](0017-agent-onboarding.md) | Onboarding from the installer, approved in the dashboard | DEC-17 |
| [0018](0018-signed-agent-updates.md) | Signed remote agent updates with automatic rollback (amended by 0030: recovery mode) | DEC-18 |
| [0019](0019-scale-direction.md) | Design direction toward enterprise scale | DEC-19 |
| [0020](0020-named-heartbeat-directives.md) | Heartbeat directives are named entries in an object | DEC-20 |
| [0021](0021-release-signature-format.md) | Release signature format: minisign | #15 |
| [0022](0022-distribution-triage.md) | Show the distribution's own triage beside each finding | DEC-22 |
| [0023](0023-deploy-with-github-actions.md) | Deploy the server with GitHub Actions as one container (its plain-HTTP tunnel origin superseded by 0024) | #88 |
| [0024](0024-cloudflare-origin-ca-for-the-server.md) | The server's certificate comes from Cloudflare's Origin CA, and agents trust it from their build | #137 |
| [0025](0025-first-scale-step.md) | First scale step: process sizing, a realtime job queue, and an optional jobs container (proposed) | #198 |
| [0026](0026-dashboard-summaries-and-keyset-pages.md) | The dashboard reads per-host summaries kept by the database, in keyset pages (proposed) | #193 |
| [0027](0027-time-partitioned-history.md) | Time-partitioned history tables; retention drops whole partitions (accepted, built in #195) | #195 |
| [0028](0028-content-addressed-package-sets.md) | Each distinct package set stored once, in content-addressed chunks, matched once per chunk (accepted, built in #196) | #196 |
| [0029](0029-heartbeat-state-in-a-narrow-table.md) | Heartbeat state lives in a narrow table of its own, so heartbeats stay heap-only (proposed) | #192 |
| [0030](0030-agent-recovery-mode.md) | An agent that keeps failing on a confirmed version runs in recovery mode instead of stopping for good (proposed; amends 0018) | #180 |
| [0031](0031-second-scale-step-readiness.md) | Second scale step, app side only: optional pooler with a direct connection for session locks, caught-up replica reads, and node roles | #198 |
| [0032](0032-vulnerability-triage-buckets.md) | Triage buckets for findings, CISA KEV and FIRST EPSS signals, a published exposure tier and score, and audited operator decisions (accepted by the owner 2026-11-19; extends 0011 and 0022, amends 0011 for the bucket) | #264 |
| [0033](0033-operator-api.md) | A scoped operator API on the private hostname, with service credentials, for provisioning tools to pre-register, read, re-enroll and retire hosts (accepted by the owner 2026-12-04; extends 0004, 0005, 0006, 0008 and 0017) | DEC-33 |
| [0034](0034-rematch-only-changed-verdicts.md) | An import's run re-matches only the hosts whose chunk verdicts changed, found by a version each chunk takes from a sequence (accepted by the owner 2026-12-02; supersedes 0028's build note 4 for import runs) | #273 |
| [0035](0035-sentry-error-reporting.md) | Errors go to Sentry when `SENTRY_DSN` is set, without personal data or exception messages, capped per kind (decided by the owner 2026-12-06) | #366 |
| [0036](0036-ubuntu-2604-lts.md) | Ubuntu 26.04 LTS on x86_64 joins the fleet profile with full parity, on a stated op-works baseline; OSV and Ubuntu's VEX data, per-ecosystem keys, deviations shown (accepted by the owner 2026-12-07; amended 2026-12-08, Amendment 1: Ubuntu Pro allowed, ESM only; in December 2026 with #436, Amendment 2: phased updates held until fully released; 2026-12-14, Amendment 3: Pro-only entries open findings; 2026-12-22, Amendment 4: when an ESM fix clears a version, and what counts as current Pro evidence; amends 0001, extends 0011, 0016, 0018, 0022, 0028, 0032, 0034) | DEC-36 |
| [0037](0037-per-rule-fleet-counts.md) | The rules list's per-rule fleet counts are kept by triggers as appended deltas, folded every minute and summed with the rest on read (proposed; amends 0026's rejection of incremental counters for this table) | #415 |
| [0038](0038-fleet-security.md) | The project is called Fleet Security, its server is in `server/`, and the names production depends on stay (accepted by the owner 2026-12-22) | #500 |

Not an ADR: [`phase-3-threat-model.md`](phase-3-threat-model.md) is the Phase 3 threat model ([P3-X01](../backlog/specs/p3-security.md)). It decides nothing by itself; its proposals become binding only through a spec or an ADR.
