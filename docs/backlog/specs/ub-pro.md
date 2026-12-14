# UB-PRO: Match hosts with Ubuntu Pro evidence on the Pro profile

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Owner decision 1 (2026-12-07) said no Pro on the images, and a host that reports Pro is a deviation matched on a Pro profile. **The owner replaced it on 2026-12-08** (ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08)): "i decided to allow enabling PRO, so we should support that in our agent". Pro is allowed, ESM only: op-works may attach it at provision time, and a Pro host matches the baseline only with both `esm-infra` and `esm-apps` enabled, with no Livepatch (Livepatch ships only as a snap, and B7 purges snapd). This issue builds the Pro profiles; UB-DEVIATIONS gives `pro_services_incomplete` to a Pro host with one service or none.

## UB-S18: The Pro profile

- A Ubuntu host whose latest config snapshot has `pro.attached` true and at least one ESM service enabled gets a Pro profile (stored as its ecosystem in `host_vulnerability_evaluations`). Every other Ubuntu host keeps `Ubuntu:26.04:LTS`, including a Pro-attached host with no ESM service enabled, and one whose `pro.services` is unreadable (it gets `baseline_unknown`; no Pro fix is credited without evidence of its service; Amendment 1, A4 and A5).
- **Pockets.** Main's fixes come through `esm-infra` and universe's through `esm-apps`. A Pro fix is the host's fix only when its pocket's service is enabled:
  - UB-SPIKE found each fix's pocket readable from the purl's `distro` qualifier (2026-12-08: `esm-apps/resolute` 2,526 entries and `resolute` 12 in `Ubuntu:Pro:26.04:LTS`, no `esm-infra/resolute` yet; [summary in draft PR #407](https://github.com/hostilecity/fleet-cmdb/pull/407)). So the profile key names the enabled services: `Ubuntu:26.04:LTS+pro` for both (the baseline's Pro setup), and `+pro-infra` or `+pro-apps` for one (a deviation, `pro_services_incomplete`, UB-DEVIATIONS). Each is a row of `Ecosystems::PROFILES`;
  - a fix from the missing service's pocket stays N3, named after that service ("No security fix for this host without esm-apps (fixed in X in esm-apps)");
  - **a Pro entry whose pocket is neither `esm-infra` nor `esm-apps`** (`pro_pocket` `other`, such as the 12 `distro=resolute` entries, probably the 12 that need a Livepatch subscription, or null, with no `distro` qualifier) is never the host's fix on any profile. It is N3 with its own reason ("Fixed only outside the ESM services this fleet allows (X)", UB-TRIAGE-RULES): an ESM-only host cannot install it, and Livepatch is never credited (Amendment 1, A1).
  - **F2 follows the same rule:** a VEX `released` that needs Pro is F2 only when this host's profile took the Pro entry for that advisory (an enabled ESM pocket); otherwise it is N3 (UB-TRIAGE-RULES).
  - `HostContext` reads the evidence in its existing statements (one more column), so loading many hosts stays a fixed number of queries.
- **Pro-layered verdicts:** for each advisory and source, the `Ubuntu:Pro:26.04:LTS` entry decides where one exists and its pocket is in the profile, and the standard entry otherwise. A change in either ecosystem touches every Pro profile's evaluations (`touches`, UB-PROFILE). Run scopes (`matching_scope`, an import's `changed_packages`) are keyed by OSV ecosystem, and pass a profile key only where it coincides with one (`Debian:13`, `Ubuntu:26.04:LTS`): `Ecosystems.readers("Ubuntu:26.04:LTS+pro")` is empty, so a scope keyed by a `+pro` key would touch nothing. Key every scope by ecosystem (review of #420). Chunks are matched per profile and locked per profile (ADR 0028 decision 7 is unchanged).
- **An expired contract is no ESM service** (owner, 2026-12-08, on #418; ADR 0036 Amendment 1, "Expired contracts"). When `pro.contract_expires` (UB-AGENT-EVIDENCE) is earlier than the server's clock, the host is matched on `Ubuntu:26.04:LTS`, whatever `pro.services` lists, so its Pro fixes return to N3 with the reason "No security fix for this host without Ubuntu Pro" and count in `pro_fix_count`. The date is compared on every config report, so the profile changes within one report interval of the lapse, by the same path as any change of evidence (below). UB-DEVIATIONS gives the host `pro_contract_expired`. No date: the services decide, as before. What the status file shows after expiry is confirmed on UB-SPIKE's VM checklist (#407).
- **A change of evidence** changes the profile. The host's set is matched for the new profile where its chunks have no current evaluation for it, and its transitions run (one host). A finding that resolves because the Pro fix is installed resolves as `fixed`. One that opens because Pro was detached opens as usual.
- On `+pro`, F1 uses the Pro fix from either ESM pocket, and `pro_fix_count` counts only findings whose Pro fix is in a non-ESM pocket (A1; 12 records in the spike's data). On `+pro-infra` or `+pro-apps`, it also counts findings whose Pro fix is in the missing pocket. This issue owns `pro_fix_count`'s definition on the three Pro profiles; UB-TRIAGE-RULES defines it on the standard profile.
- **One fleet view** (plan once-over, 2026-12-07): every page that shows or filters by a distribution (the fleet list and Compliance filters, Data sources' host counts, quick wins, the Risk page's totals) counts a Pro host under "Ubuntu 26.04 LTS" (`Ecosystems.distribution_name`, codename-free, built by UB-DASH #392 for every one of these); the host page and quick wins add "(Pro)" where the fix differs. No page shows a `+pro` key as a distribution of its own. The views follow the approved mockups (UB-MOCKUP, which blocks this issue).

## Test notes

- Specs:
  - attach (the Pro fix becomes F1, the count drops, nothing else moves);
  - detach (back to the standard profile; an installed `~esm` version keeps its finding open, with the Pro note);
  - a source only in the standard data on a Pro host;
  - a new standard advisory re-matches a Pro host's chunks (no stale verdicts);
  - a host with only `esm-infra` and an `esm-apps` fix (not F1; N3 with the note naming esm-apps), and the reverse;
  - a Pro entry with `distro=resolute` on a `+pro` host, and one with no `distro` qualifier (not F1, not F2; N3 with the non-ESM reason);
  - on a `+pro-infra` host, VEX `released` that needs Pro with an `esm-apps` fix: N3, not F2 (review of #416);
  - Pro attached with no ESM service, and with `pro.services` unreadable (both stay on the standard profile);
  - both services with `pro.contract_expires` in the past (standard profile, the Pro fix N3) and in the future (`+pro`); a date that passes between two config reports with no changed fact moves the host at the second;
  - hosts without evidence unchanged.
- UB-SEED's seed has `--pro-share PERCENT` (Ubuntu hosts whose config reports Pro attached with both `esm-infra` and `esm-apps`, the baseline's Pro setup; built with UB-SEED on 2026-12-08). This issue checks that those hosts are then matched on `+pro`, and the benchmark from UB-MATCH is re-run with 10% Pro hosts: verdict rows and full match time, in the PR.

## Open questions

None. Expired contracts were decided by the owner on 2026-12-08 (on #418): see UB-S18, "An expired contract".

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 3 (Livepatch is not credited on a Pro host either). Amendment 1 (owner, 2026-12-08) and its conservative defaults A1 (non-ESM pockets are never the fix), A4 and A5 (no ESM service, or unreadable services: standard profile), approved by the owner on 2026-12-08.
