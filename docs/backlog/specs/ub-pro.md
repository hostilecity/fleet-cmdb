# UB-PRO: Match hosts with Ubuntu Pro evidence on the Pro profile

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

Built only if ADR 0036's blocking decision 1 is A (Pro hosts allowed as deviations) or B (Pro everywhere). With C, close it as not needed.

## UB-S18: The Pro profile

- A Ubuntu host whose latest config snapshot has `pro.attached` true and `pro.services` including `esm-apps` or `esm-infra` gets the matching profile `Ubuntu:Pro:26.04:LTS` (stored as its ecosystem in `host_vulnerability_evaluations`). Every other Ubuntu host keeps `Ubuntu:26.04:LTS`.
  - `HostContext` reads the evidence in its existing statements (one more column), so loading many hosts stays a fixed number of queries.
- **Pro-layered verdicts:** for each advisory and source, the `Ubuntu:Pro:26.04:LTS` entry decides where one exists, and the standard entry otherwise. Chunks are matched per profile and locked per profile (ADR 0028 decision 7 is unchanged).
- **A change of evidence** changes the profile. The host's set is matched for the new profile where its chunks have no current evaluation for it, and its transitions run (one host). A finding that resolves because the Pro fix is installed resolves as `fixed`. One that opens because Pro was detached opens as usual.
- On the Pro profile, F1 uses the Pro fix, and `pro_fix_count` is 0.

## Test notes

- Specs:
  - attach (the Pro fix becomes F1, the count drops, nothing else moves);
  - detach (back to the standard profile; an installed `~esm` version keeps its finding open, with the Pro note);
  - a source only in the standard data on a Pro host;
  - hosts without evidence unchanged.
- The benchmark from UB-MATCH is re-run with 10% Pro hosts: verdict rows and full match time, in the PR.
