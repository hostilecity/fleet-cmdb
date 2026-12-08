# UB-PRO: Match hosts with Ubuntu Pro evidence on the Pro profile

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Owner decision 1 (2026-12-07): no Pro on the images, and a host that reports Pro is a deviation matched on a Pro profile. This issue builds that profile.

## UB-S18: The Pro profile

- A Ubuntu host whose latest config snapshot has `pro.attached` true and at least one ESM service enabled gets a Pro profile (stored as its ecosystem in `host_vulnerability_evaluations`). Every other Ubuntu host keeps `Ubuntu:26.04:LTS`.
- **Pockets.** Main's fixes come through `esm-infra` and universe's through `esm-apps`. A Pro fix is the host's fix only when its pocket's service is enabled:
  - when UB-SPIKE found each fix's pocket (`pro_pocket`), the profile key names the enabled services: `Ubuntu:26.04:LTS+pro-infra`, `+pro-apps`, or `+pro` for both. Each is a row of `Ecosystems::PROFILES`;
  - when pockets are unreadable, only a host with **both** services gets `+pro`. A host with one has its Pro fixes treated as on the standard profile (N3, named), since apt may not be able to install them.
  - `HostContext` reads the evidence in its existing statements (one more column), so loading many hosts stays a fixed number of queries.
- **Pro-layered verdicts:** for each advisory and source, the `Ubuntu:Pro:26.04:LTS` entry decides where one exists and its pocket is in the profile, and the standard entry otherwise. A change in either ecosystem touches every Pro profile's evaluations (`touches`, UB-PROFILE). Chunks are matched per profile and locked per profile (ADR 0028 decision 7 is unchanged).
- **A change of evidence** changes the profile. The host's set is matched for the new profile where its chunks have no current evaluation for it, and its transitions run (one host). A finding that resolves because the Pro fix is installed resolves as `fixed`. One that opens because Pro was detached opens as usual.
- On the Pro profile, F1 uses the Pro fix, and `pro_fix_count` is 0.
- **One fleet view** (plan once-over, 2026-12-07): every page that shows or filters by a distribution (the fleet list and Compliance filters, Data sources' host counts, quick wins, the Risk page's totals) counts a Pro host under "Ubuntu 26.04 LTS" (`Ecosystems.display_name`, UB-PROFILE); the host page and quick wins add "(Pro)" where the fix differs. No page shows a `+pro` key as a distribution of its own. The views follow the approved mockups (UB-MOCKUP, which blocks this issue).

## Test notes

- Specs:
  - attach (the Pro fix becomes F1, the count drops, nothing else moves);
  - detach (back to the standard profile; an installed `~esm` version keeps its finding open, with the Pro note);
  - a source only in the standard data on a Pro host;
  - a new standard advisory re-matches a Pro host's chunks (no stale verdicts);
  - a host with only `esm-infra` and an `esm-apps` fix (not F1; N3 with the note);
  - hosts without evidence unchanged.
- UB-SEED's seed gains `--pro-share PERCENT` (Ubuntu hosts whose config reports Pro attached), and the benchmark from UB-MATCH is re-run with 10% Pro hosts: verdict rows and full match time, in the PR.

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 3 (Livepatch is not credited on a Pro host either).
