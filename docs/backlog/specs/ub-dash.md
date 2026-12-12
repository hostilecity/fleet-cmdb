# UB-DASH: Distributions in the fleet list, Compliance, Data sources and the Risk page

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Owner decision 3 (2026-12-07): one fleet and one triage view, with the distribution shown and filterable. The mockup that used to be this issue's first section is [UB-MOCKUP](ub-mockup.md) (split out by the review of #394); this issue builds its own pages from it.

## UB-S21: Build

- The views follow the approved mockups (UB-MOCKUP). The Risk page shows totals per distribution and has no distribution filter.
- The fleet list's distribution filter reads the summary's operating-system copy through a new index with the name tie-break (ADR 0026). It no longer reads `host_inventories` per view. Keyset pages of 100 are unchanged.
- **The fleet views' label** (review of #420): a new helper, for example `Ecosystems.distribution_name`, gives a profile its codename-free distribution name, "Ubuntu 26.04 LTS" (every `Ubuntu:26.04:LTS…` key, so Pro hosts count under one label) and "Debian 13", for the fleet list's Distribution column, its filter and the per-distribution totals, as `docs/mockups/ubuntu/fleet.html` shows. `Ecosystems.display_name` keeps the codename ("Ubuntu 26.04 LTS (resolute)", "Debian 13 (trixie)"), which Data sources, the freshness rows and the backports text use today (`data-sources.html`, `words.html`); changing it would change Debian's pages.
- The filter's values are the fleet profile's distributions (`Ecosystems::TABLE`, by that label, so Pro hosts count as Ubuntu), "Not in the fleet profile" and "Not reported". The fleet list's tiles keep counting every host of every distribution, and keep their meaning under the filter (unchanged).
- **The Compliance page** (plan once-over, 2026-12-07): `FleetCompliance.running`, which reads `host_inventories` on every filtered view, reads the same indexed summary copy instead; the filter becomes visible with the same values; Data sources' links keep working. The CIS totals line counts hosts per distribution in the same single sum over the summaries.
- **The Risk page:** totals per distribution from the summaries in the same statement; quick wins show `Ecosystems.display_name` (UB-PROFILE). The decisions-due list needs nothing: decisions name a host and an advisory, whatever the distribution.
- Data sources and the Risk page read per-feed and per-tracker freshness in a fixed number of statements.
- `bin/benchmark explain` at 100,000 hosts, seeded half Ubuntu by UB-SEED, shows each filter's plan and time, in the PR.
- axe-core reports no violations on every changed page, and no table overflows at 1,280 px.

**From UB-TRACKERS (2026-12-08).** On the Risk page, a stale Ubuntu tier qualifier gains "; Ubuntu 26.04 LTS hosts are scored with the last imported data" (words table, "Risk tier qualifier"), using this issue's codename-free label. UB-TRACKERS draws the qualifier itself ("Ubuntu's triage data is out of date (resolute)"). The state is reachable only with UB-TRIAGE-SOURCE, so whichever of the two lands second adds it (review of #428).

## Test notes

- Request specs for the filter and the rows.
- Query-count specs for each page, unchanged in count with the distribution filter on.

## Open questions

None. The mockup's approval is UB-MOCKUP's.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none.
