# UB-DASH: Distributions in the fleet list, Data sources and the Risk page

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 8 on 2026-12-07; its 11 conservative defaults still await the owner's OK, and a change to one changes this spec in the same PR as the code.

Owner decision 3 (2026-12-07): one fleet and one triage view, with the distribution shown and filterable.

## UB-D01: Mockup

Static HTML in `docs/mockups/ubuntu/`, reusing the phase mockups' CSS, with no JavaScript and no external requests. It is delivered as its own PR (`Refs #N`), even while the issue is blocked, and approved by the owner before any view is built. **It is the mockup for every Ubuntu view**: this issue's, and those of UB-KERNEL (`kernel_not_matched`), UB-TRIAGE-RULES (the Pro-only count and reasons) and UB-DEVIATIONS (the Baseline panel, the deviation filter, "vendor, not tracked"), whose view parts wait for its approval. It shows:

- **The fleet list:** a distribution column ("Debian 13", "Ubuntu 26.04 LTS") and filter, the "Deviates from the baseline" filter, and a host not in the profile ("Ubuntu 26.10: not in the fleet profile").
- **Data sources:** rows per distribution: Debian's OSV and tracker, Ubuntu's OSV and triage, each with its freshness, last import, counts (malformed, oversized, LSN skipped) and attribution. The not-imported state is shown for Ubuntu's triage.
- **The Risk page:** fleet totals with "N Debian, M Ubuntu hosts" and each distribution's data date; the tier qualifiers per distribution.
- **The host tab:** Ubuntu's status beside a finding, the "Pro-only fix" count and an N3 reason for one, `kernel_not_matched`, and the Baseline panel (UB-DEVIATIONS) with a deviating host (`needrestart_not_list`, `apt_sources_outside_baseline`) and a vendor package marked "vendor, not tracked".

## UB-S21: Build

- The fleet list's distribution filter reads the summary's operating-system copy through a new index with the name tie-break (ADR 0026). It no longer reads `host_inventories` per view. Keyset pages of 100 are unchanged.
- Data sources and the Risk page read per-feed and per-tracker freshness in a fixed number of statements.
- `bin/benchmark explain` at 100,000 hosts shows the filter's plan and time, in the PR.
- axe-core reports no violations on every changed page, and no table overflows at 1,280 px.

## Test notes

- Request specs for the filter and the rows.
- Query-count specs for each page, unchanged in count with the distribution filter on.
