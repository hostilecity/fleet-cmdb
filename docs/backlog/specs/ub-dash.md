# UB-DASH: Distributions in the fleet list, Compliance, Data sources and the Risk page

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 12 and approved its 11 defaults and the plan once-over's 4 on 2026-12-07, so nothing in it awaits the owner's OK.

Owner decision 3 (2026-12-07): one fleet and one triage view, with the distribution shown and filterable.

## UB-D01: Mockup

Static HTML in `docs/mockups/ubuntu/`, reusing the phase mockups' CSS, with no JavaScript and no external requests. It is delivered as its own PR (`Refs #N`), even while the issue is blocked, and approved by the owner before any view is built. **It is the mockup for every Ubuntu view**: this issue's, and those of UB-OSV (Data sources per feed, the refresh and upload), UB-TRIAGE-SOURCE (the tracker panels, the triage lines, legend and chip), UB-KERNEL (`kernel_not_matched`), UB-TRIAGE-RULES (the Pro-only count and reasons), UB-AGENT-EVIDENCE (the Configuration tab's "Ubuntu baseline" area), UB-DEVIATIONS (the Baseline panel, the deviation filter, "vendor, not tracked"), UB-PRO (Pro hosts under their distribution) and UB-NEUTRAL (its table of changed words), whose view parts wait for its approval (list completed by the plan once-over, 2026-12-07). It shows:

- **The fleet list:** a distribution column ("Debian 13", "Ubuntu 26.04 LTS") and filter, the "Deviates from the baseline" filter, and a host not in the profile ("Ubuntu 26.10: not in the fleet profile").
- **Data sources:** rows per distribution: Debian's OSV and tracker, Ubuntu's OSV and triage, each with its freshness, last import, counts (malformed, oversized, LSN skipped) and attribution. The not-imported state is shown for Ubuntu's triage.
- **The Risk page:** fleet totals with "N Debian, M Ubuntu hosts" and each distribution's data date; the tier qualifiers per distribution; quick wins naming the distribution ("Ubuntu 26.04 LTS", not the raw key).
- **The Compliance page** (plan once-over, 2026-12-07): the distribution shown under each host's name and a visible "Distribution" filter (today only a hidden parameter reached from Data sources' "Hosts using it" links), and the CIS totals line saying how many hosts of each distribution it counts. The pass rate stays one fleet figure (owner decision 3) over each host's own rules.
- **Words:** every changed text of the milestone, in one table (UB-NEUTRAL's and each issue's), so the owner approves the words with the layouts.
- **The host tab:** Ubuntu's status beside a finding, the "Pro-only fix" count and an N3 reason for one, `kernel_not_matched`, and the Baseline panel (UB-DEVIATIONS) with a deviating host (`needrestart_not_list`, `apt_sources_outside_baseline`) and a vendor package marked "vendor, not tracked"; and a Debian host's "Package sources" panel with a Docker package from Debian's allow-listed repository (owner decision 10).

## UB-S21: Build

- The fleet list's distribution filter reads the summary's operating-system copy through a new index with the name tie-break (ADR 0026). It no longer reads `host_inventories` per view. Keyset pages of 100 are unchanged.
- The filter's values are the fleet profile's distributions (`Ecosystems::TABLE`, by display name, so Pro hosts count as Ubuntu), "Not in the fleet profile" and "Not reported". The fleet list's tiles keep counting every host of every distribution, and keep their meaning under the filter (unchanged).
- **The Compliance page** (plan once-over, 2026-12-07): `FleetCompliance.running`, which reads `host_inventories` on every filtered view, reads the same indexed summary copy instead; the filter becomes visible with the same values; Data sources' links keep working. The CIS totals line counts hosts per distribution in the same single sum over the summaries.
- **The Risk page:** totals per distribution from the summaries in the same statement; quick wins show `Ecosystems.display_name` (UB-PROFILE). The decisions-due list needs nothing: decisions name a host and an advisory, whatever the distribution.
- Data sources and the Risk page read per-feed and per-tracker freshness in a fixed number of statements.
- `bin/benchmark explain` at 100,000 hosts, seeded half Ubuntu by UB-SEED, shows each filter's plan and time, in the PR.
- axe-core reports no violations on every changed page, and no table overflows at 1,280 px.

## Test notes

- Request specs for the filter and the rows.
- Query-count specs for each page, unchanged in count with the distribution filter on.

## Open questions

- **The owner's approval of mockup UB-D01**, which covers every Ubuntu view of the milestone (AGENTS.md: dashboard work starts from an approved mockup; [owner decision 3](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07)). Nothing else needs an answer.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none.
