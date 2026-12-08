# UB-MOCKUP: The mockup for every Ubuntu view (UB-D01)

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Split out of UB-DASH by the review of #394 (2026-12-07): the mockup gates the views of nine issues, some of them upstream of UB-DASH, so it is an issue of its own, blocked only by UB-SPIKE (whose findings say which triage states to draw) and blocking each of the nine. Owner decision 3 (2026-12-07): one fleet and one triage view, with the distribution shown and filterable; decision 9 adds nothing to draw (the operator API has no page).

## UB-D01: Mockup

Static HTML in `docs/mockups/ubuntu/`, reusing the phase mockups' CSS, with no JavaScript and no external requests, delivered as an ordinary `Closes #N` PR and approved by the owner in it. **It is the mockup for every Ubuntu view**: those of UB-DASH (the fleet list, Compliance and Risk pages), UB-OSV (Data sources per feed, the refresh and upload), UB-TRACKERS (the tracker panels, legend, "not available" states), UB-TRIAGE-SOURCE (the triage lines and Ubuntu's chip), UB-KERNEL (`kernel_not_matched`), UB-TRIAGE-RULES (the Pro-only count and reasons), UB-AGENT-EVIDENCE (the Configuration tab's "Package sources" and "Ubuntu baseline" areas), UB-DEVIATIONS (the Baseline panel, the deviation filter, "vendor, not tracked"), UB-PRO (Pro hosts under their distribution) and UB-NEUTRAL (its table of changed words), each of which is blocked by this issue. It shows:

- **The fleet list:** a distribution column ("Debian 13", "Ubuntu 26.04 LTS") and filter, the "Deviates from the baseline" filter, and a host not in the profile ("Ubuntu 26.10: not in the fleet profile").
- **Data sources:** rows per distribution: Debian's OSV and tracker, Ubuntu's OSV and triage, each with its freshness, last import, counts (malformed, oversized, LSN skipped) and attribution. The not-imported state is shown for Ubuntu's triage, and so is option B's "not available" (UB-SPIKE says which applies).
- **The Risk page:** fleet totals with "N Debian, M Ubuntu hosts" and each distribution's data date; the tier qualifiers per distribution; quick wins naming the distribution ("Ubuntu 26.04 LTS", not the raw key).
- **The Compliance page** (plan once-over, 2026-12-07): the distribution shown under each host's name and a visible "Distribution" filter (today only a hidden parameter reached from Data sources' "Hosts using it" links), and the CIS totals line saying how many hosts of each distribution it counts. The pass rate stays one fleet figure (owner decision 3) over each host's own rules.
- **Words:** every changed text of the milestone, in one table (UB-NEUTRAL's and each issue's), so the owner approves the words with the layouts.
- **The host tab:** Ubuntu's status beside a finding, the "Pro-only fix" count and an N3 reason for one, `kernel_not_matched`, and the Baseline panel (UB-DEVIATIONS) with a deviating host (`needrestart_not_list`, `apt_sources_outside_baseline`) and a vendor package marked "vendor, not tracked"; a Pro host with both ESM services that matches the baseline ("Ubuntu Pro: attached, esm-infra and esm-apps", as information) and one with `pro_services_incomplete` naming the missing service, with an N3 reason for a fix from that pocket (ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08), owner 2026-12-08); and a Debian host's "Package sources" panel with a Docker package from Debian's allow-listed repository (owner decision 10).
- **The Risk page has no distribution filter**: it shows totals per distribution only (no issue builds a filter there).

## Test notes

- axe-core reports no violations on each mockup page, at 1,280 px and 390 px.
- No JavaScript, no external requests (the phase mockups' check).

## Open questions

- **The owner's approval of the mockups** in this issue's PR (AGENTS.md: dashboard work starts from an approved mockup; [owner decision 3](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07)).

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): once-over defaults 2 (the chip per tracker) and 4 (no preselected distribution on the rule form), drawn here.
