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
- **The Risk page:** totals per distribution from the summaries in the same statement; quick wins name the distribution as the approved mockup `risk.html` and the words table draw it, codename-free ("· Debian 13", "· Ubuntu 26.04 LTS": `Ecosystems.distribution_name`; this line said `display_name` until #392 built it to the mockup). The decisions-due list needs nothing: decisions name a host and an advisory, whatever the distribution.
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

## As built (#392)

Decided by the owner (2026-12-12, through the lead): one fleet view whatever the distribution, Pro hosts under "Ubuntu 26.04 LTS"; the fleet list gets the Distribution column and filter, and the Baseline filter is named "Deviates or not known"; the Risk page has a "By distribution" table, not split cards; no fleet-wide Pro-only count (Q1, "not now"); a host outside the fleet profile has no tier.

- **The summary's copy.** `host_compliance_summaries` keeps the current machine's os-release ID (lower-cased) and VERSION_ID, the host's `distribution` (the fleet profile's standard profile, `Debian:13` or `Ubuntu:26.04:LTS`; `other` outside it; NULL when not reported) and its `distribution_name`, the display name the Distribution sort reads. Two SQL functions say `Ecosystems::TABLE` and `DISTRIBUTION_NAMES` again: `host_distribution` (v01) and `host_distribution_name` (v01). `spec/models/fleet_distributions_spec.rb` checks they agree with Ruby. `host_compliance_summaries_sync` v04 copies them under the operator API's rule (`HostDistribution`, #427's B1): NULL while a re-enrollment is pending, and after it is redeemed until the rebuilt machine's first inventory report (review of #437). Inventory changes are handled in two places:
  - The inventory update trigger (v02) also fires on a new `received_at`. `host_compliance_summaries_changed` (v07) then marks a sync and a recount when the os name, ID or VERSION_ID changed. Otherwise it syncs only a host whose summary has no distribution while its inventory names one, which costs one primary-key probe per report.
  - `host_compliance_counts` (v06) makes a host whose distribution is `other` not evaluated and unscored from that inventory's commit, not its next match (review of #437, blocking).
  - Both columns are collated "C".
- **Migrations.**
  - `20261212392001`: DDL with a 3 s lock timeout. The two new columns are added with constant defaults (`unsynced`, "Not known yet"), so no row is rewritten, and the defaults are dropped in the same step.
  - `…392002`: copies for at most 5 s at boot, then enqueues `SummaryDistributionBackfillJob`, the bounded boot of #412. It runs in batches of 1,000 through the sync, rows locked in host id order first, and recounts any host it finds off-profile that still reads as evaluated. It took 7.5 to 11.2 s at 100,000 synthetic hosts and 121.5 s at 1,000,000.
  - `…392003`: builds `host_compliance_summaries_distribution`, `_distribution_name` and `_distribution_name_desc` concurrently, about 2.1 to 2.5 s each at 1,000,000. It drops the two `lower(os_name)` indexes.
  - A row not copied yet reads "Not known yet" everywhere and is in no filter value (`FleetDistributions::UNSYNCED`), never "Not reported".
- **Values** (`FleetDistributions`): `debian-13`, `ubuntu-26.04`, `not_in_profile`, `not_reported` (the mockups' links). Each is an equality or `IS NULL` on the indexed column. The Compliance page's `ecosystem=` parameter is gone: Data sources' "Hosts using it" links set `distribution=`.
- **Fleet list:** the Distribution column (the summary's display name), the filter after Status, the Distribution sort by display name then host name, as fleet.html says (review of #437), and the off-profile cells: "<release>: not in the fleet profile", CIS "No rule applies to <release>" (only with a config report and rules), Exposure "Not evaluated" with the release, "N findings kept / from its last evaluation, / not re-checked" and no tier, Work "Not known / not in the / fleet profile". The compliance panel adds "N hosts not in the fleet profile add M findings kept from before their upgrades, not re-checked", from the same sum. The freshness line and the stale notice name each distribution ("Debian 13 3 hours ago"). The notice says "so findings on Ubuntu hosts may be missing", and the fresh distributions stay named under it (states.html#fleet-stale). The Exposure and Work lines wrap, so the table fits at 1,280 px. "Of N" comes from the status strip's count, grouped by distribution, when the distribution is the only filter. With only summary filters, it counts the summaries alone; it joins `hosts` only for search, tag, recovery mode and restarts. At 1,000,000 synthetic hosts, the grouped strip took 371 to 396 ms (against 155 to 168 ms by status alone, so it is grouped only then). The count it replaces took 550 to 629 ms, and a summaries-only count 294 to 318 ms. The tiles and the panel count every host whatever the filters.
- **Compliance:** the visible Distribution filter, the distribution line under each host's name, the off-profile reason ("No rule applies to Ubuntu 26.10: it is not in the fleet profile. This is not zero failures."), the totals line per distribution ("12 of 13 hosts evaluated: 5 Debian 13, 7 Ubuntu 26.04 LTS. Not evaluated hosts are not counted (1 not in the fleet profile).") from one sum grouped by distribution (the fleet's totals are the groups' sums), and the pass-rate line's "Each host is counted against the rules for its own distribution." `FleetCompliance.running`, which read `host_inventories` on every filtered view, is gone.
- **Risk:** the heading counts hosts per distribution; "By distribution" lists each distribution with an active host (Active hosts, Evaluated, the four buckets, Data) and an "All" row, from `FleetRisk#grouped_totals`, the strip's one statement grouped by distribution, the strip being the groups' sums. A plain `GROUP BY`, not `ROLLUP`, which would stop the scan running in parallel (measured in #392's pull request). Data names each distribution's own advisory source ("OSV, Debian", "Canonical OSV") and triage ("Debian's tracker for trixie", "Ubuntu's VEX data for resolute"), fresh, out of date since a time, not imported yet, turned off, or not available. A stale Ubuntu triage qualifier gains "; Ubuntu 26.04 LTS hosts are scored with the last imported data" (the note #428 left here); Debian's keep their words. Quick wins name the distribution and the note reads "By source package and distribution, …". The Most exposed ranks add the distribution to the points line ("10 points · 0 need attention · Debian 13"; the owner's item 6 on #437). The Data cell adds "; feed turned off on this server" for a distribution whose feed this server does not refresh. The "Not reported" row's reason is "The inventory does not name the distribution", and "Not evaluated" follows the row's evaluated count.
- **The host Overview:** a "Distribution" inventory row beside "Operating system", the profile's name with "in the fleet profile", or the release with "not in the fleet profile" (O18, edge-overview.html, review of #437).
- **Data sources:** the host counts per distribution (`Ecosystems.host_counts`) and per tracker release (`TriageDataSources.active_os_counts`) read the summaries, not the inventories.
- **`bin/benchmark explain`** has probes for each filter value on both pages, the Distribution sort and the Data sources counts.

Left to other issues, and why:
- **The Baseline filter, its row line and its empty state** are UB-DEVIATIONS' (#388): no deviation code is stored before it, and a filter with nothing behind it would read "every host matches its baseline" (honesty rule 1). Its spec now names the filter "Deviates or not known".
- **"(Pro)" on quick wins** is UB-PRO's (#389): only it can tell a Pro fix.
- **"Kernel findings may be incomplete"** in the Exposure cell is UB-KERNEL's (#384).
- **The date of an off-profile host's kept findings** ("from 2026-11-30" in the mockup) is #447. The last evaluation's time is not stored (`host_vulnerability_evaluations.evaluated_at` is the not-evaluated run's), so the cells say "from its last evaluation" and the Risk row "kept from each host's last evaluation".
- **UB-OSV (#423) merged first**, so this was rebased onto it:
  - its per-feed freshness notices name each distribution (`Ecosystems.distribution_name`), with "on Ubuntu hosts" in the stale one; the held-back notices keep the raw key, as data-sources-states.html draws them;
  - the Risk table's Data cell reads each feed's own setting (`Advisories::Feeds`) for "; feed turned off on this server";
  - the short source words ("OSV, Debian", "Canonical OSV") stay in `DistributionsHelper::ADVISORY_SOURCES`, since `Advisories::Feeds` has only the panels' titles.

