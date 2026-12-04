# VT-RISK-PAGE: Fleet risk overview with burn-down, leaderboards, quick wins, and runs

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Part of [VT-EPIC](vt-epic.md) (approved by the owner, 2026-11-19), not in the first cut (epic decision 21). There is no fleet-wide vulnerabilities page today (#253); #252's fleet-wide by-package page stays deferred (epic decision 22). Drawn in [risk-overview.html](../../mockups/vuln-triage/risk-overview.html).

## VT-S08: Daily totals and quick wins

### Scope

- `vulnerability_daily_totals`: per day, bucket, and severity, the findings and hosts, plus Needs attention findings with an accepted risk and Low risk findings under a control; written once a day just after midnight UTC by summing active summaries, idempotent per day; kept `FLEET_DAILY_TOTALS_DAYS` (400). Days on which an advisory, triage, KEV, or EPSS import changed buckets are marked from the import records.
- `vulnerability_quick_wins`, built **once a day** (S12), labelled "as of": per ecosystem, source package, and the highest fixed version among its Fix available findings, the findings it would clear and the hosts. ADR 0028 measured whole package sets as 78 to 96% distinct, so "chunks, then sets, then hosts" costs about candidates times hosts at scale. Instead it reads the open findings with `bucket = fix` through a partial index, grouped by advisory and package and mapped to source packages through `advisory_packages`: about hosts times Fix available findings per host (78 on the example host, so about 78 million index entries at a million hosts), one scan a day. Top 50 kept. Also "reboot N hosts" (summaries with a pending reboot), "install the new kernel on N hosts" (K2), and the "tidy-up: remove kernels that are not running" row from rule I1 counts, which says it changes no exposure.
- Measure both jobs at 100,000 hosts with about 4,000 open findings per host using `bin/benchmark`, and record them here; if quick wins exceed a few minutes, keep fewer candidates or move the scan to the replica (ADR 0031).

### Acceptance criteria

- [x] The daily totals for a day equal the sum of that day's summaries, and running the job twice changes nothing (`spec/services/vulnerability_daily_totals_spec.rb`)
- [x] Quick wins are built once a day within a time measured and recorded at 100,000 hosts with about 4,000 findings each (12.9 s; As built)

## VT-D07: The Risk page

### Scope

- `GET /risk`, **Risk** in the top bar after Compliance (epic decision 20): the fleet bucket strip, hosts per tier, the two burn-down charts (SVG with title, description, and a table), most exposed hosts (tier, then points) and most work (work items), top 5 each from the summary indexes, quick wins, hosts with no fixable critical and the longest run, and decisions due (VT-OVERRIDES: Needs attention advisories with no decision in force, plus decisions ending within 7 days, past their last day, or suspended). The summaries' `vuln_attention_undecided` (VT-SCORES, folding in #298) counts the Needs attention advisories with no active decision, suspended ones included; the fleet count adds the active decisions ending within 7 days or past their last day, and the suspended ones whose advisory is not in Needs attention, never the suspended ones in Needs attention again.
- No progress figures (they are per host; S5c). Every count says how many hosts were evaluated; staleness qualifiers as on the host tab; the honesty rules of epic VT-M5; no ranking of people.
- Live refresh as the fleet pages, with a fixed number of statements per view.

### Acceptance criteria

- [x] The page loads in under 2 s at 50 hosts and in a fixed number of statements at 100,000 (measured: As built; `spec/requests/risk_spec.rb`)
- [x] The charts have text equivalents, the page passes axe-core with no violations, and accepted risks are drawn inside Needs attention, not as handled (`spec/requests/risk_spec.rb`; axe-core in As built)

## As built (#263)

- **Daily totals** (`VulnerabilityDailyTotals`, `VulnerabilityDailyTotalsJob` hourly; table `vulnerability_daily_totals`).
  - One row per UTC day, not one per bucket and severity. The summaries count findings per bucket and per severity, but not both together, and nothing on the page draws that, so adding 20 summary columns to every host's recount was not worth it (decided conservatively, for the owner).
  - A row holds:
    - the open findings per bucket and the hosts with any;
    - the findings per severity;
    - the hosts evaluated now and scored, and the hosts per tier;
    - the work items;
    - the Needs attention findings with an accepted risk in force that day, and the Low risk findings under a control (read through the active decisions, so the cost is about the decisions, not the findings);
    - the findings on kernels that are not running (NULL while any host is not recounted since the upgrade);
    - **marks**: the kinds of run (`evaluation_runs.shown_changed`) that changed what the hosts' counts show between the previous row's `taken_at` and this one's. That is an advisory import, a KEV import, the daily EPSS and Debian tracker re-triage (one run for both, so one mark), or a full re-triage. A run that finishes after midnight but before the row is taken is in this row, as its change is. The runs of a day with no row are in the next row (review of #331, S4).
  - A day is written once (`INSERT ... ON CONFLICT DO NOTHING`). The job runs every hour: its first run after midnight writes yesterday's row and later runs change nothing, so a run lost to a restart is caught up an hour later (review of #331, S5).
  - A run late by hours writes the state it finds under the day that ended (`taken_at` says when). A day no run wrote is a gap: the line breaks there, and the description and the table say so ("Not written yet" for yesterday before the first run).
  - Not partitioned: one row a day whatever the fleet size (ADR 0027 partitions history that grows with hosts). Kept `FLEET_DAILY_TOTALS_DAYS` (400; 90 to 3,660), pruned by the same job.
- **Quick wins** (`VulnerabilityQuickWins`, `VulnerabilityQuickWinsJob` hourly, building once a UTC day; table `vulnerability_quick_wins`, replaced whole in one transaction).
  - The scan is one index-only scan of `index_vulnerability_findings_fix_available`, grouped in index order with no sort. The index is partial on `bucket = 1`, keyed by ecosystem, source package, and host, with only the rule and advisory included. Each finding's advisory severity and host summary are lookups the planner memoizes.
  - Only scored active hosts count, as their work items do.
  - Per source package: the F1 and F2 findings, their hosts, and the critical and high among them. The highest fixed version comes from the verdicts of their advisories, in the ecosystem's order (`chunk_matches.fixed_version` for F1, `triage_fixed_version` for F2; an open finding's fixed version is its verdict's, ADR 0028). No version is named when any of them is missing or cannot be ordered (review of #331, N1).
  - Findings with no source package (older rows) are left out and logged (N6).
  - The top 50 are kept. The page shows the 5 that clear the most findings, reboots and kernel installs among them, and the rest under "All N quick wins".
  - Reboots: the scored hosts with `work_reboot` (K1 or the agent's flag), clearing the K1 findings. Kernels: the hosts with `work_kernel_install`, clearing the K2 findings.
  - The tidy-up sums `vuln_kernel_not_running`, a new summary column: rule I1's findings, counted by `host_compliance_counts` v05 in the same pass as the buckets, and also shown as the Ignorable bucket's "on kernels not running". It is left out while any active host has not been recounted since the upgrade.
  - **The index's cost** (review of #331, S1; owner's OK):
    - PostgreSQL makes any update that changes a bucket non-HOT. That includes a move the index never holds, such as Low risk to Needs attention. Measured: 100% HOT without the index, 0% with it, and up to about 70% longer per batch.
    - The index includes the rule, so a rule change inside Fix available is non-HOT too, for example K2 to K1 after a kernel install (review of #331, nit d).
    - The index holds no fixed version, so a fix that moves without a bucket change stays HOT.
    - It is 68 bytes an entry built fresh, about 5.3 GB at a million hosts with 78 each.
    - The alternative is a daily scan of the whole findings heap.
  - **Building it** (S2): the migration builds it only on a findings heap of at most 2 GB (the triage checks' limit), since the build reads the whole heap while the container is not serving. Above that, `bin/rails vulnerabilities:index_quick_wins` builds it `CONCURRENTLY` with the server up. Until then the job builds nothing and logs why, and the page says the quick wins need the index and names the task (review of #331, R3).
  - **Built for the day:** each build records its time (`triage_checkpoints`, `quick_wins_built`), even one that writes no rows, so the page says when it ran and the hourly job does not scan again that day (nit a).
- **The upgrade's recount** (S3): `vuln_kernel_not_running` and `vuln_decisions_suspended` are NULL on the hosts there at the upgrade until each is recounted. The page reads that as "not counted yet", or counts from the decisions. A host enrolled later starts at 0, the columns' default and its true count, so steady enrollment never brings back the slow path (review of #331, R2).
  - `20261202263002` recounts inline when the estimate is at most 90 s. Otherwise it finishes, and `ComplianceKernelRecountJob` (hourly, at most 50 minutes a run, resumable) recounts online. Each batch locks its 100 summary rows in host order, as a flush does.
  - `bin/rails compliance_summaries:recount_kernels` does it at once, with the server up. The task and the job hold one advisory lock, so whichever comes second does nothing (nit b).
  - The upgrade never stops for it: 62 s at 100,001 hosts measured.
- **The page** (`GET /risk`, `RiskController`, `FleetRisk`, `RiskHelper`; **Risk** after Compliance in the top bar). It reads a caught-up replica when one is configured (#198, #237) and is live on the fleet stream.
  - **Statements**, a fixed number:
    - the freshness of the advisory data, the signals, and the tracker;
    - the badge settings;
    - one sum over the active summaries (with each host's package report time and ecosystem, for the runs);
    - the last 90 daily totals;
    - the top 5 by exposure and by work (each read in its summary index's order) and their rows;
    - the quick wins;
    - the longest run;
    - the decisions due in two, with their hosts and advisories in two more. The list leaves out each kind whose count is 0, and sends no statement when none is due. Suspended decisions are listed in one of two ways, by the summed count (review of #331, R1; third re-check, S1). At most 1,000 due: from the hosts whose summaries count one due, each read newest first down to the ones it counts. More than that: a newest-first walk of all suspended decisions on those hosts, which finds the first 10 within a few rows when that many are due. Both stop once as many as counted are found. While the upgrade's recount is unfinished, the walk runs on every active host. The list is ordered by kind, then each kind's own order.
  - The page as drawn, with these choices (for the owner):
    - **Bucket strip.** Each bucket's findings and the hosts with any.
      - Fix available: the work items on scored hosts.
      - Needs attention: the hosts with a known exploited advisory, and the accepted risks from the last daily total, with its date. The summaries count advisories per host, so no fleet-wide distinct count of advisories is shown. Counting the accepted risks live would read the decisions' findings on every view. Its card links to the decisions due (review of #331, N4).
      - Low risk: the controls, from the last daily total.
      - Ignorable: the kernels not running.
      - Low risk and Ignorable link to the fleet list's bucket filter (`/?vulns=low_risk`, `/?vulns=ignorable`; the Compliance page's until #335). The header's "N not evaluated" links to the fleet list's not evaluated filter.
      - Findings not triaged yet (the upgrade's re-triage) are said, so the four still explain the open count.
    - **By severity** (owner decision 2026-12-03, #335, moved from the Compliance page). One line under the strip: "By severity: N critical · N high · N medium · N low · N unknown", the open findings per severity summed from the summaries in the same statement as the strip (no other read), so they add up to the open count. Each count that is not 0 links to the fleet list's hosts with an open finding of that severity (`/?vulns=critical`). With hosts not evaluated now it adds "(N hosts not evaluated now add only the findings kept from their last evaluation, so the counts may be lower than the truth)"; with no active host evaluated and nothing open it says "not evaluated", never zeros, and with none evaluated but findings kept it shows the kept counts with the caveat, never "no finding is counted" (review of #336, S1). The legend under it reads "…, less N not triaged yet; the severities add up to the open count."
    - **Hosts per tier**, with how many active hosts are scored. The KEV, EPSS, and per-release tracker qualifiers show when a source is stale or was never imported, never a lower tier.
    - **Burn-down.** It draws the daily totals only (the strip has the live figures), so the last point is yesterday's. Marks are ticks under the line, named in "Show the numbers". The chart does not give the size of a jump an import caused, as the mockup's "import +180" does, since the totals cannot tell it from the operators' work the same day. The Needs attention chart draws the accepted risks as a dotted line inside it, with a legend.
    - **Leaderboards.** They reuse the fleet list's Exposure and Work cells, so a stale host reads as it does there ("as of the package report 5 days ago"; never 0 points). Hosts with no points or no work are not ranked. Each exposed host also says how many advisories have no decision.
    - **Runs.** "N of the S scored hosts have no critical advisory with a fix waiting" counts only hosts whose package report is within the badge setting and whose advisory and Debian tracker data are current. The others are counted as withheld, and those in a run's grace apart. The longest run is the earliest `no_fixable_critical_since` that can be shown, among the 500 longest runs (the new index `host_compliance_summaries_run`). It goes to the longest run with no fixable critical even if that host has findings that need attention, as the mockup draws it (owner's call, review of #331, N5).
    - **Decisions due.** The summaries' `vuln_attention_undecided`, plus three counts the summaries leave out:
      - the active decisions ending within 7 days;
      - the active decisions past their last day;
      - the latest decision of a host and advisory when it is suspended, the host still has an open finding of it, and none is in Needs attention (the summary counts those already).

      The last one is counted on the summaries too: `vuln_decisions_suspended`, by the same rule, from the host's decisions. So the page reads no suspended decision for the count, however many have been recorded (review of #331, S6). While some active host's count is NULL after the upgrade, it reads them from the decisions, which grows with the suspended history. An active decision is not checked for an open finding: it ends, in the same transaction, when they all resolve. The fleet's total equals the sum of every active host's tab (`spec/models/fleet_risk_spec.rb`). The panel lists the first 10, with links to each decision, and says how many more: suspended first (newest first, from their partial index), then past their last day, then ending soonest. "Show all N" opens the fleet-wide list of them (#329, below). "Show the hosts" opens the fleet list's "needs attention" filter by exposure, since neither lists the undecided advisories.
- **The fleet-wide list of decisions due** (#329; built on the owner's decision of 2026-12-03 to build it; `GET /risk/decisions`, `RiskController#decisions`, `FleetDecisionsDue`). Linked from the panel's "Show all N".
  - It lists what the panel lists: suspended decisions (outside Needs attention), past their last day, and ending within 7 days. Each row has the host, the advisory, why it is due (the panel's tag and words, the operator's reason escaped), and the panel's link: "Record a new decision…" on the host's decision form for a suspended one, the decision's own page for the others. The counts are the panel's (`FleetRisk.due_counts`, shared).
  - **Not listed: the Needs attention advisories with no decision** (approved by the owner, 2026-12-03; whether to list them is #338). They are counted, suspended ones in Needs attention included, and linked to the fleet list as on the panel. Listing them means reading each host's findings by bucket, which no index reaches; it would need a partial index on the Needs attention findings by host and advisory (built like the quick wins' index), or a read of every finding of each host on the page. So a KEV listing that suspends an accepted risk fleet-wide shows as that many "without a decision", not as rows here.
  - **Order:** suspended first, by host name and each host's newest first; then the active decisions by last day, soonest first (so past their last day, then ending). The panel orders the suspended ones newest first fleet-wide; that order cannot be paged at a fixed cost when few are due among a long suspended history (review of #331, R1), so the list goes by host (approved by the owner, 2026-12-03). A kind filter (All listed, Suspended, Past their last day, Ending within 7 days) shows one kind alone; it was not asked for in #329; the owner kept it (2026-12-03).
  - **Pages:** keyset pages of 50 with Previous and Next. A cursor carries the page boundary itself (review of #339, S1): `expiry-<last day>-<id>`, or `suspended-<suspended at, microseconds>-<host id>-<id>-<host's name key, Base64 URL-safe>`, each part validated and capped. So changing the boundary decision's last day (the row's own "Change or end") or renaming its host never moves the boundary, and no decision is skipped. A decision whose own keys change moves in the list, as in any keyset list: after a rename, its host's decisions come again under the new name. A cursor that does not parse, or names a part the filter does not show, starts at the first page and says so. A page whose decisions were all decided meanwhile says so, with a link to the first page.
  - **Statements**, a fixed number a page: the active summaries' sums (hosts, evaluated, undecided, suspended due, not counted yet), the panel's counts, at most one read per part, and the page's hosts and advisories (5 to 8; 9 to 12 with the freshness line). Previous from the second page, when the first page spans both parts, reads both back, finds less than a page, and reads the first page again: 8 (re-check of #339). Each part reads about a page:
    - suspended: `host_compliance_summaries_decisions_due`, `(name_key, host_id)` on the active hosts whose summaries count one due or have not counted them yet (NULL). It replaces `host_compliance_summaries_suspended_due`, whose rows the panel now reads from it. For each host, its suspended decisions newest first in both directions (`index_finding_decisions_suspended`), stopping at as many due as its summary counts; Previous flips only the hosts' order and the final order, so it does not read a host's older suspended history (review of #339, S2), except on the boundary's own host going forward, which is read on past the boundary looking for one more due than are left: one host a page, 8.46 ms at 2,000 old suspensions (re-check of #339). A host not counted yet after the upgrade is read down its whole suspended history until its recount;
    - by last day: `index_finding_decisions_due_expiry`, `(expires_on, id)` on the active decisions, a range read in order even when every one shares a last day. It replaces `index_finding_decisions_active_expiry` (the expiry job and the counts read it the same way).
  - **Honesty:** the header says how many active hosts are evaluated now and links the rest; with hosts not evaluated it says more may be due than shown. While the upgrade's recount is unfinished it says the suspended decisions are "not counted yet" on N hosts' summaries and are counted and listed from the decisions, so nothing is left out but the page may be slower. The advisory and signal freshness line is shown, as on the Risk page.
  - Each row's host is its header (`th scope="row"`), and each decide link carries visually hidden "for HOST, ADVISORY" text, on the panel too, so the identical link words are told apart (WCAG 2.4.4; review of #339, S4).
  - Live on the fleet stream, as the Risk page. axe-core 4.14 (WCAG 2.2 AA, best practices): no violations on the list empty, with data, paged, filtered, with a stale cursor, with a page gone, with a filter that has none, and with the recount unfinished, and on the Risk page with the link.
  - Measured at 100,001 hosts (`docs/operations/benchmark.md`, "Decisions due list"): 99 to 112 ms a page with 210,002 due and 43 ms with 10 due, Next or Previous; the list reads 0.1 to 3 ms of it, the rest is the panel's counts and the summaries' sum. Through 5 hosts with 2,000 older superseded suspensions each, the suspended part takes 0.34 ms either way (Previous took 42 ms and 72,529 buffers before the review of #339).
- **Measured** (`docs/operations/benchmark.md`, "Risk page"; 100,001 hosts, 11.46 million open Fix available findings; re-measured after the review of #331):
  - daily totals 74 ms, 511 ms with 100,000 active decisions;
  - quick wins 14.8 s (index-only, no sort, no heap fetches once vacuumed), so about 2 minutes at a million hosts with 78 each, kept on the primary;
  - the page's reads 11 statements and 153 ms in the database; its view 17 statements and 208 to 257 ms in process; at 50 hosts 21 statements and about 50 ms with the layout;
  - decisions due with 50,000 active due 221 to 355 ms; with 554,144 suspended ever recorded, the list 6 to 108 ms and the count from the summaries;
  - the online recount 62 s;
  - axe-core 4.14 (WCAG 2.2 AA, best practices) found no violations on the page empty, with data, and with no daily totals or quick wins.

