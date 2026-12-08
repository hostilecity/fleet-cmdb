# UB-CIS-SKIP: Store no CIS results for rules that cannot apply to a host's release

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

From the review of #395 (UB-CIS), "Owner item 7 (cost)", 2026-12-07. The evaluator stores a `cis_results` row for every host and every rule, `not_applicable` included, and the import's re-evaluation writes a `cis_result_changes` row (none to `not_applicable`) for each. Measured with `bin/benchmark seed --hosts 2000` (all Debian 13), importing the Ubuntu file:

- `cis_results` doubled, from 142,071 to 288,144 rows, 146,073 of them `not_applicable`;
- 146,073 history rows in one day's partition, about 32 MB; at a million hosts about 73 million rows (roughly 16 GB) of history on top of roughly 14 GB of current results;
- a full evaluation went from 17.4 s to 33.9 s, and `chunk_cap` fell from 14 to 6 hosts per chunk, because it divides by every rule.

Every new release file (Debian 14, Ubuntu 28.04) would add as much again, so the cost grows with the supported releases, not with the checks that apply. A platform mismatch depends only on the rule's `applies_to` and the host's os-release `ID` and `VERSION_ID`, which every reader can work out without a stored row. This issue stops storing those rows. It changes P2-S06's "one result per host and rule" and `CisCompliance`'s "the five counts add up" contract, so its PR writes the note in ADR 0036 section 7 (and the P2-CIS-ENGINE spec says so).

## UB-S42: The evaluator

- `CisEvaluation` writes rows only for rules whose `applies_to` can match the host's os (the same matcher that gives `not_applicable` today). A rule that cannot match gets no row and no history.
- **Chunks** are sized by the rules that apply to the chunk's hosts, not by every rule, so a mixed fleet keeps today's statements per useful result.
- **An os change** (a new inventory with another `ID` or `VERSION_ID`, #355's path) or an **`applies_to` edit** deletes the rows that no longer apply. Where such a row held a real result (pass, fail, not readable), a `CisResultChange` to `not_applicable` is kept, so "stopped applying" stays in the history; a stored `not_applicable` is deleted with no history row.
- `CisDryRun` treats a missing row as "not applicable or never evaluated", telling the two apart by the host's os.

## UB-S43: The readers

Each derives "not applicable" from the host's os where no row is stored, in a fixed number of statements:

- **Configuration tab** (`CisCompliance.tab_rows`): rules that cannot apply to the host's os are counted as not applicable, never as "Not evaluated, has not been evaluated yet". They are hidden by default behind a count ("73 rules for other systems"), with a link to show them.
- **Operator API** (`HostComplianceRead`): `not_applicable` counts them; `not_evaluated` counts only rules that can apply and have no row yet.
- **Summaries** (`CisCompliance.for_hosts`): one more bounded query reads the hosts' os, and the non-matching rules count as `not_applicable`, so the five counts still add up.
- **Rule pages** (`RuleResults`, `RuleList`'s fleet counts, `rules_helper`'s "Passes on all hosts"): not applicable comes only from a host's platform not matching the rule's `applies_to`. A host the rule can apply to that has no row is not evaluated, never not applicable: a new rule, a widened `applies_to`, or a run not finished or failed (review of #412). `RuleList` and a version page count the fleet's reporting hosts per platform (os-release id and version_id) once a view, a GROUP BY over the fleet's inventories, beside the stored rows grouped by rule, result and platform, in one statement (`CisPlatformCounts`). This replaces the earlier wording ("the fleet's hosts minus the hosts with a stored row … never a per-view GROUP BY over inventories"), which counted hosts not yet evaluated as not applicable; the change and its measured cost await the owner's OK (#412), and [UB-CIS-COUNTS](ub-cis-counts.md) (#415, before UB-ACCEPT) replaces the per-view scan with precomputed per-rule counts. While hosts the rule can apply to are not evaluated yet, the rules list never says it passes on all hosts, or does not apply on all of them (`rules_helper`: "Not evaluated yet on N hosts").
- Pass rates (`CisCompliance.Summary#pass_rate`, `host_compliance_summaries`) are unchanged: they never counted `not_applicable`.

## UB-S44: The migration and the docs

- A batched migration deletes stored `not_applicable` rows whose rule cannot match the host's os, in batches with a pause, so it never holds a long lock. The summary triggers ignore `not_applicable`, so it recounts nothing. `docs/operations/upgrades.md` says how long it took on the benchmark seed.
- `docs/operations/cis-rules.md` drops its advice not to import the Ubuntu file on a Debian-only fleet, and states the cost per supported release file.

## Test notes

- A Debian host stores no rows for Ubuntu rules, and the reverse; a Ubuntu 26.10 host stores none for either. Each reader above shows the same counts as before (specs per reader).
- An os change deletes stale rows and keeps one history row per real result; an `applies_to` edit likewise.
- Query-count specs for each reader, unchanged in count.
- **Benchmark:** `bin/benchmark` at a million hosts, seeded with UB-SEED (half Ubuntu), with both rule files: `cis_results` and `cis_result_changes` rows and bytes, a full evaluation's time, and `chunk_cap`, before and after this change, in the PR and the ADR note. Drop the benchmark databases afterwards.

## Delivered (#406's PR)

- **UB-S42.** `CisEvaluation` stores rows only where `stored?` (the rule can apply, or the os is unknown); `derived` gives what it would have stored for the rest. A rule that stopped applying has its row deleted in the same chunk, and a `CisResultChange` to the derived result only where the row held a real result. Chunks are sized by `rules_per_host`, the most rules one platform named by the rules can have. `CisDryRun` shows a missing row's derived result and counts as changes only what saving records (fewer unlisted changes where the rule cannot apply, since nothing is written there).
- **UB-S43.** `CisCompliance.platforms` reads hosts' os and whether they reported in one statement; `tab_rows` and `for_hosts` return or count `Derived` results; `HostComplianceRead` reads the os in its host statement (still 17 statements); `RuleResults` reads the os with the hosts; `RuleList` and a version page count the fleet's hosts per platform (`CisPlatformCounts`, one statement): not applicable only where the platform cannot match, and an "awaiting" count of reported hosts the rule can apply to with no row yet, which the list's lamp shows ("Not evaluated yet on N hosts") instead of "passes on all"; a version's "results use it" adds only the derived not applicable. `HostComplianceRead` decides `evaluated` from stored rows (a host that reported but was never evaluated is not evaluated, with nulls), and gives a host none of whose rules can apply its config report's time as `evaluated_at` (README and schema). The Configuration tab neither counts nor lists rules for other systems unless asked (`?other=1`, kept by the filter form), says how many there are beside the chips, and offers them when a filter matches only them; a stale real result is always listed. Statements: `tab_rows` 4 to 5, `for_host` 2 to 3, the rest unchanged; fixed whatever the hosts and rules (spec).
- **UB-S44.** Migration `20261208406001` (its own copy of the SQL) deletes for at most 5 s at container start and enqueues `CisStaleResultsPruneJob` (`CisEvaluation::StaleRows`) for the rest; `bin/rails rules:prune_stale_results` runs the same. `upgrades.md` (with the rollback note), `cis-rules.md`, ADR 0036 section 7, and `script/benchmark/ub_cis_skip.rb`, which gives a seeded fleet its Ubuntu share until UB-SEED (#401) and measures. The benchmark ran at 100,000 hosts, not the million this spec asks for, while #401 is open; a million-host run under UB-ACCEPT awaits the owner's OK.
- Awaiting the owner's OK (listed in #412): the per-platform count above, with #415 (UB-CIS-COUNTS) to precompute it; the dry run counting only what saving records; the operator API's `evaluated_at` for a host none of whose rules can apply; the migration's few seconds at boot with a background job for the rest; and the benchmark at 100,000 hosts until UB-SEED (#401) allows a million-host run under UB-ACCEPT. Decided while building: a missing row derives as the evaluator would have stored it (not evaluated when the rule is disabled or the host has not reported), not always as not applicable.

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none.
