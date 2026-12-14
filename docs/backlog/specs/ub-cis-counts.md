# UB-CIS-COUNTS: Precomputed per-rule fleet counts

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

From the re-review of #412 (UB-CIS-SKIP), 2026-12-08. Milestone "Ubuntu 26.04 LTS"; it blocks UB-ACCEPT.

## Why

The rules list counts every rule's results across the fleet on every view, and a version page counts one rule's. Both scan `cis_results`. Measured at 100,000 hosts (half Ubuntu, both starter files):

| Query | Time |
|---|---|
| Before UB-CIS-SKIP (`GROUP BY cis_rule_id, result` joined to `hosts`, 14.4 M rows) | 1.1 s (reviewer's copy) to 1.6 s (#412's benchmark) |
| UB-CIS-SKIP's `CisPlatformCounts` (each host's platform in a CTE, 7.2 M rows) | 2.8 to 2.9 s |
| An integer platform key instead of text | 1.65 s |
| Counting hosts per platform alone | 70 ms |

The cost is in joining every result row to the hosts' platforms and grouping it, not in counting hosts per platform. Any shape that scans results stays O(rows): about 11 to 30 s at a million hosts. The brief's scale rule ("no per-view scan … a million hosts") covers this view; the base already broke it (about 16 s).

## The design (ADR 0026's way)

- `cis_platforms(id, os_id, version_id)`: the platforms seen (a handful).
- `cis_rule_fleet_counts(cis_rule_id, platform_id, reported, result, hosts)`: about rules x platforms x results rows (about 2,000 with both starter files).
- `fleet_platform_counts(platform_id, reported, hosts)`: hosts in the fleet per platform and report state.
- A statement-level trigger on `cis_results` (insert, update, delete, with transition tables) appends aggregated plus-or-minus deltas per (rule, platform, reported, result) to an append-only `cis_rule_count_deltas`, so parallel evaluation chunks never contend on hot counter rows. A host's platform comes from `host_inventories`.
- Triggers on `hosts` (in-fleet transitions), `host_inventories` (os change) and `host_configs` (first report) maintain `fleet_platform_counts` the same way, and move a host's (at most rules-count) rows between keys when its platform or report state changes.
- A job every minute folds the deltas, as `host_compliance_summaries_flush` does. Readers add the deltas not folded yet, so counts are never behind the results.
- `CisPlatformCounts.read` becomes about two small statements; `counts` and `derived` stay as they are. The rules list and a version page become milliseconds, flat in fleet size.
- A batched backfill migration, and `bin/rails rules:rebuild_counts` to rebuild from `cis_results`.

## Test notes

- Today's `CisPlatformCounts` SQL is the oracle: random fleets, os changes, retire and unretire, rule edits, and the stale-row prune give the same counts from the tables.
- The truncate and partition guards, and the in-fleet and os-change transitions, are where the risk is; each has its own spec.
- `bin/benchmark` measures the rules list and the trigger's cost on a full evaluation, before and after.

## Estimate

Two or three tables, three or four trigger functions, a fold job, a batched backfill migration, and specs: about 600 to 900 lines, 3 to 5 builder days.

## As built (#415)

[ADR 0037](../../decisions/0037-per-rule-fleet-counts.md) records the design and what was rejected. Where it differs from the plan above:

- **Two kept tables, not three, and no `cis_platforms`.** `cis_rule_fleet_counts` holds the per-rule counts and, in rows with no rule, the fleet's hosts per platform (the planned `fleet_platform_counts`); one delta table feeds both, so a reader is one statement. The platform is stored as its os id and version text: the tables are small, and an id table would add an insert race. Each count row also carries the rule version, so a version page reads its "results use it" count from the same table (it was a scan of every result naming the version).
- **`cis_rule_count_hosts`** keeps each host's key as last counted (in the fleet, os id, os version, reported), so a move knows the old key, and its rows are the locks: the results trigger takes them `FOR SHARE`, a move `FOR UPDATE`.
- **Row triggers with `WHEN` clauses** on `hosts`, `host_inventories` and `host_configs` (statement triggers only on `cis_results`), so heartbeats, reports with the same os, and every config report after the first call nothing.
- **Readers fall back** to the count from `cis_results` while the backfill or a rebuild runs, or when a count is below zero (reported as drift), rather than showing a partial count.
- **Tasks:** `rules:rebuild_counts`, `rules:check_counts`, `rules:backfill_counts` ([cis-rules.md](../../operations/cis-rules.md#the-rules-lists-fleet-counts)); the migration and `CisRuleCountsBackfillJob` follow #412's boot pattern ([upgrades.md](../../operations/upgrades.md#per-rule-fleet-counts-for-the-rules-list-415)).
- **From the review of #424:**
  - **The backfill's cursor row is its one source of truth.** Each batch locks it, reads it, counts the hosts after it, and moves it on. A rebuild locks it first, so a backfill running alongside restarts from the rebuild's cursor instead of ending early. Before this fix, it could end early with 4 of 6 failing hosts counted and no fallback.
  - **`rules:rebuild_counts` waits at most 2 s for the tables, 5 tries,** then changes nothing and says so.
  - **`rules:check_counts` reads in one `REPEATABLE READ` snapshot.**
  - **A daily reconcile** (`CisRuleCountsReconcileJob`, `rules:reconcile_counts`; owner decision 2026-12-12) heals drift in both directions and reports it.
  - **The fold runs at most about 2 s a minute,** in batches of 10,000 deltas.
  - **A count below zero is reported at most once every 15 minutes per process.**
  - **The os is read by one pair of SQL functions,** `cis_rule_counts_os_id` and `cis_rule_counts_os_version`, shared by the triggers, the reconcile and `CisPlatformCounts`, and checked against `CisRules::Evaluator` over edge cases. That check found that `[:space:]` missed Ruby's other blank characters (a no-break space, for example), so the id test now lists Ruby's white space itself. #412 then fixed its own copies the same way (`CisRules::Evaluator::PRESENT_SQL`, a4731481); the os-id function uses that bracket verbatim, and `spec/models/cis_rule_counts_os_spec.rb` checks it.
  - **The recount runs with sorting off and 64 MB of work memory,** only in its own transaction. The planner estimates tens of millions of groups where there are about 150, and its disk sort took 13 to 23 s.
- **Specs:**
  - `spec/models/cis_rule_counts_spec.rb` compares the kept counts with `CisPlatformCounts.scan` after every step of a walk through UB-CIS-SKIP's states and three random fleets, before and after each fold. It also compares what both pages show, and the version page's count as read before #415. It covers the rebuild-during-backfill interleaving, the reconcile, the rebuild's retries and the drift report's limit.
  - `spec/services/cis_rule_counts_concurrency_spec.rb` covers, on committed transactions:
    - a fold beside an open evaluation;
    - a move and a count, in either order;
    - the backfill beside an evaluation, and beside a rebuild;
    - `differences` and the reconcile with a write committed between their reads;
    - a rebuild that gives up;
    - two folds at once.
  - `spec/models/cis_rule_counts_os_spec.rb` checks the os functions against `CisRules::Evaluator`.
  - `spec/db/create_cis_rule_counts_spec.rb` covers the migration and the jobs.
  - Twenty-six mutants fail them: sixteen from #415 and ten from the review's fixes. One more mutant, re-reading the cursor after waiting, survived because that code was dead, so the code was removed.

## Measured (#415)

`bin/benchmark seed --hosts 100000 --package-hosts 100`, `ub_cis_skip.rb prepare` (every even host Ubuntu 26.04, both starter files, 144 rules), `ub_cis_counts.rb fill` (7,200,071 results); a 2-CPU container shared with other work (another suite ran for part of it), PostgreSQL 16 with 512 MB of shared buffers. Medians; wall times are rough.

| | Before (#412's code, same database) | After |
|---|---|---|
| Rules list (`RuleList#all_rows`) | 3,282 to 4,172 ms | 13 to 27 ms (the counting statement alone 1.2 ms; 7.4 ms with 24,480 deltas not folded) |
| A version page's count | 909 to 1,256 ms | 0.6 ms (2.0 ms with deltas not folded) |
| `cis_rule_fleet_counts` | | 146 rows (one version a rule, one platform a rule's hosts); its size depends on rules, versions, platforms and results, not on hosts |
| While the backfill runs (fallback to `cis_results`) | | rules list 2.9 s, version page 294 ms (the version page no longer scans every result naming the version) |

Keeping the counts, on 2,000 hosts in 154 chunks (`evaluate`, 4 rounds, triggers on and off alternately; the wall-time difference is within the machine's noise, so the time inside the trigger functions is the figure to use):

| | Inside the triggers | Share of the run |
|---|---|---|
| First evaluation (every row inserted), 26 to 28 ms a host | 16.4 ms a chunk | 4.4% |
| Re-evaluation with nothing changed, 15 to 16 ms a host | 1.5 ms a chunk (an update that moves no key appends nothing) | 0.7% |
| A host's os change (its 71 results move key) | 1.2 ms (3.8 ms a host against 2.3 ms without) | |
| Fold | a first evaluation appended 222 deltas a chunk; folding them took 0.3 ms a chunk | |
| Backfill / `rules:rebuild_counts` | 100,001 hosts in 501 batches of 200: 11.7 to 21.7 s (about 23 to 43 ms a batch holding its hosts); about 23,000 to 43,000 hosts fit in the migration's 5 s | |
| Daily reconcile (`reconcile!`, review of #424; re-review: the recount used 5.8 to 6.7 s of backend CPU and the out-of-date key query 1.75 s, so 6 to 8 s idle and 12.2 s at load average 7 to 8; about 60 to 80 s at a million hosts, from the CPU time) | 4.8 s with nothing to heal (median of 3, 4.7 to 5.8); 3.6 s healing 1,000 host keys and 292 counts; 0 differences afterwards. Load average 4 to 7 from other work. Of it: finding out-of-date host keys 0.85 s, the recount about 3.7 to 4.4 s (13.7 to 22.8 s with the planner's own sort) | |

A million hosts waits for UB-SEED and UB-ACCEPT. The kept tables do not grow with hosts, so the readers should stay where they are; the backfill grows linearly (about 2 to 4 minutes, extrapolated).

## Open questions

None.
