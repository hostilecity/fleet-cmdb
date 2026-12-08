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

## Open questions

None.
