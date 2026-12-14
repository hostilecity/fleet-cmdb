# ADR 0037: Per-rule fleet counts kept as appended deltas, folded every minute

- Status: Proposed (#415; owner approval needed). The daily reconcile was decided by the owner on 2026-12-12 (review of #424).
- Decision issue: #415 (UB-CIS-COUNTS)
- Requirements: `FR-2.2`, `NFR-3`; amends [ADR 0026](0026-dashboard-summaries-and-keyset-pages.md)'s rejection of incremental counters for this one table

## Context

The rules list counts every rule's results across the fleet on every view, and a version page counts one rule's. Both scanned `cis_results`: 1.1 to 1.6 s at 100,000 hosts before UB-CIS-SKIP and 2.8 to 2.9 s after it, about 11 to 30 s at a million hosts ([UB-CIS-COUNTS](../backlog/specs/ub-cis-counts.md), re-review of #412). The brief's scale rule allows no per-view scan of findings at a million hosts.

ADR 0026 keeps per-host summaries by recounting each changed host at commit, and rejected incremental counters because "a missed or doubled change drifts for ever". A per-host recount does not fit here: the counts are per rule across the whole fleet, so a recount at commit would rewrite rows every evaluation chunk shares, which is the hot row ADR 0026 also rejects.

## Decision

- **Three tables.** `cis_rule_count_hosts`: each host's key as last counted (in the fleet, the os-release `id` and `version_id` of its inventory as the evaluator reads them, whether it has sent a config report). `cis_rule_count_deltas`: append-only plus-or-minus counts. `cis_rule_fleet_counts`: the folded counts per (rule, rule version, os id, os version, reported, result), about rules x versions x platforms x results rows; a row with no rule counts the fleet's hosts on that platform. The platform is stored as its two text values rather than a `cis_platforms` id: the tables are small, so a key table would only add an insert race.
- **Triggers write deltas, whichever code writes the rows.** A statement trigger on `cis_results` (insert, update, delete, with transition tables) appends minus one per old row and plus one per new row under the host's key, summed per key, and nothing for an update that changes no key (a re-evaluation with nothing new). Row triggers with `WHEN` clauses on `hosts` (insert, and entering or leaving `retired`), `host_inventories` (insert, delete, a change of `os`) and `host_configs` (insert, delete) call `cis_rule_counts_sync`, which moves a host and its results from the old key to the new one when the key changed. Heartbeats, reports with the same os, and every config report after the first call nothing.
- **Row locks keep a move and a count from passing each other.** The results trigger takes the hosts' key rows `FOR SHARE` before reading their keys; a move takes them `FOR UPDATE` first and reads the results in a later statement. Every app writer already holds the host row first (AgentHostLock, the evaluator's chunks, the prune), so these locks add no wait there. Once every host has a key row they also keep a bulk SQL writer right. During the backfill or a rebuild they do not: the results trigger leaves out a host with no key row yet, and the backfill's sync, holding the host row, cannot see a writer's uncommitted rows if that writer does not hold it too. So a bulk SQL writer of results must not run during a backfill or rebuild (review of #424); the daily reconcile heals one that did.
- **The backfill's cursor row is its one source of truth** (review of #424). Each batch takes it `FOR UPDATE`, counts the hosts after it, and moves it on; only a batch that holds it and finds no host after it deletes it. A rebuild locks the cursor's table first and resets it, so a backfill running at the time restarts from the rebuild's cursor instead of ending early and leaving hosts uncounted. Lock order everywhere: the cursor, the folded counts, the key rows, the deltas.
- **A fold every minute** (`CisRuleCountsFoldJob`, realtime queue, about 2 s at most a run: the realtime worker has one thread): in transactions of at most 10,000 deltas, oldest first, it deletes them and adds them into `cis_rule_fleet_counts` in one statement. It takes `cis_rule_fleet_counts` in `SHARE ROW EXCLUSIVE` mode, which only another fold or a rebuild takes, so folds run one at a time and never wait for an evaluation.
- **Readers add the deltas not folded yet** in one statement, so the counts are never behind the results and a fold never shows a delta twice or not at all. A reader that finds the backfill unfinished, or any count below zero, counts from `cis_results` as before (and reports the drift, at most once every 15 minutes per process), so a partial or drifted count is never shown.
- **A daily reconcile answers ADR 0026's "a missed or doubled change drifts for ever"** (owner decision 2026-12-12, from the review of #424). `CisRuleCountsReconcileJob`, on the `evaluation` queue, runs as follows:
  - It syncs every host whose key row is missing or out of date, in the backfill's batches.
  - In one `REPEATABLE READ` snapshot, it compares the kept counts, including the deltas not folded yet, with a count from `cis_results`. It appends the difference (recount minus kept) as correction deltas. This is sound because deltas add up in any order, and the deltas of transactions that commit after the snapshot describe only their own changes.
  - It reports any correction to the log and Sentry.

  The `SHARE` lock waits at most 2 s, set in the snapshot's own transaction before the lock and the snapshot. Out-of-date hosts whose rows stay locked are skipped slice by slice, and left out of that run's correction until their key is synced, so their rows are never counted twice. While a backfill is pending, the reconcile enqueues `CisRuleCountsBackfillJob` again, so a backfill whose job died resumes within a day (review of #424).

  So drift in either direction, an undercount included (the direction that makes the fleet look safer), lasts at most a day and is always reported. It takes `SHARE` on the cursor's table, so a rebuild never interleaves with it. While a backfill is pending it does nothing.
- **Safety net besides:** `bin/rails rules:check_counts` compares the counts with a count from `cis_results` in one snapshot; `rules:reconcile_counts` runs the reconcile now; `rules:rebuild_counts` empties the tables and counts again, readers counting from `cis_results` meanwhile, and waits at most 2 s a try for the tables (5 tries), so evaluations never queue behind it for longer; `TRUNCATE` is refused on the tables the counts are built from or kept in. Specs keep the count from `cis_results` (`CisPlatformCounts.scan`) as the oracle over every state UB-CIS-SKIP covers and random fleets.

Rejected:
- Recounting each changed host at commit, as ADR 0026 does: the counted rows are shared by the whole fleet, so every chunk would wait on them.
- Counter rows updated in place by the triggers: parallel evaluation chunks would wait for each other on the same rows.
- A per-platform host-count table, an integer platform key, or a cache (#412's options a, b, c): each still scans every result per view, or hides that it does.
- A materialized view: stale between refreshes, and a refresh reads every result.

## Consequences

- The rules list and a version page read a table of a few hundred to a few thousand rows (146 on the 100,000-host benchmark fleet), flat in fleet size: about 15 ms for the rules list and under a millisecond for a version page's count, against 3 to 4 s and about 1 s ([UB-CIS-COUNTS](../backlog/specs/ub-cis-counts.md#measured-415)).
- Every write that changes a result's key appends a few rows; evaluation with nothing changed appends nothing. Measured at 100,000 hosts: 4.4% of a first evaluation is spent in the triggers (16 ms a chunk), 0.7% of a re-evaluation with nothing new, 1.2 ms a host's os change, and a fold costs 0.3 ms a chunk.
- Counts are only as right as every write is seen, and drift lasts at most until the next daily reconcile.
  - The reconcile reads every result once, so its cost scales with results, not hosts. At 100,000 hosts with 7.2 million results:
    - the recount used 5.8 to 6.7 s of backend CPU, and finding out-of-date keys took 1.75 s, so it is about 6 to 8 s on an idle box;
    - it took 12.2 s at load average 7 to 8, and 3.6 to 4.8 s in one earlier, lighter-loaded run (re-review of #424).

    A million hosts' worth (about 72 million results) should take about 60 to 80 s (extrapolated from the CPU time). That is fine for a daily job on the `evaluation` queue; UB-ACCEPT measures it.
  - A restore or load with triggers off (`session_replication_role = replica`, `pg_restore --disable-triggers`), or a host deleted with triggers off, is healed by the next reconcile, or at once by `rules:reconcile_counts`. A load that rewrote much of the fleet is better rebuilt with `rules:rebuild_counts`.
  - A count below zero makes the pages fall back on their own until it is healed. A backup restored with `ops/backup/restore.sh` holds the tables as they were, matching the rest of the dump.
- During the backfill after the upgrade, and during a rebuild, the pages count from `cis_results` as before, at the old cost.
