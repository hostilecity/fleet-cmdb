# ADR 0037: Per-rule fleet counts kept as appended deltas, folded every minute

- Status: Proposed (#415; owner approval needed)
- Decision issue: #415 (UB-CIS-COUNTS)
- Requirements: `FR-2.2`, `NFR-3`; amends [ADR 0026](0026-dashboard-summaries-and-keyset-pages.md)'s rejection of incremental counters for this one table

## Context

The rules list counts every rule's results across the fleet on every view, and a version page counts one rule's. Both scanned `cis_results`: 1.1 to 1.6 s at 100,000 hosts before UB-CIS-SKIP and 2.8 to 2.9 s after it, about 11 to 30 s at a million hosts ([UB-CIS-COUNTS](../backlog/specs/ub-cis-counts.md), re-review of #412). The brief's scale rule allows no per-view scan of findings at a million hosts.

ADR 0026 keeps per-host summaries by recounting each changed host at commit, and rejected incremental counters because "a missed or doubled change drifts for ever". A per-host recount does not fit here: the counts are per rule across the whole fleet, so a recount at commit would rewrite rows every evaluation chunk shares, which is the hot row ADR 0026 also rejects.

## Decision

- **Three tables.** `cis_rule_count_hosts`: each host's key as last counted (in the fleet, the os-release `id` and `version_id` of its inventory as the evaluator reads them, whether it has sent a config report). `cis_rule_count_deltas`: append-only plus-or-minus counts. `cis_rule_fleet_counts`: the folded counts per (rule, rule version, os id, os version, reported, result), about rules x versions x platforms x results rows; a row with no rule counts the fleet's hosts on that platform. The platform is stored as its two text values rather than a `cis_platforms` id: the tables are small, so a key table would only add an insert race.
- **Triggers write deltas, whichever code writes the rows.** A statement trigger on `cis_results` (insert, update, delete, with transition tables) appends minus one per old row and plus one per new row under the host's key, summed per key, and nothing for an update that changes no key (a re-evaluation with nothing new). Row triggers with `WHEN` clauses on `hosts` (insert, and entering or leaving `retired`), `host_inventories` (insert, delete, a change of `os`) and `host_configs` (insert, delete) call `cis_rule_counts_sync`, which moves a host and its results from the old key to the new one when the key changed. Heartbeats, reports with the same os, and every config report after the first call nothing.
- **Row locks keep a move and a count from passing each other.** The results trigger takes the hosts' key rows `FOR SHARE` before reading their keys; a move takes them `FOR UPDATE` first and reads the results in a later statement. Every writer the app has already holds the host row first (AgentHostLock, the evaluator's chunks, the prune), so these locks add no wait there; they keep a bulk SQL writer right too.
- **A fold every minute** (`CisRuleCountsFoldJob`, realtime queue): in transactions of at most 50,000 deltas, oldest first, it deletes them and adds them into `cis_rule_fleet_counts` in one statement. It takes `cis_rule_fleet_counts` in `SHARE ROW EXCLUSIVE` mode, which only another fold or a rebuild takes, so folds run one at a time and never wait for an evaluation.
- **Readers add the deltas not folded yet** in one statement, so the counts are never behind the results and a fold never shows a delta twice or not at all. A reader that finds the backfill unfinished, or any count below zero, counts from `cis_results` as before (and reports the drift), so a partial or drifted count is never shown.
- **Safety net:** `bin/rails rules:check_counts` compares the counts with a count from `cis_results`; `rules:rebuild_counts` empties the tables and counts again, readers counting from `cis_results` meanwhile; `TRUNCATE` is refused on the tables the counts are built from or kept in. Specs keep the count from `cis_results` (`CisPlatformCounts.scan`) as the oracle over every state UB-CIS-SKIP covers and random fleets.

Rejected:
- Recounting each changed host at commit, as ADR 0026 does: the counted rows are shared by the whole fleet, so every chunk would wait on them.
- Counter rows updated in place by the triggers: parallel evaluation chunks would wait for each other on the same rows.
- A per-platform host-count table, an integer platform key, or a cache (#412's options a, b, c): each still scans every result per view, or hides that it does.
- A materialized view: stale between refreshes, and a refresh reads every result.

## Consequences

- The rules list and a version page read a table of a few hundred to a few thousand rows (146 on the 100,000-host benchmark fleet), flat in fleet size: about 15 ms for the rules list and under a millisecond for a version page's count, against 3 to 4 s and about 1 s ([UB-CIS-COUNTS](../backlog/specs/ub-cis-counts.md#measured-415)).
- Every write that changes a result's key appends a few rows; evaluation with nothing changed appends nothing. Measured at 100,000 hosts: 4.4% of a first evaluation is spent in the triggers (16 ms a chunk), 0.7% of a re-evaluation with nothing new, 1.2 ms a host's os change, and a fold costs 0.3 ms a chunk.
- Counts are only as right as every write is seen. A restore or load with triggers off (`session_replication_role = replica`, `pg_restore --disable-triggers`), or a host deleted with triggers off, needs `rules:rebuild_counts`; a count below zero makes the pages fall back on their own. A backup restored with `ops/backup/restore.sh` holds the tables as they were, matching the rest of the dump.
- During the backfill after the upgrade, and during a rebuild, the pages count from `cis_results` as before, at the old cost.
