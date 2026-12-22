# Scale benchmark

`server/bin/benchmark` measures what the server costs per agent request, per job run, and per dashboard page view, on a database seeded with a fleet far larger than the homelab. It answers "what breaks first, and when" with numbers that can be re-run after a change. The fleet simulator (`bin/simulate-fleet`, [fleet-simulator.md](fleet-simulator.md)) remains the NFR-3 acceptance check; the benchmark is for scale work.

It is development and test tooling only: every command refuses to run in production, and the application never loads it (`script/benchmark/` is outside autoloading).

## Procedure

Use a database of its own, so a seed never touches development data. From `server/`:

```sh
export DATABASE_URL=postgres:///cmdb_bench QUEUE_DATABASE_URL=postgres:///cmdb_bench_queue \
       CACHE_DATABASE_URL=postgres:///cmdb_bench_cache CABLE_DATABASE_URL=postgres:///cmdb_bench_cable
bin/rails db:create db:schema:load

bin/benchmark seed --hosts 100000 --package-hosts 10000   # about 7.5 GB and 15 minutes on 2 CPUs (before #196)
# or, with the package hosts spread over 1,500 distinct package sets that share most of their chunks (ADR 0028):
bin/benchmark seed --hosts 20000 --package-hosts 5000 --package-variants 1500
# or a mixed fleet (UB-SEED): half the hosts Ubuntu 26.04 LTS, and 10% of those with Ubuntu Pro (esm-infra and esm-apps):
bin/benchmark seed --hosts 100000 --package-hosts 10000 --ubuntu-share 50 --pro-share 10
bin/benchmark queries                                     # statements, rows, and time per agent request
bin/benchmark explain                                     # EXPLAIN (ANALYZE, BUFFERS) of the hot paths
bin/benchmark jobs                                        # per-host cost of the fleet-wide jobs
```

For the HTTP load test, start a production-mode server on the same databases in another terminal (production settings, eager loading, quiet logs; one Puma process unless `WEB_CONCURRENCY` is set), then run the load from the first:

```sh
# Production's database.yml names the role cmdb; put your own role in each of the four URLs, for example
# postgres://YOUR_ROLE@%2Fvar%2Frun%2Fpostgresql/cmdb_bench for a local socket.
RAILS_ENV=production RAILS_LOG_LEVEL=warn SECRET_KEY_BASE=<64 characters> FLEET_ENCRYPTION_KEY=<32 or more> \
  FLEET_DASHBOARD_HOST=fleet.example.com FLEET_AGENT_HOST=agent.example.lan GOOGLE_CLIENT_ID=x GOOGLE_CLIENT_SECRET=y \
  DATABASE_URL=... QUEUE_DATABASE_URL=... CACHE_DATABASE_URL=... CABLE_DATABASE_URL=... PORT=3001 bundle exec puma -C config/puma.rb

bin/benchmark load --url http://127.0.0.1:3001 --agent-host agent.example.lan --kind heartbeat --threads 8 --duration 30
bin/benchmark load --url http://127.0.0.1:3001 --agent-host agent.example.lan --kind mix --threads 8 --duration 60 --warm
```

`load` checks that every host it will send as (`--first-host`, `--load-hosts`) has a seeded credential. A seeded host's inventory is a copy of the template's, so its first inventory report writes a snapshot; `--warm` sends each host that first report before the run, untimed, so `inventory` and `mix` runs measure steady reports.

`bin/benchmark --help` lists every option. Reset with `bin/rails db:schema:load` before seeding again, and drop the databases when done (`bin/rails db:drop`).

## What each command does

| Command | Measures |
|---|---|
| `seed` | Needs an empty database. Creates one template host through the real API and jobs (heartbeat, inventory, config and package reports, CIS evaluation, vulnerability matching, with the simulator's Phase 2 rules and advisories), then copies its rows in SQL to `--hosts` hosts, with history spread over 1.2 retention windows so pruning has work to do. A third of the hosts are "stable": all their inventory snapshots are older than the window. The history tables are partitioned by time (ADR 0027): the seed creates the partitions for the past it writes into and stores each row as received (`stored_at` = `received_at`), so retention finds partitions to drop, as on a server that has run that long. Prints each table's rows and bytes per row, the figures to extrapolate from. **A mixed fleet** (UB-SEED, ADR 0036): `--ubuntu-share PERCENT` makes that share of the hosts Ubuntu 26.04 LTS, and `--pro-share PERCENT` that share of the Ubuntu hosts Ubuntu Pro with `esm-infra` and `esm-apps` (Amendment 1). The seeded fleet then has two template distributions (three templates with Pro): each is built through the API (Ubuntu's os-release and kernel, the minimal 26.04 container listing UB-SPIKE captured, container-only (from the UB-SPIKE container run; a server VM has several hundred packages more), plus a kernel pair from the archive and the simulated packages with Ubuntu versions, Ubuntu's simulated advisories, its own CIS results and matching profile) and its hosts are copied from it. Host *i* is Ubuntu when *i* × share / 100 steps up at *i*, so every prefix (the package hosts too) has the share and 50 makes the even hosts Ubuntu; the Debian template is host 0 and each other template the first host of its distribution. The seed says what the code does not have yet: until UB-CIS a Ubuntu host's CIS results are all not applicable, until UB-PRO a Pro host is matched on `Ubuntu:26.04:LTS`, and until UB-TRIAGE-RULES and UB-PRO the Pro-only findings are triaged Low risk where ADR 0036 makes them Needs attention (N3). An upgraded package in a Ubuntu variant set is a Ubuntu rebuild (`ubuntu0.1` to `ubuntu0.2`, or `build1`), not Debian's `+b1`. With no share the seed is exactly what it was before (a spec compares every table's rows). Package hosts point at the template's package set, or with `--package-variants N` at N sets derived from it (each upgrades 1 to 12 of its sources to one newer version and adds up to 2 of 20 tools; ADR 0028's prototype), and so do their snapshots. `--advisories-per-source N` imports N more simulated advisories for each of the simulator's 300 source packages before the template is matched, one in twenty with a fix, each naming a made-up CVE id (`CVE-2099-...`, for the triage probes; with a Ubuntu share, the same again for `Ubuntu:26.04:LTS` under the same CVE ids): 5 gives the template 4,450 open findings, near a real Debian 13 host's (the vulnerability triage slices measure with it, VT-EPIC); 0, the default, keeps the simulator's 450. |
| `queries` | Each seeded host sends its own distribution's reports (a mixed seed records its shares on the Debian template's tags). Each agent request in process through the whole Rails stack, for `--samples` hosts: wall and SQL time (median, p99), statements, rows, request and response bytes. `--verbose` lists the statements, so a review can see a new one. |
| `explain` | Runs each hot path (liveness, fleet list, compliance, the distribution filter on both and the Data sources host counts (UB-DASH), the Risk page, task list, audit log, retention, advisory re-matching, CIS evaluation, vulnerability matching, the packages and vulnerabilities tabs, task jobs, host page) in a rolled-back transaction, and prints EXPLAIN (ANALYZE, BUFFERS) for every statement it sent. Sequential scans of large tables are flagged: those statements grow with the fleet. |
| `jobs` | Times the jobs whose cost grows with the fleet (median, min, max of `--repeat` runs) and the cost per host, chunk, or row. CIS evaluation and matching run once untimed first: the seed leaves findings that the first run reopens, and the first matching run matches the chunks. Matching is timed as host transitions (per host), every chunk matched again (per chunk), and an advisory import of one changed source: its chunks matched again (per chunk) and the whole re-match with the transitions of the hosts on them (per affected host). On a mixed seed the chunk and import lines come once per matching profile the hosts use, the import changing a source in that profile's ecosystem only, so a Ubuntu import's lines show it touches no Debian chunk (UB-MATCH). The triage probes (VT-BUCKETS) time, rolled back, a KEV listing of one CVE every package host has (the base of its verdicts, per chunk, then the run's re-triage of its hosts, per affected host), the base of 100 changed tracker CVEs (per CVE), every verdict's base again (per verdict), and `host_compliance_counts` (per package host). Retention is timed twice, rolled back: the row deletes (`Retention.prune!`: tables that are not partitioned, and a converted table's legacy partition) per row, and dropping the partitions past the window (`Retention.retire!`) per partition, with a line saying how many partitions, rows, and kept rows moved forward. |
| `load` | Closed-loop HTTP load, each request as the next seeded host: throughput, p50, p90, p99, status counts, payload sizes, and what the database did during the run: commits and rows written; for `hosts` and `host_liveness`, the updates, their HOT share, dead tuples, and how much the table and its indexes grew; and the write-ahead log the run made in the benchmark database (read back with `pg_walinspect`, which needs a superuser; other databases on the server are left out), by relation. `--kind mix` sends the default intervals' proportions (per agent per hour: 60 heartbeats, 120 task polls, 4 inventory reports, and one config and one package report every 6 hours). |

**CIS results on a mixed fleet (#406).** `bin/rails runner script/benchmark/ub_cis_skip.rb prepare|evaluate|readers|prune|reset`, after a seed: `prepare` gives every host with an even id Ubuntu 26.04's os-release (until UB-SEED, #401, gives the seed an Ubuntu share) and imports both starter rule files; `evaluate` times a first evaluation of every host and a steady sample; `readers` times the rules list's counts and a version page's; `prune` times deleting the rows the evaluator no longer keeps. Each runs on the code before #406 too (prune excepted), so one database measures both.

**Per-rule fleet counts (#415).** `bin/rails runner script/benchmark/ub_cis_counts.rb fill|readers|evaluate|os`, after a seed and `ub_cis_skip.rb prepare`: `fill` evaluates one Debian and one Ubuntu host, copies their results to every host of the same platform with triggers off, and times `rules:rebuild_counts` (what the upgrade's backfill does); `readers` times the rules list and a version page from the kept counts, folded and with a 2,000-host evaluation's deltas not folded, and from `cis_results` (the fallback during a backfill); `evaluate` times a first evaluation and a re-evaluation of 2,000 hosts with the count triggers on and off, the time spent inside the trigger functions (`track_functions`), and the fold of a first evaluation's deltas; `os` times a host's os change, whose results move key; `reconcile` times the daily reconcile with nothing to heal and with drift made by hand (100 counts and 1,000 host keys). Results in [UB-CIS-COUNTS](../backlog/specs/ub-cis-counts.md). A seed loaded with `session_replication_role = replica` needs `rules:rebuild_counts` afterwards, as it needs `compliance_summaries:rebuild`.

## Reading the results

- **Per request, not per run.** Statement counts and rows per request are exact and do not depend on the machine; times do. Compare times only between runs on the same machine with nothing else running, and repeat them (the median of three is the figure to quote).
- **Extrapolating.** A request's cost is per host and does not grow with the fleet when every statement is an index lookup. A statement that `explain` flags as a sequential scan, or a job whose time per host is constant, grows linearly: multiply by the fleet size. Request rates scale with the fleet on the default intervals: 1,000,000 agents send about 16,700 heartbeats and 33,300 task polls a second.
- **The seeded data.** Every host is a copy of its distribution's template, so data is more uniform than a real fleet (one or two distributions, the same 800 or 930 packages unless `--package-variants` spreads them). Findings and package snapshots exist only for the first `--package-hosts` hosts, to stay within a few gigabytes; extrapolate their tables from the bytes per row. Package storage (ADR 0028) grows with distinct chunks, not hosts: divide the package tables by the package hosts only for the seed's own distribution.

## Reference results

From the scale assessment (November 2026): a container with 2 CPUs and 7 GB of memory, PostgreSQL 16 with its default settings (128 MB of shared buffers), other test suites running at the same time, `main` at the time. Times are medians; treat them as rough.

| What | Result at 100,000 hosts |
|---|---|
| Seed (`--hosts 100000 --package-hosts 10000`) | 14 minutes, 7.5 GB |
| Heartbeat, in process | 11 statements, 6 rows, SQL about 7 ms |
| Heartbeat over HTTP, one Puma process with 3 threads | about 95 requests a second, p99 100 ms; 8.4 ms of Ruby CPU and 2.5 ms of PostgreSQL CPU a request |
| Task poll over HTTP | about 115 requests a second; 7.3 ms of Ruby CPU and 2.4 ms of PostgreSQL CPU |
| Default-interval mix over HTTP | about 110 requests a second a process, so about 2,100 agents a Puma process |
| Package report (800 packages, gzip) | about 53 ms of Ruby CPU, half of it JSON Schema validation |
| Fleet list (`/hosts`), database time | 31 s (every host on one page, with compliance counts) |
| Compliance (`/compliance`), database time | 29 s |
| Liveness evaluation | 0.1 s a minute when nothing changes; 12.6 s when every host goes offline at once |
| CIS evaluation | 32 ms a host (development mode) |
| Vulnerability matching | 71 ms a host (development mode) |

### Retention by partition (#195, ADR 0027)

The same container, PostgreSQL 16, other suites running (load 4 to 6), so times are rough. Seed `--hosts 20000 --package-hosts 2000 --receipts 60 --audit-entries 10` (2 GB). The seed ran with `PGOPTIONS="-c session_replication_role=replica"`, which turns off every trigger and foreign key check while it copies rows (the compliance-summary triggers make the bulk copies 2 to 3 times slower, roughly linearly: the review of #239 measured 19.1 s against 8.0 s for 8,000 hosts × 40 rules); the history tables' rows are the same either way. `bin/benchmark jobs --only retention`, medians of 3, rolled back:

| What | Before (rows deleted, `main`) | After (partitions dropped) |
|---|---|---|
| Expired history | 3,642,179 rows deleted in 16.1 s (0.004 ms a row), plus their vacuum | 334 partitions (3,488,841 rows) dropped in 4.1 s, 12 ms a partition, 6,667 kept rows moved forward; 60,000 resolved findings still deleted by row (1.2 s) |
| A converted database (the same seed migrated) | | The five migrations took 15 s in all; the legacy partitions are retired once, one window after the upgrade: 4 million rows in 5.5 s, most of it moving each host's newest snapshots and status event forward (62,000 rows) |
| A report's duplicate check | unique index lookup | 0.15 to 0.19 ms over 12 receipt partitions (2 ms to plan the first time in a connection) |

A day's retirement in the steady state is one receipt partition of each type and, once a week, one partition of each weekly table: a few catalog operations whatever the fleet size.

### Package sets and per-chunk matching (#196, ADR 0028)

`seed --hosts 20000 --package-hosts 5000`, before on `main` (every package host the template's 800 packages) and after with `--package-variants 1500` (1,499 distinct sets, 859 chunks, 13,954 chunk entries). Same container, other suites running, development mode; times are rough, sizes exact. This is the favourable case, a template fleet; a hand-managed fleet, where most sets are distinct, is not measured. The findings' 306 bytes a row are those of a fresh database: an upgraded one keeps its wider rows until the table is rebuilt (docs/operations/upgrades.md).

| What | Before | After |
|---|---|---|
| Package lists and snapshots, per package host | 209 KB (`host_packages` 175 KB, JSON snapshots 34 KB) | 2.2 KB (sets 0.7 KB, chunk entries 0.5 KB, snapshot rows 0.9 KB) |
| Findings, per package host (450 each) | 173 KB (380 B a row) | 138 KB (306 B a row; lifecycle and `last_*`) |
| Vulnerability matching, per host | 122.5 ms (each host's own packages) | 6.7 ms (transitions from chunk verdicts); 1.7 ms per chunk to match a chunk again |
| Advisory import, one changed source (5,001 affected hosts) | 164 s, 32.9 ms per host | 0.08 s to match its 21 chunks again; 39.5 s with every affected host's transitions, 7.9 ms per host |
| Package report, 5 packages upgraded (in process) | 13 statements, 824 rows, SQL p50 57 ms | 12 statements, 10 rows, SQL p50 27 ms |
| Packages tab, one page (page 9; search "lib" page 2) | 5.8 ms; 1.3 ms | 4.6 ms; 3.0 ms |
| A host's open findings with their details (450) | 9.9 ms | 7.3 ms |

### Fix counts on the summaries (#256, VT-FIXABLE)

The same container, PostgreSQL 16, its default settings. Seed `--hosts 100000 --package-hosts 1500 --advisories-per-source 5` with triggers off, then `compliance_summaries:rebuild`: 6.68 million findings (1.93 GB), 4,450 open findings per package host, 650 of them with a fix. The seed's step that resolves "a fifth" of the findings resolves whole hosts when `--package-hosts` is a multiple of 5 (300 hosts here), so only hosts with open findings were sampled. Medians over 50 such hosts, each the median of 5 runs; other suites were running for part of it, so the ranges are of three runs.

| What | Before (`host_compliance_counts` v01) | After (v02) |
|---|---|---|
| The counts of one host | 4.0 to 5.0 ms | 4.9 to 5.2 ms |
| The counts of 50 hosts in one call (as a flush or the recount job batches them) | 193 to 202 ms | 260 to 318 ms |
| `host_compliance_summaries_refresh` of one host (lock, count, compare) | | 7.0 to 7.9 ms |
| Migration `20261120256001` (summary columns, functions) | | 18 ms; nothing is rewritten |
| Migration `20261120256002` (recount every host; 100-host batches since the re-check of #267) | | 25 to 27 s for 100,001 hosts (1,201 with open findings): run inline, since its estimate was 77 s (counted in 1.2 s) |
| One recount batch: 100 hosts with 3,560 open findings each (how long a flush for them can wait) | | 0.78 to 0.86 s |
| `compliance_summaries:recount_fixes` (the upgrade step), then the migration on restart | | 22.8 s; the migration then finds nothing left (14 ms) |
| `compliance_summaries:rebuild` | | 51 to 73 s |

The extra cost is about 1 ms a host with thousands of open findings (the distinct count of packages with a fix), paid only for hosts whose counts a transaction changed. `bin/benchmark explain` after: `/compliance` 5 statements, 113 to 134 ms; `?fix=available` and `?fix=available&vuln=high` 6 statements, 61 to 83 ms for both pages and the filtered count (the count reads the summaries, as the other filters' counts do); the recount probe 11.5 ms; the Vulnerabilities tab 10 statements as before, 89 ms, with the state and fix chips one grouped count of 5 ms; the tab filtered by `?fix=available` and `?fix=none` 41 ms for both pages.

### Exposure scores on the summaries (#262, VT-SCORES)

The same container (2 CPUs shared with other work, more loaded than for #256, so every figure here is about twice #256's), PostgreSQL 16 defaults. Seed `--hosts 100000 --package-hosts 1500 --advisories-per-source 5` (history options at 1): 1,201 hosts with 3,560 to 4,450 open findings each. The seed puts every finding in F1 or L5, so the 200 hosts measured had their findings rewritten to a realistic mix (about 650 Fix available with 30 K1, 50 Needs attention with KEV and listeners, 1,600 Low risk, 2,100 Ignorable): tier Known exploited, 4,900 to 6,200 points, about 250 work items each.

| What | Before (`host_compliance_counts` v03) | After (v04) |
|---|---|---|
| The counts of 200 hosts in one call, per host (median of 5, three rounds) | 11.6 to 11.9 ms | 16.0 to 17.9 ms |
| `host_compliance_summaries_refresh` of the same 200 hosts, writing nothing | | 2.7 to 3.6 s |
| One package host's recount (`bin/benchmark explain`): counts, then refresh | | 12.4 ms, then 14.8 ms |
| Fleet list sorted by exposure and by work, first and second page each (`explain`) | | 10 statements, 4.9 ms in all; each page an index read of 101 rows |
| `compliance_summaries:check` over 100,001 hosts | | 75 s, no drift |
| Migration `20261123262002`'s recount (`ComplianceFixRecount` on `compliance_score_recounts`) | | 53 s for 100,001 hosts; its estimate was 77 s with the fix counts' rates, about 2.5 minutes with its own (20 microseconds a finding, review of #305 N2), so the upgrade step |
| `20261123262002` writing each finding's listener in SQL (review of #305, S2): 1,501 hosts with evidence in force naming 40 packages each (20 network), 5.34 million open findings, separate seed of 20,000 hosts | | 288,240 findings written in 27 s, 18 ms a host with its commit and summary recount; run again, nothing to write, 3.6 s |

v04 reads a host's open findings once and groups them two ways in that pass (by advisory and by source package); a first version that scanned them twice cost twice v03. VT-FIXABLE's three columns are no longer counted, which saved about 2 ms a host. The extra 4 to 6 ms a host (+40%) is paid only for hosts whose counts a transaction changed, about 1.5 thread-hours per million recounts. The Compliance page's `?bucket=` filter, like its severity filters, reads the summaries without an index (32 ms here, a sequential scan of 100,001 narrow rows); the fleet-wide totals were already one sum over them. Requests in development mode against this seed (median of 5): `/` 277 ms, `/?sort=exposure` 253 ms, `/?sort=work` 269 ms, `/compliance` 279 ms, `/compliance?bucket=attention` 329 ms, a Known exploited host's Vulnerabilities tab 322 ms (294 KB), its Overview 81 ms. In headless Chrome at 1,280 px the fleet list's table is 1,166 px wide in its 1,166 px frame (1,291 px before the Exposure cell's lines were split); axe-core 4.14 reports no violations on `/`, `/?sort=exposure`, `/compliance`, the tab, and the Overview, at 1,280 and 390 px.

### Risk page (#263, VT-RISK-PAGE)

The same container (2 CPUs shared with other work), PostgreSQL 16 defaults. Seed `--hosts 100000 --package-hosts 1500 --advisories-per-source 5`: 1,501 hosts with 3,560 open findings each, 520 of them in Fix available. The quick wins read only the open Fix available findings. So every other host was then given its own share of the template's Fix available findings in SQL: about 87 each, with one source package in 187 as K1. That makes 11.46 million open Fix available findings on 99,701 hosts, more than the 78 a host on the epic's example host. Findings in other buckets are not in the partial index and do not change the scan. Medians of 3. Re-measured after the review of #331, with the index as built now (no fixed version included).

| What | Result at 100,001 hosts |
|---|---|
| Daily totals (`VulnerabilityDailyTotals`, `bin/benchmark jobs --only "risk:"`), no decision | 74 ms (one sum over the summaries) |
| Daily totals with 100,000 active decisions (half accepted risks, half controls) | 511 ms (0.005 ms a decision, through the decisions' index and each one's findings) |
| Quick wins (`VulnerabilityQuickWins`), 11.46 million Fix available findings | 14.8 s (1.3 microseconds a finding). Before the review it was 12.9 s, with the fixed versions in the index. Its versions now come from the verdicts, so each group collects its advisories. 36.5 s before the table's visibility map was set (3.8 million heap fetches); autovacuum sets it |
| The quick wins' plan (`EXPLAIN ANALYZE`) | One Index Only Scan of `index_vulnerability_findings_fix_available` in its order, Heap Fetches 0, a GroupAggregate with no sort, the advisory and summary lookups memoized |
| The partial index | 740 MB built fresh (68 bytes an entry; 22 s with `REINDEX`), 1,303 MB when built empty and filled by the inserts. Without the fixed version it is the same size fresh. So at a million hosts with 78 each: about 5.3 GB fresh |
| The Risk page's reads (`bin/benchmark explain --only risk`) | 11 statements, 153 ms in the database. Almost all of that is the one sum over the summaries (a parallel sequential scan of 100,001 narrow rows, as for the Compliance page's totals). Each leaderboard is an index read of 5 rows; the longest run reads at most 500 |
| The page's view rendered in process (development mode, no layout) | 17 statements, 208 to 257 ms (the layout adds the same statements on every page). With the layout at 50 hosts in the test environment: 21 statements, about 50 ms |
| Decisions due with 100,000 active decisions (40,000 ending within 7 days, 10,000 past their last day) | Counts in 221 to 355 ms, the first 10 listed in 40 to 120 ms. These grow with the active decisions due, not with the hosts |
| Decisions due with 554,144 suspended decisions ever recorded (138,536 latest, 415,608 superseded; review of #331, S6) | The count comes from the summaries' `vuln_decisions_suspended`, so the page reads no suspended decision for it. The first 10 were then listed newest first from the whole suspended index, 6 to 108 ms here only because 10 due ones were among the newest; the next row has the list as built now. Before this, counting them read every suspended decision with three probes each: 3.9 s for 456,088. Now that happens only while some active host's summary has not been recounted since the upgrade: 5.4 s for 554,144 |
| Decisions due list, separate seed (below; review of #331, R1) | 500,000 superseded suspended decisions, none due: before, 7.5 to 8.2 s and 3.37 million buffer hits on every view; now no statement (the summaries count 0). Plus 5 due on 5 hosts: before 8.0 s; now 0.27 ms, 67 buffers. 55 due on 55 hosts: 0.96 ms, 735 buffers (before 0.32 ms: the 10 newest were due). Worst case per host, one due decision older than 5,000 newer superseded suspended ones on its host: 35 ms, 50,885 buffers. These grow with the suspended decisions of the hosts with one due, read down to the ones each counts, never with the fleet's history. Past 1,000 due the page walks instead (next row) |
| Suspended list, few or many due (third re-check of #331, S1), 20,000-host seed (below) | Two ways, chosen by the summed count. Per host (at most 1,000 due): 5 due 0.14 ms; 55 due 0.84 ms; 1,000 due 12 ms; 20,000 due 541 ms plus 226 ms of JIT, so about 27 s at a million, which is why it stops at 1,000. Newest-first walk (more than 1,000 due): 1,000 due 0.26 ms; 20,000 due 0.36 ms, 114 buffers. It stops after 10, so it does not grow with the hosts: about the same at a million. With few due it would read further (55 due: 3.5 ms; 5 due: 0.28 ms here, as the due ones are the newest), so it is not used there. Before (1ebf623's walk), none or 5 due under 500,025 superseded: 1.1 to 1.4 s, 1.41M buffers. While the upgrade's recount is unfinished: the list 0.26 to 0.33 ms, but the live count reads every suspended decision, 0.8 to 0.9 s for the section |
| Fixed versions from the verdicts (review of #331, nit c), separate seed (below) | 88 advisories of the top 50 sources, 1,839 verdict rows: 3.6 ms. Every F1 or F2 advisory (225), 4,467 rows: 7.2 ms. As a bound for sources with hundreds of advisories, the same statement over all 12,150 advisories' 226,342 verdicts (about 243 advisories a source if the top 50 had them all): 175 to 205 ms. It grows with the verdict rows, about 0.8 microseconds each. The whole quick-wins build on this seed: 73 ms |
| `ComplianceKernelRecountJob`, online (the upgrade's recount, review of #331, S3) | 62 s for 100,001 hosts; at the coded rates, a million hosts with 4,000 open findings each would take hours over several hourly runs, with the server up |
| The summary counts of 200 package hosts, `host_compliance_counts` v04 against v05 | The same within the noise (6.9 to 10.4 ms a host against 6.7 to 12.8). Measured before v05 also read the host's decisions for the suspended count: one more probe of the history index a host |

**HOT updates (review of #331, S1).** Separate seed `--hosts 3000 --package-hosts 300 --advisories-per-source 5`: 1.07 million open findings, 153,350 of them in Fix available. Every row was updated once first and the table vacuumed, so pages have room for HOT updates, as on a server with churn. Then, in one transaction, rolled back: 30,000 findings moved from Low risk to Needs attention (bucket 3 to 2, rule L5 to N4), and 30,000 Fix available findings got a new fixed version with no bucket change. Two runs of each.

| Index on the open Fix available findings | Bucket moves: HOT updates, time | Fix moves: HOT updates |
|---|---|---|
| None | 30,000 of 30,000 (100%), 0.9 to 1.1 s | 30,000 of 30,000 (100%) |
| As first built (fixed version included) | 0 (0%), 1.4 to 1.9 s | 0 (0%) |
| As built now (no fixed version) | 0 (0%), 1.0 to 1.8 s | 30,000 of 30,000 (100%) |

PostgreSQL makes an update non-HOT when it changes any column an index uses, including a partial index's predicate. So any bucket change writes an entry in each of the findings' four indexes, even a move the partial index never holds. Bucket moves took up to about 70% longer (the noise is large). The write-ahead log was too noisy to compare here: checkpoints' full-page images dominate it. Dropping the fixed version from the index keeps fix moves HOT. Bucket moves need the predicate. The alternative is a daily scan of the whole findings heap, which is hundreds of gigabytes at a million hosts. KEV and EPSS changes that move no bucket (a Fix available finding's KEV flag) stay HOT. A KEV re-triage of 200 hosts measured earlier showed no difference either way, at 0.27 and 0.72 ms a host.

**Decisions due and verdicts (review of #331, R1 and nit c).** Separate seed `--hosts 5000 --package-hosts 100 --package-variants 100 --advisories-per-source 40`, then every chunk matched again: 3.28 million findings on 101 hosts (32,450 each), 12,150 advisories, 226,342 verdicts over 378 chunks. Then 250,000 host and advisory pairs, 2,500 on each package host, each given two suspended decisions superseded by a newer ended one (written in SQL with the guard off). Medians of 5; the SQL times are from `EXPLAIN (ANALYZE, BUFFERS)`.

**Suspended list at scale (third re-check of #331, S1).** A seed of 20,000 hosts (`--hosts 20000 --package-hosts 10`, stopped after its hosts), then in SQL with the triggers off: 5 open Low risk findings a host, and on each a pair of 5 suspended decisions superseded by a newer ended one (500,025 superseded suspended decisions). Then one due decision, the newest, on 5, 55, 1,000, and 20,000 hosts, their summaries counting it. `EXPLAIN (ANALYZE, BUFFERS)`, warm, PostgreSQL 16 defaults (`jit = on`); walls are medians of 5.

At a million hosts the quick-wins scan would take about 2 minutes at this rate, inside the spec's "a few minutes", so it stays on the primary. axe-core 4.14 (WCAG 2.2 AA and best practices) found no violations at 1,280 px on the page with no host, with data (charts, quick wins, decisions due), and with no daily totals or quick wins yet.

### Decisions due list (#329)

The same container (2 CPUs shared with other work), PostgreSQL 16 defaults, development mode. Seed `--hosts 100000 --package-hosts 10` (small history), then in SQL with the triggers off, on every one of the 100,001 hosts: a Low risk finding under a control suspended 3 days ago, then an expired one, then the latest, suspended (due), so 200,002 suspended decisions of which 100,001 due; a Needs attention finding with an accepted risk, all 100,001 ending on the same day within 7 days; and on 10,000 hosts a control past its last day. Each host's summary counts its one suspended decision due. The list reads findings only by their unique index (host and advisory), so the hosts' other findings do not change its cost; no 4,000-finding hosts were seeded (disk). Times are medians of 5 with Active Record's query cache off, through `FleetDecisionsDue` in `bin/rails runner`; part times from `EXPLAIN (ANALYZE, BUFFERS)`, warm.

| What | Many due (210,002 listed) | Few due (10 listed) |
| --- | --- | --- |
| First page, model | 120 ms, 5 statements | 43 ms, 6 statements |
| First page, view without layout (with the freshness line) | 132 ms, 9 statements | 50 ms, 10 statements |
| Second page; halfway through the suspended; at their end, into the by-last-day part (7 statements); halfway through the 110,001 by last day, all sharing one day; Previous from each | 100 to 121 ms, 6 or 7 statements | (one page) |
| Each kind alone, first page | 109 to 111 ms | 38 to 46 ms |
| Of which: the summaries' sum | 24 ms | the same |
| Of which: the panel's counts of the active decisions due | 76 ms (grows with them, as on the Risk page) | under 1 ms |
| Of which: the suspended part | 0.4 ms, 52 hosts read in name order and one suspended decision each (the next host's for the incremental sort); deep in the list 1.6 ms | 0.12 ms, 5 hosts, 72 buffers |
| Of which: the by-last-day part | 1.3 to 2.7 ms, 51 index entries in order, first page or halfway | under 1 ms |
| Risk page panel (`FleetRisk#due`, its whole sum and counts), for comparison | 202 ms | 130 ms |

**After the review of #339** (the cursor carries the boundary; each host read newest first both ways), re-measured on a fresh seed of the same scenario, plus 5 hosts consecutive by name with 2,000 older suspended decisions each, superseded, on another advisory:

| What | Result |
| --- | --- |
| First page; Next; halfway through the suspended, Next and Previous; their end into by last day; halfway through the 110,001 by last day sharing one day, Next and Previous; Previous from by last day into the suspended | 99 to 112 ms, 5 or 6 statements (the cursor needs no read now). Previous from the second page when the first spans both parts reads both parts back, finds less than a page, and reads the first page again: 8 statements (re-check of #339), still a fixed number |
| The suspended part through the 5 long-history hosts, `EXPLAIN (ANALYZE, BUFFERS)`, 51 rows | Next 0.34 ms, 641 buffers; Previous 0.34 ms, 633 buffers. Before, Previous read each host oldest first: 42.3 ms, 72,529 buffers (the review measured 42.5 ms) |

A host whose newest suspended decisions are superseded is still read down to its due one, in either direction. Older history is not read, except on the boundary's own host going forward: the read goes on past the boundary looking for one more due than are left, so down that host's older history. One host a page: Next from a boundary on one of the 2,000-suspension hosts took 8.46 ms and 14,839 buffers, Previous 0.65 ms (re-check of #339; about 0.3 ms from an ordinary host). Bounding it would need a count of that host's due decisions at or before the boundary, one more read a page, so it is left.

**While the upgrade's recount is unfinished** (every summary's `vuln_decisions_suspended` NULL): with every host due, 622 ms a page, almost all of it the live count of the suspended decisions the panel also makes then (the panel 742 ms). With only 5 of the 100,001 due, 1.0 s: the list visits every host in name order to find them (1.4 million buffers), on top of the live count. It lasts until the recount finishes (62 s at 100,001 hosts, inline at the upgrade on most databases), and the page says it may be slower meanwhile.

A KEV listing that suspends an accepted risk on every host moves those findings to Needs attention, so the summaries count them as "without a decision" and the list does not list them; its cost is the first column's with no suspended rows.

axe-core 4.14 (WCAG 2.2 AA and best practices) found no violations on the list empty, with data, on its second page, filtered, with a stale cursor, with its page gone, with a filter that has none, with the recount unfinished, and on `/risk`, at 1,280 px.

### Compliance CIS-only, filters on the fleet list (#335)

The same container (2 CPUs shared with other work), PostgreSQL 16 defaults, development mode. Seed `--hosts 100000 --package-hosts 1001 --advisories-per-source 5` (history options at 1, triggers off, then `compliance_summaries:rebuild`): 1,002 hosts with about 3,560 open findings each, 3.57 million in all. Then in SQL, with the summaries recounted: 200 of them given a realistic mix (about 50 Needs attention and 2,030 Ignorable each), and 300 hosts made not evaluated now (100 of them keeping their findings). Wall times are medians of 5, with Active Record's query cache off; database times from `EXPLAIN (ANALYZE)`, medians of 11, interleaved.

| What | Result |
| --- | --- |
| Fleet list, each new `?vulns=` filter, first page and its count (`bin/rails runner`) | 28 to 57 ms, 3 statements, none reading `vulnerability_findings`: the page is the name index read in order, the count a parallel scan of the narrow summaries (as for the filters there before: unfiltered 52 ms, not evaluated 45 ms, known exploited 66 ms) |
| `bin/benchmark explain --only "?vulns="` (low risk and critical, page and count each) | 5 statements, 40 to 57 ms in the database |
| Risk page's one sum over the summaries | 126 ms with the five severity sums, 115 ms without them (as on `main`): about 10 ms more at 100,001 hosts, in the same statement. `bin/benchmark explain --only risk`: 10 statements, 129 to 137 ms |
| Compliance page's sum | 27 ms CIS columns only, 32 ms with every count (as on `main`). `bin/benchmark explain --only "compliance /compliance"`: 5 statements, 71 to 91 ms (one fewer: no HostContext); worst first reads `host_compliance_summaries_cis_worst` in order, 101 rows, 0.15 ms |
| Requests, development mode | `/` 257 ms, `/?vulns=low_risk` 252 ms, `/?vulns=critical` 270 ms, `/?vulns=attention` 328 ms, `/risk` 194 ms, `/compliance` 165 ms |

axe-core 4.14 (WCAG 2.2 AA and best practices) found no violations on `/compliance`, `/compliance?status=not_evaluated`, `/risk`, `/`, `/?vulns=attention`, `/?vulns=critical`, and an empty `/?vulns=unknown&q=zzz`, at 1,280 and 390 px.

### Mixed Debian and Ubuntu fleet (#401, UB-SEED)

A container with 2 CPUs and 7 GB of memory, a private PostgreSQL 16 instance (`shared_buffers` 1 GB, `max_wal_size` 8 GB, otherwise its defaults: `fsync`, `synchronous_commit` and `full_page_writes` on), with another agent's work sharing the CPUs (load 1.3 to 4.5), so times are rough; sizes are exact. History, task and audit options at their defaults, `--package-hosts 10000`.

| Seed | Time | Database | Phases (s): hosts, current state, packages, history, analyze |
|---|---|---|---|
| `--hosts 100000`, Debian only | 12 min 23 s | 6.40 GB | 24, 403, 219, 58, 28 |
| `--hosts 100000 --ubuntu-share 50 --pro-share 10` | 12 min 48 s | 6.49 GB | 77, 261, 285, 74, 58 |
| `--hosts 250000 --ubuntu-share 50 --pro-share 10` | 24 min 44 s (load 4 to 4.5 throughout) | 13.2 GB | 269, 824, 207, 115, 59 |

- **The mixed seed costs what the Debian one does.** 50,001 Debian and 50,000 Ubuntu hosts (5,000 of them Pro), every host on its own template's profile (`Debian:13` or `Ubuntu:26.04:LTS`; the Pro hosts too, before UB-PRO). A Ubuntu package host has 480 findings (450, plus 30 on the 10 sources with a fix only in `esm-apps`), so the findings grow 3% (4.65 million against 4.50 million rows). 2 package sets, 128 chunks.
- **Growth with hosts.** From the two mixed seeds: about 44.7 KB a host (`cis_results` 14.2 KB with 71 rows a host, the summaries 4.0 KB, config snapshots 6.3 KB, inventory snapshots and the current rows most of the rest) on a fixed part of about 2.0 GB for the 10,000 package hosts. Ubuntu hosts still store 71 not-applicable CIS results each until UB-CIS-SKIP (#406) lands, which halves `cis_results`.
- **A million hosts, extrapolated, not measured: 1,000,000 hosts of which 10,000 report packages, at the default 450/480 findings.** About 2.0 + 44.7 = **47 GB**, plus write-ahead log up to `max_wal_size` while it runs, which did not fit the 37 GB free here. The slope comes from two seeds, which cannot show that growth is linear. The 2.0 GB covers only the 10,000 package hosts; UB-MATCH's fleet, with about 4,000 findings on each package host (VT-M6), is much larger in its findings. The time is an order of magnitude, about an hour or two: on these shared, noisy CPUs another agent's load moved the phases more than the share did (the mixed 100k seed's `current state` was faster than the Debian one's, its `hosts` phase three times slower). The same seed with `--inventory-snapshots 1 --config-snapshots 1 --receipts 1 --status-events 1` would be about 30 GB (estimated from the bytes per row).
- **Per-ecosystem advisory imports** (`bin/benchmark jobs --only "advisory import" --repeat 1` on the mixed 100,000-host seed): a changed `Debian:13` source re-matched 1 chunk (334 ms) and 5,001 Debian hosts (73 s, 14.6 ms a host); a changed `Ubuntu:26.04:LTS` source 1 chunk (40 ms) and 5,000 Ubuntu hosts (78 s, 15.6 ms a host). Neither touched the other distribution's chunks or hosts.

### Hosts moving to a Ubuntu Pro profile (#389)

The same container (2 CPUs, 7 GB of memory, load 3 to 4 from other work) with a private PostgreSQL 16 (`shared_buffers` 256 MB). Seed `--hosts 100000 --package-hosts 2000 --advisories-per-source 5 --ubuntu-share 50 --pro-share 10` (triggers off), with the Pro facts added to the manifest: 6.99 GB, 5,000 Pro hosts matched on `Ubuntu:26.04:LTS+pro`, 45,000 on `Ubuntu:26.04:LTS`, 50,001 on `Debian:13`. Then the evidence of 200 Ubuntu package hosts, each with 4,480 open findings (30 with a Pro-only fix), was changed and the hosts matched. Times are rough; counts are exact. There is no migration.

| | Time a host | Statements | Write-ahead log a host |
|---|---|---|---|
| Matched again, nothing changed (200 hosts) | 282 ms | 2,327 (11.6 a host) | none |
| Attach: moved to `+pro` (200 hosts) | 689 ms | 2,531 (12.7 a host) | 7.5 MB |
| Matched again on `+pro`, nothing changed | 285 ms | 2,327 | none |
| Detach (199 hosts) | 713 ms | 2,506 | 4.8 MB |
| Detach, one host alone, as its report queues it | 992 ms | 29 | 3.4 MB |

- **Findings.** All 896,000 changed profile. The 6,000 with a Pro-only fix went from N3 to F1 and back; no other changed rule.
- **Locks.** A move holds the host's row for the whole of its transaction (972 ms for one host), so that host's reports wait for it. A run of many hosts starts with a batch of up to 100, which is why neither a report nor `ProEvidenceExpiryJob` queues more than one host a job.
- **Reading the evidence.** 81 ms of SQL for 1,000 hosts with a cold cache, in `HostContext`'s inventory statement. `ProEvidenceExpiryJob` over 5,000 Pro hosts: 0.8 to 1.0 s, of which the scan of 100,001 evaluations is 14 ms.
- **Quick wins:** 2.1 s for the whole build.

#### 100,000 hosts that attach Ubuntu Pro, or lose it, at once

Seed `--hosts 100000 --package-hosts 500 --advisories-per-source 5 --ubuntu-share 100 --pro-share 100`. For the attach, every evaluation and finding was put on `Ubuntu:26.04:LTS`, then hosts with Pro facts reported. For the lapse, every host was on `+pro` and every config report made four days old. Real Solid Queue workers with the default threads (two on the evaluation queue). Load 2 to 3.

| | Attach (a changed report, priority 5) | Lapse (priority 10) |
|---|---|---|
| Moves (500 hosts of 4,480 findings) | 133 s: 0.27 s a host with two threads, 13,500 an hour | 0.24 s a host, 15,000 an hour |
| The same on a busier machine (load 3 to 5, 358 hosts) | not measured | 0.62 s a host, 5,838 an hour |
| A run's job (priority 0) queued meanwhile, time to finish | 0.1 to 0.5 s | 0.1 to 1.2 s (busier machine) |
| A job on the default queue meanwhile | 0.0 to 0.9 s | 0.0 to 0.9 s (busier machine) |
| A report's extra time with room, once a host | 44 ms, the mean while 5,000 places fill | 58 ms with 4,900 waiting |
| A report's extra time, no room | 9 ms | 10 ms |

| Hourly job | |
|---|---|
| Nothing lapsed | 8.3 to 9.4 s |
| All 100,000 lapsed | 10.0 s, 5,000 hosts queued |
| The next one, none moved yet | 8.4 to 8.7 s, 0 queued |
| The same, with 100 silent detached hosts behind the lapses | 9.5 s, those 100 queued |
| Places of both kinds full | 0.6 s, 0 queued |

- **A change while lapses fill their 5,000 places:** 20 hosts reported another service. Each got a place, and all were moved within a second or so of the last report, with 4,679 lapses still waiting (hosts without findings, so only the order is measured).
- **All 100,000, simulated** from those rates, each host reporting every 6 hours and at most 5,000 waiting: an attach takes 12 hours at 13,500 an hour (half in 4) and 18 at 5,838 (half in 9). At the higher rate most of the end is hosts waiting for their next report. A lapse of hosts that no longer report takes 20 hours, at 5,000 an hour.
- **Runs go first.** While 5,000 attaches waited, a fleet-wide CIS run was resumed, and its batches ran before the moves still waiting. Until the second review of #498, a changed report's move had priority -10, and a run waited behind every one of them.

### Ubuntu matching at 100,000 hosts (#383, UB-MATCH)

The same container (2 CPUs, 7 GB of memory) with a private PostgreSQL 16 instance (`shared_buffers` 512 MB, otherwise its defaults), while other agents' work shared the CPUs (load 3 to 4.5 throughout), so times are rough and moved by up to 2.5 times between identical runs; counts and sizes are exact. Seed `--hosts 100000 --package-hosts 2000 --advisories-per-source 5 --ubuntu-share 50 --pro-share 10` with the triggers off (`PGOPTIONS="-c session_replication_role=replica"`), then `compliance_summaries:rebuild` (56 s): 599 s and 6.96 GB, 50,001 Debian and 50,000 Ubuntu hosts (5,000 of them Pro, matched on `Ubuntu:26.04:LTS` until UB-PRO), of which 1,001 Debian package hosts with 4,450 open findings and 1,000 Ubuntu package hosts with 4,480 (4,450 plus 30 whose only fix is in `esm-apps`), 8.93 million findings (2.73 GB). Disk did not allow 4,000 findings on every host: the other hosts report no packages. Before is `main` at `1e11e4c2` on the seeded database; after is this change, migrated onto the same database. The Debian-only seed is `--hosts 100000 --package-hosts 2000 --advisories-per-source 5`, seeded and measured with this change (478 s, 2,001 package hosts with 4,450 findings each, 8.90 million findings).

| | Before | After |
|---|---|---|
| Each profile's chunks and verdicts (`bin/benchmark jobs` prints them) | `Debian:13` 64 chunks, 4,450 verdicts; `Ubuntu:26.04:LTS` 64 chunks, 4,480 verdicts | the same; 30 Ubuntu verdicts carry a Pro fix (`esm-apps`) |
| A full match: every chunk again (`jobs --only "every chunk again" --repeat 5`, three rounds interleaved with `main`; medians) | `Debian:13` 0.40, 0.77, 1.03 s; `Ubuntu:26.04:LTS` 0.39, 0.60, 1.00 s | `Debian:13` 0.66, 0.78, 0.81 s; `Ubuntu:26.04:LTS` 0.61, 0.81, 0.73 s. Within the noise: a Debian slice runs no new statement, a Ubuntu slice one (its Pro fixes) |
| The upgrade's re-match (`20261214383002`, scope "all changed" for `Ubuntu:26.04:LTS`) | | 64 chunks and 1,000 Ubuntu package hosts in 209 s (0.21 s a host); no Debian chunk or host |
| One changed kernel advisory's run (`jobs --only "advisory import"`: a new `Ubuntu:26.04:LTS` advisory naming `linux`, fixed above the installed `7.0.0-44.44`; its bound, prepare, split and transitions) | (the image was not matched as `linux`) | 1,000 hosts reached (every Ubuntu host holding the kernel), 172 s, 172 ms a host |
| One changed source's run, `Debian:13` (`simsrc-001`, no bound) | 1,001 hosts, 409 s | 1,001 hosts, 331 s |
| One changed source's run, `Ubuntu:26.04:LTS` | not measured (stopped) | 1,000 hosts, 332 s |
| Debian verdicts and findings, every Debian chunk matched again with force and the 1,001 Debian package hosts' transitions run (144.6 s) | checksums of `chunk_matches` and `chunk_evaluations` (`verdicts_version` included) for `Debian:13`, of the Debian hosts' 4,454,450 findings and of their summaries | **identical**; no finding opened, reopened or resolved |

Page statements and database time (`bin/benchmark explain`, two rounds each; the Vulnerabilities tab on a package host of each profile):

| Page | Mixed, before | Mixed, after | Debian-only, after |
|---|---|---|---|
| Fleet list `/hosts` | 6 statements, 115 to 219 ms | 6 statements, 122 to 142 ms | 6 statements, 133 to 173 ms |
| Risk page | 10 statements, 155 to 227 ms | 10 statements, 197 to 219 ms | 10 statements, 173 to 225 ms |
| Vulnerabilities tab, Debian host (4,450 open) | 28 statements, 63 to 128 ms | 28 statements, 68 to 78 ms | 28 statements, 93 to 95 ms |
| Vulnerabilities tab, Ubuntu host (4,480 open) | 26 statements, 36 to 38 ms | 26 statements, 38 to 64 ms | |

**A million hosts, extrapolated, not measured.** Matching grows with distinct chunks, not hosts (ADR 0028): a seeded fleet has 64 a profile, a real one many more, and each costs about 10 ms to match whatever the fleet's size. An import's run costs its hosts' transitions: about 0.17 to 0.33 s for a host with 4,000 to 4,500 open findings, the same for a Debian and a Ubuntu host. So one changed kernel advisory on a million hosts, half Ubuntu, reaches the 500,000 Ubuntu hosts on that kernel and no Debian host: about 24 hours of one process at 172 ms a host, divided by the evaluation workers, as a Debian kernel advisory already costs the Debian half (ADR 0034). A change to an advisory's text, or to a range no installed kernel is in, reaches no host. `chunk_matches` gains two nullable columns, NULL on every Debian verdict and on Ubuntu verdicts without a Pro fix (30 of 4,480 here). The findings table, about 330 bytes a row, is the size that matters: 4,000 findings on each of a million hosts is about 1.3 TB, unchanged by this issue.

**Pro-only entries open findings (ADR 0036 Amendment 3, review of #461).** UB-SEED's simulated Pro-only records now have Canonical's real shape: a `Ubuntu:Pro:26.04:LTS` entry fixed in `esm-apps` and no standard entry. Seed `--hosts 10000 --package-hosts 2000 --advisories-per-source 5 --ubuntu-share 50 --pro-share 10` (325 s, 3.24 GB; findings exist only on the 2,001 package hosts, as at 100,000). Every chunk was matched again with force, and every package host's transitions run, with `main` (`1e11e4c2`) and then with this change. Same container and noise as above.

| | `main` | This change |
|---|---|---|
| Open findings, 1,000 Ubuntu package hosts | 4,450,000 (4,450 a host) | **4,480,000 (4,480 a host)**: 30,000 reopened, the 10 Pro-only sources' 30 findings a host |
| …of them with no fix | 3,800,000 | 3,830,000 (the 30,000 have no `fixed_version`; their Pro fix is beside them) |
| …in Fix available | 650,000 | 650,000 (unchanged: never Fix available) |
| The Pro-only findings' bucket | (none: hidden) | Low risk (L5) until UB-TRIAGE-RULES (#386) makes them N3 |
| Open findings, 1,001 Debian package hosts | 4,454,450 | 4,454,450, with identical checksums (below) |
| The pass (2,001 hosts) | 1,001 s | 362 s (the noise dominates) |

On real data the effect depends on the host's universe packages: 2,507 (record, source) pairs in 169 sources (December 2026; 737 with a Pro fix), so about 200 more for a host with `imagemagick`, 240 with `ffmpeg`, none for a host without ESM-Apps packages.

The Debian checksums, in both comparisons, are this SQL (the `chunk_matches` hash names every column `main` and this change share, not the whole row, which gains two columns; `chunk_evaluations` leaves out `evaluated_at` and the stamp, which a forced match moves):

```sql
SELECT count(*), md5(string_agg(row(package_chunk_id, advisory_id, package, architecture, source, installed_version, fixed_version, base_bucket,
       base_rule, kev, triage_fixed_version, from_fixed_version, keep_only)::text, '|' ORDER BY package_chunk_id, advisory_id, package, architecture))
  FROM chunk_matches WHERE ecosystem = 'Debian:13';
SELECT count(*), md5(string_agg(row(package_chunk_id, not_evaluated, verdicts_version)::text, '|' ORDER BY package_chunk_id))
  FROM chunk_evaluations WHERE ecosystem = 'Debian:13';
SELECT count(*), md5(string_agg(row(f.host_id, f.advisory_id, f.package, f.architecture, f.state, f.resolution, f.last_source, f.last_installed_version,
       f.last_fixed_version, f.bucket, f.bucket_rule, f.kev)::text, '|' ORDER BY f.host_id, f.advisory_id, f.package, f.architecture))
  FROM vulnerability_findings f JOIN host_vulnerability_evaluations e ON e.host_id = f.host_id AND e.ecosystem = 'Debian:13';
```

The seeded Debian template holds no kernel and no shim, so these checksums do not reach the signed-source paths this change re-keys per family; `spec/services/ubuntu_matching_spec.rb` ("a mixed fleet's Debian findings") covers those with a signed Debian kernel.
