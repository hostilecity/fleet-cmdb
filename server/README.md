# cmdb: Fleet CMDB server and dashboard

The Rails application: host records, dashboard, agent API, evaluation, and audit log. Requirements are in `../docs/requirements.md`; the stack was decided in `../docs/decisions/0002-server-stack.md`.

| | |
|---|---|
| Ruby | 3.4.13 (`.ruby-version`) |
| Rails | 8.1 |
| Database | PostgreSQL (primary, plus separate cache, queue, and cable databases) |
| Background jobs, cache, cable | Solid Queue, Solid Cache, Solid Cable |
| Front end | Hotwire (Turbo and Stimulus), importmap, Propshaft |
| Tests | RSpec, FactoryBot, WebMock, SimpleCov |
| Checks | rubocop-rails-omakase, brakeman, bundler-audit |

## Development environment (macOS)

**Do not use the macOS system Ruby.** `/usr/bin/ruby` is 2.6.10 and cannot run Rails 8. Use Ruby 3.4.x through [chruby](https://github.com/postmodern/chruby) and [ruby-install](https://github.com/postmodern/ruby-install):

```sh
ruby-install ruby 3.4.13        # once
chruby ruby-3.4.13              # per shell; or add auto-switching so .ruby-version is honoured
ruby -v                         # must print 3.4.13
```

PostgreSQL comes from Homebrew and must be running:

```sh
brew install postgresql@18
brew services start postgresql@18
pg_isready                      # should say "accepting connections"
```

The development and test databases use your macOS user over the local socket, so no password is needed.

## First run

To run the whole system on your machine, including a real agent against this server, see [docs/operations/running-locally.md](../docs/operations/running-locally.md).

From this directory, create your local settings file first (`.env` is ignored by git and loaded in development and test by `dotenv-rails`):

```sh
cp .env.example .env   # then fill in the values
```

Then:

```sh
bin/setup --skip-server   # installs gems and creates and prepares all databases
bin/ci                    # runs the full check (see below)
bin/dev                   # starts the app on http://localhost:3000 with Solid Queue inside Puma
```

`bin/setup` is idempotent; add `--reset` to drop and recreate the development databases.

## Tests and checks

```sh
bundle exec rspec                       # the test suite (coverage report in coverage/); needs minisign (apt install minisign, brew install minisign) for the install page's command tests
NO_COVERAGE=1 bundle exec rspec spec/requests   # a subset, without coverage
bin/rubocop                             # style
bin/brakeman                            # static security analysis
bin/bundler-audit                       # known-vulnerable gems
bin/rspec-parallel                      # the suite in one process per CPU, each on its own test databases
bin/ci                                  # all of the above, in order, RSpec through bin/rspec-parallel (this is what CI runs)
```

The test environment uses two databases, `cmdb_test` and `cmdb_test_queue` (Solid Queue's tables, so specs can run and fail real jobs). `CMDB_TEST_DATABASE` renames the pair (`CMDB_TEST_DATABASE=cmdb_mine` gives `cmdb_mine` and `cmdb_mine_queue`), for example to run several checkouts side by side; `DATABASE_URL` and `QUEUE_DATABASE_URL` override the names too, but name one database for every process, so with either of them, or any other `*_DATABASE_URL`, set `bin/rspec-parallel` runs a single process. Tests never reach the network (WebMock blocks everything except localhost). Put factories in `spec/factories/` and shared helpers in `spec/support/`.

Specs run in random order. To reproduce a failure, rerun with the seed RSpec printed: `bundle exec rspec spec/path_spec.rb:12 --seed 1234`. In GitHub Actions, each failing example, any error outside an example, and any failed `bin/ci` step also becomes an error annotation on the pull request (with the seed and the rerun command), because the job log cannot always be read. The workflow keeps the full `bin/ci` log and RSpec's JSON results as the `bin-ci-log` artifact.

### Parallel runs

`bin/ci` runs the suite with `bin/rspec-parallel` (#288): [parallel_tests](https://github.com/grosser/parallel_tests) in one process per CPU, at most 4 (GitHub's runner has 4 vCPUs, and more processes were no faster there). `PARALLEL_TEST_PROCESSORS=N` sets the number, above 4 too; with 1, or with any `*_DATABASE_URL` set (each names one database for every process), it is a plain `bundle exec rspec`.

- **Databases:** each process has its own pair, numbered by `TEST_ENV_NUMBER`: `cmdb_test` and `cmdb_test_queue` for the first, then `cmdb_test_p2` and `cmdb_test_p2_queue`, and so on (with `CMDB_TEST_DATABASE=cmdb_mine`, `cmdb_mine_p2`; the `_p` keeps `cmdb_r1` in process 12 apart from `cmdb_r12`). Each pair takes up to about 6 connections at once. The runner prepares every pair first with `bin/rails db:prepare` in the test environment (both schemas and the history tables' partitions), and `spec/rails_helper.rb` checks the schema and partitions again in each process. To drop the extra pairs, `RAILS_ENV=test bundle exec parallel_test -n N --exec "bin/rails db:drop"`.
- **Balance:** files are shared out by the runtimes in `spec/parallel_runtime_rspec.log`. A file missing from it counts as the average, so a stale log only balances less well. Each run writes fresh runtimes to `tmp/rspec/parallel_runtime_rspec.log`, which Server CI keeps in the `bin-ci-log` artifact; copy CI's over the checked-in log when the processes finish far apart. A shared example's time counts for the spec file that includes it.
- **Seed:** one seed for every process (`SEED=N` to choose it), printed with each failure's rerun command. A rerun of one file runs it alone, without the other files its process ran.
- **Coverage:** SimpleCov merges the processes' results, and the first process checks `COVERAGE_MINIMUM` against the merged total after the others finish, so a line no process ran still fails `bin/ci`. The runner deletes earlier runs' results first, so they cannot fill a gap.
- **Results and annotations:** each process writes its RSpec JSON results and, in GitHub Actions, its annotations to `tmp/rspec/parallel/`. The runner merges the results into `tmp/rspec/results.json` and emits the annotations within GitHub's limit for the step, with one summary for the whole run. A process that died (its files missing, empty, or cut short) is listed in `missing_processes` and named in the summary; the run still fails.
- **Progress in CI:** in GitHub Actions each process's output is printed in one piece when it ends (`--serialize-stdout`), so the runner prints a heartbeat every 60 s with how many examples each process has finished. A process whose count stops is hung; its own output is lost if the job's 20-minute timeout ends it.
- **Isolation:** a spec must not depend on running alone. Everything in one database (rows, settings, partitions, advisory locks, event triggers) is per process. What the PostgreSQL server shares between databases is not: roles, databases a spec creates, and `pg_locks` and `pg_stat_activity`, so filter those by `current_database()`. Files a spec writes under `tmp/` need a unique name. A short `lock_timeout` for a few statements goes through `ScopedLockTimeout.within`: a `SET LOCAL` in a savepoint lasts to the end of the whole transaction, which in a spec is the rest of the example, and made specs give up on locks autovacuum held (#296). When a statement in the suite does hit its lock timeout, `spec/support/lock_timeout_report.rb` records who held locks in that database at that moment (pid, backend type such as autovacuum worker, lock, relation, query) in `tmp/rspec/lock-timeouts-N.log`, which Server CI keeps in its artifact. Specs that provoke a timeout on purpose are recorded too.
- **Timed specs:** specs that time real work against a budget (`*_performance_spec.rb`, the EPSS reader's, the CIS evaluator's regex time limit; `ParallelRspec::TIMED`) all run in the first process, one after another (parallel_tests `--single`), so no two of them compete for the CPU. A new spec with a wall-clock budget belongs in that list; `spec/ci/parallel_rspec_spec.rb` lists them.

Specs that use threads (`spec/services/*_concurrency_spec.rb`) run outside the test transaction. Each thread loads its own records on its own connection: Active Record objects are not thread-safe, and sharing one between threads made a spec fail intermittently (#69).

### Fleet simulator and load check

`bin/simulate-fleet` runs fake hosts against a running development server through the real agent API: seed data, the NFR-3 load check (`--load-check`), and a scaled-down AC-1.2 liveness check (`--liveness-check`). See [docs/operations/fleet-simulator.md](../docs/operations/fleet-simulator.md).

`bin/benchmark` measures what the server costs at scale: it seeds a database with a large synthetic fleet (100,000 hosts by default) in SQL from one host recorded through the real API, then counts the statements and rows of each agent request, explains the hot queries, times the fleet-wide jobs, and drives HTTP load against a running server. See [docs/operations/benchmark.md](../docs/operations/benchmark.md).

## Databases

Development uses `cmdb_development` plus `cmdb_development_cache`, `_queue`, and `_cable`, mirroring production's layout. Tests use `cmdb_test` and `cmdb_test_queue` (one pair per process in a parallel run, above), with the null cache and the test cable adapter.

Recurring jobs are declared in `config/recurring.yml` and run by Solid Queue's scheduler. Later issues add their jobs there.

### Health and backups

- `GET /health` (agent hostname and localhost, unauthenticated) answers 200 `{"status":"ok"}` or 503 and lists its checks (`database`, `releases`, `backup`, and the others in docs/operations/health-and-jobs.md, including `partitions` and `audit_guard` from #195) as `ok`, `warning`, or `failing`, nothing more; a warning keeps it 200. `releases` fails when the newest release's binary is missing from `FLEET_RELEASES_DIR` or has a different size than its row; `backup` fails when `FLEET_BACKUP_STATUS_FILE` (default `storage/backup/last_success`) is missing or older than `FLEET_BACKUP_MAX_AGE_HOURS` (default 26). `/up` stays the container liveness check.
- `bin/rails backup:verify_restore` is the checking half of the restore drill. The procedure, scripts, and what else must be backed up are in [docs/operations/backup-and-restore.md](../docs/operations/backup-and-restore.md).

### Hosts and the audit log

- **Hosts** (`app/models/host.rb`) change enrollment state only through `activate!`, `revoke!`, `begin_reenrollment!`, and `retire!`, which follow the FR-1.1 table. Any other change raises `Host::InvalidTransition`. Create hosts with `Host.register!` and change them with `#edit!`. Hosts are retired, never deleted.
- **Audit entries** are written only with `Audit.record` (`app/models/audit.rb`), inside the same transaction as the change. Action names live in `Audit::Actions`.
  - Before and after values whose keys look like secrets (token, credential, digest, and so on) raise outside production and are replaced with `[FILTERED]` in production.
- **The audit log is append-only in the database too.** A trigger rejects `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_entries`, so tasks that truncate every table, such as `bin/rails db:truncate_all` and `db:seed:replant`, fail by design. Use `db:reset` for a fresh development database.
  - The trigger and its function live in `db/functions/` and `db/triggers/`. The [fx](https://github.com/teoljungberg/fx) gem records them in `db/schema.rb`, so `db:prepare` and `db:schema:load` recreate them.

### Heartbeats and liveness

- **Heartbeats.** `POST /api/v1/heartbeat` sets `last_seen_at` from the server clock. The agent's own clock goes in `agent_reported_at` and is never used for liveness. A host that wasn't online becomes online at once, with a row in `host_status_events`, the status history (not the audit log).
- **Liveness evaluation.** `LivenessEvaluationJob` runs every minute (`config/recurring.yml`). It moves active hosts to `online`, `stale` or `offline` by age, writing a history row only on a change. Rows a heartbeat is holding are skipped (`FOR UPDATE SKIP LOCKED`) and picked up on the next run.
- **What each host shows:**
  - a host that has never sent a heartbeat has no liveness status and shows "awaiting first contact";
  - hosts that are not active show their enrollment state instead.
- **Thresholds** default to 3 and 15 minutes. Change them on the dashboard's Settings page, or from the command line; each change is audited:

```sh
bin/rails settings:show
bin/rails settings:liveness ONLINE_MINUTES=3 STALE_MINUTES=15
```

### Inventory reports

`POST /api/v1/reports/inventory` (FR-1.3, DEC-07):

- **Validation and checks.** The body is validated against `docs/api`, then normalised and checked by `lib/agent_api/inventory_report.rb`:
  - control characters are stripped (markup is kept and escaped when rendered);
  - addresses must be valid CIDRs;
  - free space cannot exceed size, and available memory cannot exceed total;
  - mounts and interfaces cannot repeat.

  A report that fails writes nothing.
- **Storage.** `InventoryRecorder` stores a valid report under the host row lock:
  - `inventory_report_receipts`: report ids already processed. A retried report is answered `duplicate: true` and changes nothing.
  - `host_inventories`: the current stable and volatile fields and warnings, replaced on every report.
  - `inventory_snapshots`: the stable fields, written only when their hash changes. A boot id change counts, so reboots appear.
- **Clone detection (FR-S.1).** A machine id different from the one the credential was enrolled with sets `hosts.machine_id_mismatch_at`. It is audited once and cleared when the host is re-enrolled.
- **Audit entries.** Ordinary reports write none; only the first inventory and a machine id mismatch are audited.

### Config fact manifest

`GET /api/v1/manifest/config` (FR-2.1, P2-S01) publishes the facts an agent may report: `config/fact_manifest.yml`, loaded and validated as a whole by `lib/config_manifest.rb` (a manifest that does not validate stops the first use, with every problem listed), served to an active host with a strong `ETag`. Config reports (P2-S02) are validated against the same facts. To add a fact, see [docs/operations/config-facts.md](../docs/operations/config-facts.md).

### CIS-aligned rules

Rules (FR-2.2, DEC-10, DEC-12, P2-S04) are data in a YAML or JSON file the operator controls; the format is in [docs/api/rules](../docs/api/rules/README.md). The starter sets are `config/rules/debian-13.yml` for Debian 13 and `config/rules/ubuntu-26.04.yml` for Ubuntu 26.04 LTS (`bin/rails rules:import FILE=config/rules/debian-13.yml`); their fixtures are in `spec/fixtures/cis_rules/`, and [docs/operations/cis-rules.md](../docs/operations/cis-rules.md) covers adding and tuning rules and the licensing rules (P2-CIS-RULES).

- **Import.** `bin/rails rules:import FILE=rules.yml` checks the whole file (`CisRules::RuleFile`: safe YAML, the JSON Schema, then each rule against the fact manifest) and writes nothing if anything is wrong, listing every problem. `DISABLE_MISSING=1` disables enabled rules the file does not list, limited to the file's `platforms` when it has them, and refused for a file without them once rules for more than one distribution exist (`CisRules::Scope`, UB-S20); otherwise they are left alone. `bin/rails rules:list` shows each rule's key, version, flag, severity, and fact. Imports are serialised with the dashboard's rule changes (`CisRule.with_write_lock`) and audited with the system actor; the dashboard's upload is the same import, audited with the operator.
- **Storage.** `cis_rules`: the stable key, the enabled flag, and the current version. `cis_rule_versions`: one row per definition, never changed (`readonly?`), numbered from 1; an import creates one only when the definition's content hash changes.
- **Audit.** `rule.created`, `rule.edited` (each changed field before and after, and the version), `rule.enabled`, `rule.disabled`; the audit page names the rule by its key.
- **Evaluation.** `CisRules::Evaluator.call(rule, facts, os)` (P2-S05) is a pure function returning `pass`, `fail`, `not_applicable`, or `not_readable`, with the observed value or the reason. It never runs rule data as code (a spec checks the rule code's tokens); patterns are anchored and time-limited.
- **Results** (P2-S06). `CisEvaluation.evaluate!(host_ids, rule_ids: nil)` evaluates each host's latest config snapshot, with the os from its inventory, and stores:
  - `cis_results`: one row per host and rule that can apply to it (UB-CIS-SKIP) with the result (`pass`, `fail`, `not_applicable`, `not_readable`, or `not_evaluated`), the observed value, the reason, and the rule version and snapshot used. A disabled rule, and every rule on a host with no config report, is `not_evaluated`. A rule whose `applies_to` cannot match the host's os has no row: readers derive its result (`CisEvaluation.derived`), not applicable, or not evaluated when it is disabled or the host has sent no config report.
  - `cis_result_changes`: a row only when a result changes (from, to, when, version, snapshot), so running evaluation again writes nothing new. Pruned by `Retention`; current results never are.
  - Each host is evaluated in its own transaction under its row lock, the lock agent writes take, so it never sees half of a config report.
- **When it runs.** `CisEvaluationJob` runs for a host after a new config snapshot and when its operating system changes. After a rule is created, edited, enabled, or disabled, a fleet-wide `EvaluationRun` evaluates it on every host, in batches of 1,000 hosts on the `evaluation` queue (#197), and the rule page shows its progress. All start once the transaction commits, so a rule import re-evaluates without agents.
- **Dry run** (P2-S14). `CisDryRun.call(rule)` takes an unsaved rule (a Hash as a rule file holds it, or a `CisRules::Definition`) and returns either its errors, each with a JSON Pointer into the rule (`CisRules::RuleFile.parse_rule`, the import's checks), or a preview: the hosts whose result would change if it were saved (current result, result under the definition, observed value) and the counts the edit and add-rule previews show (pass to fail, fail to pass, to not applicable, other changes, unchanged, not applicable, no config report; a host dropping from a real result to not applicable is listed). It evaluates as saving would, with `CisEvaluation.outcome`, writes nothing, contacts no agent, and takes no lock: six queries whatever the fleet size, in one read-only transaction (about 12 ms for 50 hosts with 300 rules).
- **Dashboard** (P2-D06). `/rules` lists the rules (`RuleList`; filters and sort in the URL) and links to each rule's page: its results on every host (`RuleResults`), its versions (`/rules/:id/versions/:n`, read-only), and its change log from the audit entries. Adding and editing go form, Preview (a POST that writes nothing: `RuleForm` builds the rule, the import's checks validate it, `CisDryRun` previews it), then Save, which is refused unless the preview's signature (`RulePreviewSignature`, 15 minutes) names exactly the rule submitted and goes through `CisRule.define!` under `CisRule.with_write_lock` with the operator as actor; an edit is refused if another version was saved since it began. Enable and disable have a confirmation page. Every rule audit entry records its `source` (`CisRule::SOURCES`: `file_upload`, `dashboard`, or `rules_import` for the rake task), which the change log names. Importing a file (`/rules/import`) previews it with `CisRules::ImportPlan` and keeps the file as a `RuleImportPreview` (below) so Apply imports exactly what was previewed.
- **Import previews.** `rule_import_previews` keeps an uploaded rules file while its preview is open (owner decision Q13): only a file that passed every check (at most 1 MiB; a check constraint holds the limit), one row per operator (a new upload replaces it), named by a random token in the URL and found only for the operator who uploaded it, and expiring 15 minutes after the preview. Applying, cancelling, or a later upload deletes it, and `RuleImportPreviewPruneJob` deletes expired rows every 5 minutes. It also keeps `CisRule.state_digest` from the preview: `CisRules::Import.call(..., expected_state:)` checks it under the write lock and raises `Stale` without writing if any rule was added, edited, enabled, or disabled since, and the dashboard then previews the same file again against the rules as they are.
- **Compliance.** `CisCompliance.for_host(id)` and `for_hosts(ids)` count passed, failed, not applicable, not readable, and not evaluated (a rule without a result yet counts as not evaluated, so the counts add up to the number of rules).
- **Image.** The schema is read at runtime from `FLEET_RULES_SCHEMA_DIR` (default `../docs/api/rules`); the Docker image copies `docs/api/rules` from the `api` build context.

### Config reports

`POST /api/v1/reports/config` (FR-2.1, DEC-07, DEC-08, P2-S02) takes the host's configuration facts keyed by the fact keys of the config fact manifest, as JSON or gzip, with the same limits as package reports (4 MiB of JSON, 1 MiB compressed). The response carries the server's `manifest_version`, so an agent with an older copy fetches the manifest again.

- **Validation.** The body is validated against `docs/api`; `lib/agent_api/config_report.rb` then checks each `ok` value against its fact in the manifest (type, length, range, list size) and refuses a NUL anywhere in a value. Any problem refuses the whole report, with a pointer per fact, and nothing is written. A manifest version newer than the server's is refused; a fact key the manifest does not have is ignored and logged, and kept in `ignored_keys`.
- **Missing facts.** Every manifest fact the report leaves out is stored as `missing`, with a reason: "not included", or, for a fact added after the report's manifest version, which version added it. Unordered lists are stored sorted, so a reordering is no change.
- **Storage.** `ConfigRecorder` stores a valid report under the host row lock:
  - `config_report_receipts`: report ids already processed. A retried report is answered `duplicate: true` and changes nothing.
  - `host_configs`: the current facts (`{key => {state, value, reason}}`, the form `CisRules::Evaluator` reads), counts per state, the content hash, the report's manifest version, and the ignored keys, updated on every report.
  - `config_snapshots`: the facts as they were, written only when the content hash changes. Retention keeps the newest per host.
- **Diff.** `ConfigDiff.between(older, newer)` (or `ConfigDiff.for(snapshot)`) lists facts added, removed, and changed, where a change of state or reason alone (ok to unreadable) counts.
- **Evaluation.** A new snapshot enqueues `CisEvaluationJob` for the host (P2-S06).

### Package reports

`POST /api/v1/reports/packages` (FR-2.3, DEC-07, P2-S08) takes every installed package, as JSON or gzip (`Content-Encoding: gzip`): at most 4 MiB of JSON, sent plain or once decompressed, and 1 MiB compressed. `AgentApiRequestGuard` lets this path's plain bodies past its general 1 MiB limit (`UNCOMPRESSED_LIMITS`).

- **Validation.** The body is validated against `docs/api`; `lib/agent_api/package_report.rb` then refuses a package listed twice for one architecture. `manager: unsupported` and `manager: unreadable` (dpkg is there, its database could not be listed) carry a reason and no packages; `skipped` names packages not listed as installed (an interrupted installation), stored sorted and without duplicates. A version dpkg would refuse is stored as reported; matching treats it as not evaluated.
- **Storage.** `PackageRecorder` stores a valid report under the host row lock:
  - `package_report_receipts`: report ids already processed. A retried report is answered `duplicate: true` and changes nothing.
  - `host_package_sets`: the manager (or that it is unsupported or unreadable, and why), the package count, the content hash, the skipped names, warnings, and `package_set_id`, the host's package set, updated on every report. After an unreadable report the count and the set are those of the last readable one.
  - **Package sets, stored once** (ADR 0028, #196, `PackageStore`): a list is split into 64 chunks by a hash of each package's source package, `COALESCE(source, name)`. Each distinct chunk (`package_chunks`, its packages in `package_chunk_entries`, indexed by source package) and each distinct set (`package_sets`: its 64 chunk ids) is stored once, found by its SHA-256, so hosts and snapshots with the same packages share one set, and a change stores only the chunks of the sources it touches. Sets and chunks nothing references are collected after each retention run (`PackageStore.collect!`), two days after their last use.
  - `package_snapshots`: the set's id (`package_set_id`) plus the skipped names, written only when the content hash changes (an unreadable or unsupported report is a snapshot with no set). Retention keeps the newest per host. `bin/rails packages:check_snapshots` reports a dpkg snapshot or host with no set, and ids that name nothing.
- **Diffs.** `PackageDiff.between(older, newer)` lists installed, removed, and changed packages, reading only the chunks in which the two sets differ; a change is an upgrade or a downgrade by dpkg's order (`lib/package_versions`, FR-2.4). A package in the older set and not the newer one is `removed`, or `skipped` (with the reason) when the newer report names it in `skipped`. A skipped name counts as present: installed after being skipped is `completed`, and skipped then neither listed nor skipped is `removed_skipped` (no version known). The class comment in `app/models/package_diff.rb` lists each kind's shape. With an unsupported or unreadable manager on either side the set is unknown, so the diff is not available (`available?` is false) rather than everything removed or installed.

### Report requests

An operator can ask a host's agent for fresh config, inventory, and package reports (FR-2.1, DEC-13, P2-S03) with "Request fresh reports" on the host page (`POST /hosts/:id/request_reports`, CSRF-protected, no confirmation page since it changes nothing on the VM). `ReportRequests` is the only code that changes `report_requests`:

- **Request.** One `report_requests` row per type, pending, with the operator and the server time, audited as `host.report_requested`. Only an active host can be asked. A partial unique index allows one pending request per host and type.
- **Rate limit.** One request per host and type every 5 minutes (`ReportRequests::COOLDOWN`), whatever happened to the previous one; a type still pending from an older request is left as it is. The page says when to try again.
- **Directive.** Every heartbeat carries the outstanding types as `"report_request": {"types": [...]}` (DEC-20) until each request ends. The first heartbeat that carries a request records `sent_at` (server clock) and its own `agent_time` as `delivered_agent_time` (agent clock). A host with nothing outstanding costs one indexed SELECT. An agent that ignores the directive is unaffected.
- **Satisfied.** `InventoryRecorder`, `PackageRecorder`, and `ConfigRecorder` call `ReportRequests.satisfy!` for every new report, changed or not. A report clears the request only when a heartbeat has delivered it and the report's `collected_at` is later than `delivered_agent_time`, recording the report id. Both times are the agent's clock, so clock skew cancels out and network delay can only make the check stricter; the one window is a report collected while the delivering heartbeat was in flight. A report from before delivery, or before any heartbeat carried the request, leaves it pending. A retried (duplicate) report clears nothing.
- **Expired.** A request no report answers within an hour (`ReportRequests::TTL`) stops being sent, and `ReportRequestExpiryJob` (every minute, `config/recurring.yml`) marks it `expired` with `expired_at`. Ended requests are kept for the host page and pruned by Retention after the retention window.

### Advisory data

Vulnerability advisories (FR-2.4, DEC-11, P2-S10, P2-S13) are OSV records for the fleet profile's ecosystems: `Ecosystems` (`app/models/ecosystems.rb`) maps an inventory's os id and version to one: the fleet profile lists `debian` `13` → `Debian:13` and `ubuntu` `26.04` → `Ubuntu:26.04:LTS` (DEC-01, DEC-36). The import also keeps `Debian:14`, the release trixie's backports are built from, for matching them once a full import has kept it (`Ecosystems::BACKPORTS`, `Backports`, #274). Records for other ecosystems are skipped.

- **Import** (`Advisories::Import`, `app/services/advisories`), from a `.json` file, a directory of them, or a `.zip` archive such as OSV's `all.zip`. Each run is one transaction, so input that cannot be read at all imports nothing.
  - **Idempotent** by advisory id and `modified`: the same or an older record changes nothing, and a newer one replaces the advisory and its packages. A record as modified as the stored one is written again when it names an ecosystem the stored one lacks or no longer names one (after an ecosystem is added to the import), and only that ecosystem's packages count as changed.
  - **Malformed records** are skipped and reported with where they were and why, and the valid records import.
  - **Limits:** each document is read to at most 2 MiB, and an archive may be at most `FLEET_ADVISORY_MAX_DOWNLOAD_MB` and hold at most a million documents and 8 GiB of JSON. For scale, measured by the owner on 2026-11-07, OSV's Debian `all.zip` was 77.4 MiB zipped, 73,658 JSON records, 260.9 MiB of JSON in all, and its largest record 34.1 KiB (`DLA-4008-1.json`). That leaves 6x to 60x headroom for growth and more releases; check the limits again when distributions are added.
  - **Stored:** text has control characters removed and a length cap, and only `http` and `https` reference URLs are kept.
  - **Severity** is normalised to critical, high, medium, low, or unknown by the rule in `Advisories::Severity` (a CVSS v3 score, then a severity word, then a Debian urgency), keeping the raw value.
  - **Withdrawn advisories** are kept and marked. A *full* import (the refresh, or `FULL=1`) is the whole data set for its ecosystems, so an advisory it does not contain is marked withdrawn as `absent`: OSV moves withdrawn records out of an ecosystem's archive. That sweep is skipped when any record was malformed, and spares advisories newer than the newest record in the import.
  - **Withdrawal guard.** Every full import is guarded against mass withdrawal: the scheduled refresh, `bin/rails advisories:import FULL=1`, and a full upload (review of #129, owner decision). Before the absence sweep writes, the import counts per ecosystem how many current advisories it would mark withdrawn. If that is more than `FLEET_ADVISORY_WITHDRAW_SHARE` (0.10) of an ecosystem's current advisories, or any of them when the import has fewer than `FLEET_ADVISORY_WITHDRAW_MIN_RECORDS` (1,000) records for that ecosystem, it is refused: nothing is written, and the import is recorded as held back (its own state, `held_back`, not a failure) and audited as `advisory.import_held_back` with the counts per ecosystem. The share is of the ecosystem's current advisories before the import, so advisories it adds cannot dilute it. An operator's allowance is a ceiling, not a bypass: once one is given, each ecosystem may withdraw at most its allowed count (none for one it does not name), whatever the thresholds say (review of #131). The rule and its thresholds are the same for every ecosystem.
    - **Scheduled refresh:** a refusal is not a fault, and is shown as "Held back", never as failed. The job ends normally, so it is not retried and does not show as a failed job, and the data stays as it was. The Data sources page and the freshness notice on every page that shows it warn that the refresh was held back and the data may be going stale. An operator confirms the counts on the refusal's page (`POST /data-sources/imports/:id/confirm-withdrawals`, a box naming each count; once per refusal; audited `advisory.withdrawals_confirmed`), which downloads the feed again as a manual refresh allowed to withdraw at most those counts. The archive is downloaded again rather than kept, since a full archive is larger than the upload store holds; a new download that would withdraw more is refused again.
    - **`bin/rails advisories:import FULL=1` and `advisories:refresh`:** a refusal prints the counts and the exact allowance, and the task is run again with `ALLOW_WITHDRAWALS=<ecosystem>:<count>[,...]` (for example `ALLOW_WITHDRAWALS=Debian:13:41`; the count follows the last colon).
    - **Upload:** the result page offers the same confirmation, and the file is kept an hour for it.
  - **Audit:** every import is audited (`advisory.imported`, `advisory.import_failed`) with the operator or the system as actor, the source, and the counts.
- **Two feeds** (UB-OSV, ADR 0036 section 4; `Advisories::Feeds`). Debian's OSV archive (`FLEET_ADVISORY_FEED_URL`) and Canonical's Ubuntu archive (`FLEET_UBUNTU_ADVISORY_FEED_URL`, `osv-all.tar.xz`). `advisory_imports.feed` and `advisory_refresh_attempts.feed` say which; imports, the conditional request, freshness, failure counts, the held-back notice and its confirmation, the manual refresh's cool-down, retention of attempts and the audit entries are all per feed. An import keeps only its feed's ecosystems (`Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` for Ubuntu), never changes or sweeps another feed's advisory (`other_feed` counts a record that would), skips `LSN-…` Livepatch notices (`skipped_lsn`), and counts a refused record per ecosystem it names (`malformed_by_ecosystem`, an error on Data sources and "not fully checked" on the host's tier). Ubuntu's archive is read by the bounded `Advisories::TarXzReader` (the system's `xz -dc` in a child process, `Advisories::Xz`, read to the end so the stream's integrity is verified), with the caps in `docs/operations/configuration.md`, stored in batches bounded by records and range events, and imported within 30 minutes. An upload is attributed to its records' feed; one with records of both is refused, and a `tar.xz` upload is refused with a pointer to the offline import.
- **Storage.** `advisories` holds each advisory at its newest version. `advisory_packages` holds one row per advisory, ecosystem, and source package, with the OSV `ECOSYSTEM` ranges' events, indexed by ecosystem and package for matching. `advisory_imports` records every import, which is how freshness is known.
- **Scheduled refresh.** `AdvisoryFeedRefreshJob` runs every 6 hours in production (`config/recurring.yml`).
  - It downloads `FLEET_ADVISORY_FEED_URL` over HTTPS with the certificate verified, within 15 minutes for the whole exchange, and imports it as a full data set. The request is conditional (`If-None-Match`, `If-Modified-Since`) unless the last download had malformed records.
  - A failure of any kind is retried with backoff. After the last attempt it is recorded and audited, and the job fails, so it shows on the failed-jobs banner and in `/health`.
  - Errors and logs name only the feed's host, never its path, query, or token.
- **Manual refresh cool-down** (P2-S15). `Advisories::ManualRefresh.request!(actor:)` is the dashboard's "Refresh now": it enqueues the same `AdvisoryFeedRefreshJob` as the schedule, unless the last refresh of any kind (manual, scheduled, or `bin/rails advisories:refresh`) started less than `FLEET_ADVISORY_REFRESH_COOLDOWN` seconds ago. Then it is refused with the time a refresh is next allowed, and starts nothing.
  - Each refresh records when it started in `advisory_refresh_attempts`. The check and the record run under one PostgreSQL advisory lock, so two operators clicking together start one refresh. Retention keeps the newest attempt however old, since it holds the cool-down.
  - The schedule and the rake task are never refused, but they count: the next manual refresh waits for the cool-down after them.
  - Both outcomes are audited with the operator as actor (`advisory.refresh_requested`, `advisory.refresh_refused`) and the time a refresh is next allowed. The import a manual refresh leads to is attributed to that operator.
  - `Advisories::ManualRefresh.next_allowed_at` is when the button can next be used (nil: now), for the disabled button and its "available again" text.
- **Freshness.** Data is as fresh as the last successful full import with records for the ecosystem. The fleet page shows when each ecosystem's data was last updated, and a warning when it is older than `FLEET_ADVISORY_MAX_AGE_HOURS` or was never refreshed. A partial import adds data but does not count.
- **Dashboard** (P2-D06, `/data-sources`, "Data sources" in the navigation): freshness, current and withdrawn advisories, and active hosts per ecosystem (the set the Compliance page lists); the scheduled feed (its host and path only, never the token, userinfo, or query string); "Refresh now" behind a confirmation, disabled with the time it is available again during the cool-down, and refused by the server if a stale page sends it; the latest 10 imports with who and what they did; and uploading a `.json` record or a `.zip` archive of them, with a result page (`/data-sources/imports/:id`) listing counts and each malformed record's location, id, and reason. A full import (advisories the file lacks are marked withdrawn, which can resolve findings) needs its confirmation; the server refuses one without it.
  - **Uploads are imported in the background, and are for small files** (owner decision on #129). An upload is at most 64 MiB, the server's request body limit (`config/puma.rb`); a larger body is refused before it is parsed. A full archive (OSV's Debian archive is about 80 MB and growing) comes through the scheduled feed or `bin/rails advisories:import`, not the upload.
    - The file is stored with its import, `queued`, in one transaction: `advisory_uploads`, a `bytea` row tied to the operator and the import, bounded to 64 MiB by a check constraint. At most 3 are stored at once. The upload is audited (`advisory.uploaded`).
    - It lives in the database, not on disk, so the import job can read it whichever process or container runs it, and nothing lands where the web server could serve it.
    - `AdvisoryUploadImportJob` marks the import `importing`, imports the file through a private temporary file, and finishes the same row, audited with the operator. It stores the re-matching summary for the result page.
    - The job deletes the stored file however the import ends. `AdvisoryUploadPruneJob` runs every 10 minutes and deletes any file left an hour after its upload (a job that never ran or was interrupted), failing its import with a reason.
    - **Limits** (`Advisories::Reader::UPLOAD`, much lower than the feed's): 256 KiB a record (a larger one is reported as malformed), 200,000 records, and 512 MiB of JSON in all. These would hold the measured Debian archive's contents too (above); only the 64 MiB cap keeps a full archive out. Reading and storing may take 10 minutes once the import lock is held, and the job waits at most 2 minutes for that lock (a feed refresh importing); a lock wait that runs out is retried.
    - A file that cannot be read, or that breaks a limit or the time limit, fails the import with the reason, with no retry. Any other error is retried with backoff; after the last attempt the import is failed with a reason and the job fails, so it shows on the failed-jobs page and in `/health`.
    - **Full uploads are guarded** like every full import (the withdrawal guard, above). The refused file is kept for an hour, and a confirmation naming the counts (`advisory.withdrawals_confirmed`) imports it again, allowed to withdraw at most those counts.
    - The import's page refreshes itself every 2 seconds while it is queued or importing, then shows the result.

```sh
bin/rails advisories:import FILE=path/to/all.zip FULL=1   # a complete archive, for a server without internet access
bin/rails advisories:import FEED=ubuntu FILE=osv-all.tar.xz FULL=1  # Canonical's Ubuntu archive (UB-OSV)
bin/rails advisories:import FILE=path/to/DSA-5800-1.json  # one advisory (or a directory of them)
bin/rails advisories:refresh [FEED=ubuntu]                # run a feed's scheduled refresh now (Debian's by default)
bin/rails advisories:status                               # freshness per ecosystem and each feed's last import
```

The settings (the feed, its token, the download limit, the staleness warning, the withdrawal guard, and the refresh cool-down) are in [docs/operations/configuration.md](../docs/operations/configuration.md#advisory-data).

### Debian triage

Debian's own triage beside each finding (P2-S16, FR-2.4, FR-2.5, [ADR 0022](../docs/decisions/0022-distribution-triage.md)): the Debian Security Tracker's JSON document (`https://security-tracker.debian.org/tracker/data/json`) is a second advisory data source beside OSV. It is an **annotation**: importing it never changes a finding's state, its severity, or any count, and never starts matching (`spec/services/debian_triage/import_spec.rb`). The views (P2-D08) are below.

- **Releases.** `config/triage_releases.yml` maps a host's inventory (`ID`, `VERSION_ID`) to the tracker's release name: `debian` `12` → `bookworm`, `13` → `trixie`, `14` → `forky`, and no `VERSION_ID` → `sid`. Adding one is a change to that file, checked at boot. **Only the releases active hosts report are imported** (owner decision on #135): the import maps every active host's inventory through the table and keeps those releases. A release no active host reports any more, or one taken out of the table, has its stored data deleted at the next import, without the truncation guard (dropping a release the fleet does not use is expected), and the audit entry says so. A release a host starts reporting is imported at the next refresh; until then its findings say Debian's triage has not been imported yet for it. With no active host on a listed release, the refresh downloads nothing and records that nothing was imported.
- **Import** (`DebianTriage::Import`, `app/services/debian_triage`). Per release, source package, and CVE it stores the status (open, resolved, undetermined), the urgency (normalised to unimportant, low, medium, high, or end-of-life, or none for "not yet assigned"; the raw text kept), the fixed version, the no-DSA note and its reason (none for a plain no-DSA, postponed, ignored), `next_point_update`, and the CVE's scope. Only CVE ids are kept (the tracker's `TEMP-` ids are counted), and other releases are counted. An entry or a release's data not in that shape is skipped and counted as malformed; a document that cannot be read at all stores nothing.
  - **Streaming reader, bounded memory.** `DebianTriage::Reader` scans the document's top level itself, 1 MiB at a time, and parses each source package's value on its own (`JSON.parse`, at most 5 levels deep, at most 64 MiB a package), so memory is bounded by the largest package rather than the document. The document may be at most `FLEET_DEBIAN_TRACKER_MAX_DOWNLOAD_MB`.
  - **Measured.** The owner measured the real file on 2026-11-07: 88,313,054 bytes (84.2 MiB), 4,180 source packages, 79,646 package/CVE entries. `bin/rails runner script/measure_debian_triage.rb` generates a document of that shape and those counts (89.1 MB; `spec/support/debian_tracker_document.rb`) and measures each step in its own process (Linux, Ruby 3.3, on the development machine of 2026-11-07): the Rails process alone peaks at 100 MiB; reading it with the streaming reader peaks at 181 MiB in 3.3 s, against 461 MiB for `JSON.parse` of the whole document; an import of one release, trixie (77,655 rows: every CVE entry has trixie data in the generated document, an upper bound), peaks at 180 MiB and takes 5 s, about the same when it replaces stored data, and the table is then 16 MB (31 MB just after a replace, until autovacuum reclaims the old rows). `RELEASES=bookworm,trixie` measures more releases. The 512 MB download limit is 6x the measured size. Pass `FILE=json` to measure a real download instead.
  - **One transaction.** The document is read once into a temporary table, then each release's stored data is replaced from it in the same transaction, so a release shows its old data or its new data, never a mix. Imports are serialised by a PostgreSQL advisory lock.
  - **Truncation guard** (like the OSV withdrawal guard, review of #131). A release whose stored entries the document would drop more than `FLEET_ADVISORY_WITHDRAW_SHARE` (0.10) of keeps its previous data, and the import is recorded as held back (`held_back`, not a failure) with the counts per release (stored, in the file, dropped), audited as `advisory.triage_import_held_back`. The other releases are stored. It shares `FLEET_ADVISORY_WITHDRAW_SHARE` with the OSV guard rather than having its own setting (owner decision on #135); the OSV guard's record floor is not used, since a release's own stored count is the reference. A release dropped because no active host reports it is not guarded. `bin/rails advisories:triage_refresh` and `advisories:triage_import` print the counts and the exact allowance, `ALLOW_DROPS=<release>:<count>[,...]`, which is a ceiling, as `ALLOW_WITHDRAWALS` is.
  - **Audit:** every import is audited (`advisory.triage_imported`, `advisory.triage_import_failed`, `advisory.triage_import_held_back`) with the source and the counts.
- **Storage.** `triage_entries`: one row per tracker (`debian`), release, source package, and CVE. `triage_imports`: every import, with its outcome, counts, the releases it stored, and the releases it dropped (`removed_releases`), which is how freshness is known; kept however old, as `advisory_imports` are, and not pruned by retention.
- **Scheduled refresh.** `DebianTriageRefreshJob` runs every 6 hours in production, 15 minutes after the OSV refresh (`config/recurring.yml`). It is its own job, so a failure never blocks an OSV refresh or matching. It downloads `FLEET_DEBIAN_TRACKER_URL` with `Advisories::Feed` (HTTPS with the certificate verified, 15 minutes for the whole exchange, at most 3 HTTPS redirects), conditionally (`If-None-Match`, `If-Modified-Since`) after a clean success of the releases hosts report now; "not modified" counts as a refresh. A failure is retried 5 times with backoff, then recorded, audited, and left as a failed job. A held-back import ends the job normally.
- **Freshness** (`DebianTriage::Freshness`): per release, as fresh as the last import that stored it, and never imported again once an import dropped it until one stores it; stale past `FLEET_ADVISORY_MAX_AGE_HOURS`, apart from OSV's freshness.
- **In the dashboard** (P2-D08, approved mockups `docs/mockups/phase-2/host-vulns.html`, `host-vuln-package.html`, `host-vuln-package-libc6.html`, `data-sources*.html`; owner decisions T1 to T8 on #134). `DebianTriageHelper` draws each line; every tracker value is escaped, Debian's note is quoted verbatim up to 200 characters, and the only link is `DebianTriage.tracker_url_for` (a validated CVE id). Nothing in it changes a finding's state, severity, a filter other than the chip, or a count (`spec/requests/debian_triage_views_spec.rb` compares the pages with and without triage data).
  - **Vulnerabilities tab.** A "Debian:" line under the advisory of each open and reopened row, or "Debian triage not available" with the reason; a legend; the release's triage freshness in the freshness line; the "Debian: no security update planned" chip (`?debian=no_dsa`: a no-DSA note of any reason, on the open and reopened list, counted over it whatever the other filters); and a blue notice when the release's data is stale.
  - **Package page.** A "Debian's triage (release)" column on every row with the explanation, the CVE's scope, and a link to the tracker's page for each CVE it has; never Debian's bug number. "Debian triage for" in the installed package's facts.
  - **Data sources page.** A "Debian Security Tracker" panel (triage only), kept to status, problems, and the latest activity (#148): per release that active hosts use, its freshness, last import, entries kept (the no-DSA, postponed, and ignored split in a closed disclosure), and hosts; one short notice when it is off, out of date, or held back; the source and the next refresh in one line; and the recent tracker imports with a short summary each (the full counts are in the audit entry). How it works is in `docs/operations/health-and-jobs.md`, "Debian triage", which the panel names. No upload and no button of its own.
  - **Refresh now.** The one button refreshes OSV and then the tracker, under the one cool-down and audited as one `advisory.refresh_requested` (with `triage_source`), unless `FLEET_DEBIAN_TRACKER_URL` is empty. `AdvisoryFeedRefreshJob` enqueues `DebianTriageRefreshJob` with the operator once its refresh is done, whatever the outcome; a tracker failure is the tracker job's own and never changes the OSV import.
  - **Queries.** At a host with 500 findings the tab takes 28 queries (24 before) in about 150 ms, and the package page 28 (24 before), the same at 1 finding (`SHOW_TIMINGS=1`).
- **For the views** (`FindingTriage`, `app/models/finding_triage.rb`): `FindingTriage.load(findings)[finding]` gives the triage entries for a finding, joined on its source package, its host's release, and its advisory's CVE ids (its id for `DEBIAN-CVE-*`, its aliases and upstream ids for `DSA-*` and `DLA-*`), or the reason it is not available: the host's release is not in the table, the source is off with no current data, never imported, stale, the advisory names no CVE, or the tracker has no entry. A page takes 4 queries whatever its size (3 when the advisories are loaded).

```sh
bin/rails advisories:triage_refresh                       # run the scheduled refresh now [ALLOW_DROPS=trixie:120]
bin/rails advisories:triage_import FILE=path/to/json      # for a server without internet access [ALLOW_DROPS=trixie:120]
bin/rails advisories:status                               # also shows each release's triage freshness
```

| Setting | Default | |
|---|---|---|
| `FLEET_DEBIAN_TRACKER_URL` | `https://security-tracker.debian.org/tracker/data/json` | The tracker's JSON document the refresh downloads: outbound HTTPS to `security-tracker.debian.org`. HTTPS only, or empty to turn the refresh off; findings then say Debian's triage is not available, unless a file was imported by hand within `FLEET_ADVISORY_MAX_AGE_HOURS` |
| `FLEET_DEBIAN_TRACKER_MAX_DOWNLOAD_MB` | `512` | The largest document downloaded or imported (measured at 84.2 MiB). A whole number, at least 1; anything else stops the server at boot |

`FLEET_ADVISORY_MAX_AGE_HOURS` and `FLEET_ADVISORY_WITHDRAW_SHARE` (above) apply to the triage too.

### Ubuntu triage

Ubuntu's own triage beside each Ubuntu finding (UB-TRIAGE-SOURCE, [ADR 0036](../docs/decisions/0036-ubuntu-2604-lts.md) sections 4 and 5, DEC-22): Canonical's VEX archive (`vex-all.tar.xz`), the second tracker beside Debian's, an annotation as Debian's is. How to run it is in [docs/operations/health-and-jobs.md](../docs/operations/health-and-jobs.md#ubuntu-triage); the settings (`FLEET_UBUNTU_TRIAGE_URL`, `FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB`) in [configuration.md](../docs/operations/configuration.md).

- **Import** (`UbuntuTriage::Import`, `app/services/ubuntu_triage`). The archive is read by UB-OSV's bounded tar.xz reader with the VEX caps (`UbuntuTriage::VEX_LIMITS`) and a 30-minute wall-clock limit. `UbuntuTriage::Document` reduces each `vex/cve/` document to (pocket, source package, CVE) rows from its statements' `arch=source` purls, with UB-SPIKE's mapping; a document whose bytes name no kept release (and have no `%`) is skipped before it is parsed, and one that fails to parse or validate is malformed while the rest imports; an error writing the rows fails the import. The read runs outside any transaction, writing COPY rows to a temporary file per pocket (unlinked at once; leftovers older than the limit are swept at the next import) in batches flushed by count and size, refused past 1,000,000 rows or 256 MiB of rows, each field bounded, before anything is staged. Then one short transaction, with its own 5-minute limit, checks the truncation and growth guards per pocket (`resolute`, `esm-infra/resolute`, `esm-apps/resolute`; an empty pocket guarded too after a first import) against the rows read, stages only the pockets that pass and applies only their differences. An archive read while a later import stored meanwhile stores nothing. Changes go to the daily re-triage as `TriageSignalChange` kind `tracker`, tracker `ubuntu`. Debian's import is untouched: each import reads, replaces and drops only its own tracker's rows, under its own lock.
- **Measured** on the real archive of 2026-12-08 (81.8 MiB, 31.0 GiB, 87,673 documents), streamed, never unpacked, on a 2-CPU build VM shared with another test run (Ruby 3.3.6, PostgreSQL 16), through `bin/rails runner`, so the RSS is the whole Rails process (111 MiB idle):

  | Import | Wall | Read | Transaction holding an xid | Temporary files | WAL | Dead rows | Peak RSS (Ruby / xz) |
  |---|---|---|---|---|---|---|---|
  | First, empty table | 446 s | 440 s | 4 s (store 5.3 s) | 20.7 MB | 113 MB | 0 | 351 MiB / 66 MiB |
  | Again, unchanged | 444 s | 439 s | 5 s (store 5.5 s), 0 rows written | 20.7 MB | 0.4 MB | 0 | 329 MiB / 66 MiB |
  | Again, unchanged, before the review of #460 | 416 s | inside the transaction | 415 s | 30 MB | 126 MB | 322,036 | 332 MiB / 66 MiB |
  | The second review's hostile archive (330 KB; 999,600 rows of about 2.4 KB), after the real one | 55 s, refused | 55 s | none | 250.5 MiB, then removed | 0 | 0 | 676 MiB / not sampled |

  Both imports stored 322,036 rows (318,685 `resolute`, 3,351 `esm-apps/resolute`; UB-SPIKE's counts exactly) and the table is 62 MB. Ruby used 377 to 400 s of CPU and `xz` 24 s; the read's wall time is recorded with each import (`read_seconds`), and Data sources warns past half the 30-minute limit. The pre-check skips 33,062 documents and saves about 3% of the CPU. **Worst case under the caps:** one 62 MiB document of 990,000 JSON values that is all `resolute` source purls (330,000 rows) peaked at 633 MiB (the hostile archive's 61 MiB documents, 676 MiB), the reader's entry, its long-number check, `JSON.parse` and the rows together; `xz` is held to 256 MiB of decoder memory and 768 MiB of address space; on disk, the byte cap bounds the temporary files at 256 MiB, about 12x the real archive's 20.7 MB of rows, and the row cap the staged rows at about 3x its 322,036.
- **For the views** (`FindingTriage`): a Ubuntu finding reads the row of the pockets its profile reads (`UbuntuTriage::Pockets`), with ADR 0036 section 5's precedence; with none, another pocket's row is shown as that pocket's. The Ubuntu chip (`?triage=deferred_or_ignored`) is one SQL count with the same precedence (`Pockets::PICK_SQL`).

```sh
bin/rails advisories:triage_refresh TRACKER=ubuntu                          # run the scheduled refresh now [ALLOW_DROPS=esm-apps/resolute:40]
bin/rails advisories:triage_import TRACKER=ubuntu FILE=vex-all.tar.xz       # for a server without internet access
```

### Exploitation signals

CISA's Known Exploited Vulnerabilities catalog and FIRST's EPSS scores, for the triage buckets (VT-SIGNALS, FR-2.6, [ADR 0032](../docs/decisions/0032-vulnerability-triage-buckets.md)); how to run them is in [docs/operations/health-and-jobs.md](../docs/operations/health-and-jobs.md#exploitation-signals), and the settings in [configuration.md](../docs/operations/configuration.md#advisory-data).

- **KEV** (`Signals::KevReader`, `Signals::KevImport`, `app/services/signals`): the catalog's JSON, at most `FLEET_KEV_MAX_DOWNLOAD_MB`, parsed whole. `kev_entries` keeps the CVE id (pattern-checked), date added, due date, known ransomware use, and vendor and product (cleaned, at most 128 characters), replaced in one transaction; the catalog version and counts are on the import (`signal_imports`).
- **EPSS** (`Signals::EpssReader`, `Signals::EpssImport`): the gzip CSV (or plain CSV), inflated 64 KiB at a time and split into lines by the reader, streamed into a temporary table with `COPY`, so memory is bounded by a batch of 5,000 rows. Limits: 64 MiB compressed, 512 MiB uncompressed, 2 million lines (blank ones count), 4 KiB a line, 10 minutes of reading, 10 decimals a number, and a score date at most a day ahead. The transaction sets `statement_timeout` and `idle_in_transaction_session_timeout` with `SET LOCAL`. Only CVEs stored advisories name (their id without `DEBIAN-`, and their aliases) are kept in `epss_scores`, with the band (high from `FLEET_EPSS_ENTER` until below `FLEET_EPSS_LEAVE`). A file older than the stored score date is refused.
- **CVSS vector parts.** `advisories.cvss_av`, `cvss_pr`, and `cvss_ui` are parsed at import from the v3 vector the severity rule scores (`Advisories::Cvss3.parts`), null for a v2 or v4 vector or none. Migration `20261120257003` filled them for advisories already stored.
- **Guards and audit.** Both refreshes download through `Advisories::Feed` (verified HTTPS, conditional, 15 minutes, retries; KEV follows no redirect to another host, EPSS only to `FLEET_EPSS_REDIRECT_HOSTS`). An import that would drop more than `FLEET_ADVISORY_WITHDRAW_SHARE` of the stored entries is held back (`ALLOW_DROPS=<count>` is a ceiling). Audited as `signal.kev_imported`, `signal.kev_import_failed`, `signal.kev_import_held_back`, `signal.kev_cleared`, and the same three for EPSS.
- **Hand-off to triage.** A signal never touches a finding. CVEs added to or removed from KEV (`kev`), KEV data appearing or cleared (`kev_all`), CVEs whose EPSS band changed (`epss`), and advisories whose vector parts or severity changed (`advisory`) are queued in `triage_signal_changes`, one row per kind and CVE or advisory, in the import's transaction, for the triage run (VT-BUCKETS) to claim and release by the protocol in `TriageSignalChange` (a changed CVE set touching KEV or the EPSS high band counts as an `advisory` change too).
- **Freshness** (`Signals::Freshness`): the last successful import, stale past `FLEET_SIGNAL_MAX_AGE_HOURS`; stale data is still used (B1). Shown on the Data sources page's two panels and in the freshness line on the fleet, Compliance, and host pages.

```sh
bin/rails signals:kev_import FILE=known_exploited_vulnerabilities.json [ALLOW_DROPS=12]
bin/rails signals:epss_import FILE=epss_scores-current.csv.gz [ALLOW_DROPS=120]
bin/rails signals:kev_refresh                          # also signals:epss_refresh
bin/rails signals:kev_clear CONFIRM=1                  # rules N1 and I5 stop applying until KEV is imported again
bin/rails signals:epss_reset CONFIRM=1                 # the way out of a wrong stored EPSS score date
```

### Vulnerability findings

`VulnerabilityMatcher` (P2-S11, FR-2.4, AC-2.4) moves each host's findings through their lifecycle from the verdicts of its package set's chunks, and `VulnerabilityMatcher::Chunks` matches each distinct chunk once per ecosystem (ADR 0028, #196).

- **Matching.**
  - It matches on source package name, or the binary name when dpkg records no source. A package's verdict depends only on its own version and source, so a chunk's verdicts (`chunk_matches`, with `chunk_evaluations` saying which chunks are matched against which import, and what could not be evaluated) hold for every host that has it.
  - Before a host's transitions, every chunk of its set is matched for its ecosystem against the newest succeeded import, if it is not already.
  - It applies OSV's range algorithm, `limit` included, with dpkg's version order (`PackageVersions`), never string comparison. A finding's fixed version is the fix of the range the installed version is in.
- **Findings.** `vulnerability_findings` holds one finding per host, advisory, and installed binary package (name and architecture), so each binary built from an affected source has its own. A row holds only the finding's lifecycle; its source, installed version, and fixed version are its chunk's verdict while it is active (`VulnerabilityFinding.with_details`), and `last_*` keep them as they were at its last transition for when it is resolved.
  - **States:** `open`, `resolved` with a resolution (`fixed`, `removed`, `withdrawn`, or `not_affected`), and `reopened` when the condition returns, for example after a downgrade or a reinstall.
  - **Timestamps:** `first_seen_at`, `resolved_at`, and `reopened_at`.
- **Not evaluated.** `host_vulnerability_evaluations` records each host's last run.
  - **A whole host** is "not evaluated", with the reason, when it has no inventory, is on a distribution outside the fleet profile, has no package report, has an unsupported package manager, has a package database that could not be read, or has no advisory data for its ecosystem. Its findings are left as they were.
  - **One package** whose version, or whose advisory's version, dpkg cannot parse is listed as not evaluated, and its finding is left as it was.
- **When it runs.** `VulnerabilityMatchJob` runs after each commit that adds a package snapshot (for that host). After each import, a fleet-wide `EvaluationRun` matches the chunks holding a changed source again, moves every other evaluation to the new import, and runs the transitions of the hosts on sets holding a chunk whose verdicts changed (#273), plus hosts not yet evaluated, in batches of 1,000 hosts on the `evaluation` queue (#197); Data sources shows its progress. Agents are not involved.
  - **Idempotent:** running it again changes nothing.
  - **Concurrency:** hosts are handled in batches, each in a short transaction holding its hosts' row locks (`FOR UPDATE`, in id order), the lock package reports take, so it never sees half of a report; each batch is sized to hold its locks for about 0.2 s.
  - **Cost:** matching grows with new chunks, not with hosts; a host's transitions are a fixed number of queries per batch whatever its package count.

```sh
bin/rails vulnerabilities:match   # match every chunk and every host again now
bin/rails packages:check_snapshots # check the package store's references
```

### Tasks (Phase 3, in progress)

Remote tasks are chosen from a fixed catalog; the server can never send a command line, script, or executable name (FR-3.1, AC-3.2). Operators create them in the dashboard (Tasks, then New task); the task list, task pages, and batch progress come with P3-DASH-TASKS.

- **Catalog.** `docs/api/tasks/task-catalog.json`, the same file the agent compiles in, loaded and linted at boot by `TaskCatalog` (`lib/task_catalog.rb`; a catalog that fails the lint stops the server with every problem listed). Format, lint rules, and how to add a type: [docs/api/tasks/README.md](../docs/api/tasks/README.md). `TaskCatalog.current.entry(type).parameter_errors(params)` validates parameters against the type's closed schema.
- **Policy.** `TaskPolicy.refusal(type, params)` adds the server's own checks (DEC-15: protected services, the restart allowlist, which is empty until P3-S06 adds its setting, so no restart task can be created yet). It runs at creation and, through `Task#refusal_reason`, at claim time.
- **Batches and tasks.** `TaskBatches.create!(request, operator:)` is the only code that creates them: a closed request (any other field, such as `command`, refuses it with nothing written), at most 25 selected hosts, the host count confirmed above 3 (DEC-14), and one independent queued task per active host whose agent supports and enables the type; other hosts are excluded and listed with the reason. Each task expires 24 hours after creation unless it has started (DEC-14).
- **Creating from the dashboard** (P3-S08). `TaskCreationsController`: four GET steps that write nothing (type, parameters, targets, confirm), then `POST /tasks`, which needs a recent second factor and the confirmation page's signed token (`TaskConfirmation`). A token over 30 minutes old, drawn for a different request, or showing different hosts than the request resolves to now is refused, and the confirmation is drawn again (owner decision Q13). The token's one-time id is stored on the batch (`task_batches.confirmation_token`, unique), so the same page cannot create two batches. Every refused `POST /tasks` is audited as `task.creation_refused`. Parameters are only ever chosen from lists (the restart service from the allowlist); there is no free-text field.
- **State machine.** `Task` changes state only through its transition methods, which follow `Task::TRANSITIONS`, raise `Task::InvalidTransition` otherwise, and write one audit entry each with the actor given. Terminal states (`succeeded`, `failed`, `timed_out`, `cancelled`, `refused`, `expired`) are read-only. The `tasks_guard` and `task_batches_guard` triggers (`db/functions/`, `db/triggers/`) enforce the same table, the immutability of a task's type, parameters, host, and expiry, and that batches and tasks are never deleted, whatever code writes the rows.

## Hostnames and operator sign-in

The server has two faces (DEC-05), each on its own hostname:

| Hostname (setting) | Serves | Reached through |
|---|---|---|
| Dashboard (`FLEET_DASHBOARD_HOST`) | Dashboard, sign-in, Google OAuth callback | The Cloudflare tunnel, behind Cloudflare Access |
| Agent API (`FLEET_AGENT_HOST`) | `/api/v1/*`, `/up`, and `/health` | The LAN only, through the agent TLS proxy |
| `localhost` | `/up` only | The container health check |

- **Host guard.** `lib/middleware/host_separation.rb` runs first in the middleware stack. It returns an empty 404 for a path on the wrong hostname or for an unknown host. Each route is also constrained to its hostname in `config/routes.rb`, as a second line of defence.
- **`X-Forwarded-Host`** is ignored unless the request comes from a trusted proxy (`FLEET_TRUSTED_PROXIES`), so a client cannot claim the other hostname.
- **Production** refuses to boot without both hostnames.
- **Development** uses `localhost` for the dashboard and `agent.localhost` for the API, both on port 3000.

**Operators sign in with Google** (DEC-06). There are no passwords and no sign-up.

- Only a Google-verified email on the allowlist can sign in. Anyone else is refused without a record being created.
- The allowlist is re-checked on every request, so removing an email signs that operator out on their next request.
- Sessions are server-side (`operator_sessions`). The encrypted cookie holds only a random token, and the table stores its digest. Signing out revokes the session, so a saved copy of the cookie stops working.
- Every dashboard controller requires sign-in unless it calls `allow_unauthenticated_access`. A spec enumerates the routes to enforce this.

```sh
bin/rails operators:allow EMAIL=you@example.com      # the first operator, and any later one
bin/rails operators:list
bin/rails operators:disallow EMAIL=you@example.com
```

Google OAuth needs a web client in Google Cloud. Its authorised redirect URI is `https://<dashboard host>/auth/google_oauth2/callback`, or `http://localhost:3000/auth/google_oauth2/callback` for development.

Settings and their defaults: [docs/operations/configuration.md](../docs/operations/configuration.md).

## Dashboard

Server-rendered Hotwire views built from the approved mockups in `../docs/mockups/phase-1/` (P1-DASH-FLEET). The styles are `app/assets/stylesheets/application.css`, with self-hosted fonts (OFL licences beside them in `app/assets/fonts/`).

- **Fleet list** (`/`): counts by status, search, tag and status filters, and sortable columns. All of it lives in the query string, so a view can be bookmarked. `FleetList` builds the list in two queries whatever the fleet size; retired hosts are never listed or counted.
- **Baseline** (UB-DEVIATIONS #388): each host compared with `config/baselines/<distribution>-<release>.yml` by `BaselineEvaluation`, from its last config report, its os and its kernel check: a panel on the host page (`hosts/_baseline`, words in `BaselineHelper`), the mark on the Packages tab, the fleet list's `baseline=deviates` filter and the operator API's codes. Anything not reported, not readable or over 3 days old is "not known", never a match.
- **Compliance** (`/compliance`, P2-D05): fleet-wide open CIS-aligned check failures and open vulnerability findings by severity, then every active host with its pass rate and its counts by severity; search, tag, status, and severity filters, sort, and page live in the query string. Hosts that are not evaluated say so and why, never zero. `FleetCompliance` counts everything in the database in a fixed number of queries; the fleet list shows the same counts in a summary panel and two columns.
- **Host detail** (`/hosts/:id`): current inventory (unreadable facts show "Not available" with the agent's warning), inventory history with the changed fields (`InventoryDiff`), enrollment and credential state, status history, and the host's audit entries. Operator actions arrive with P1-DASH-ACTIONS.
- **Audit log** (`/audit`, P1-AUDIT-PAGE): every audit entry, newest first, read-only. Filters (actor type and actor, action, target host, date range in whole UTC days, and "hide sign-ins") and the page position live in the query string. Pages are keyset ranges on `(occurred_at, id)`, 50 entries each, with a readable cursor (`before=2026-10-14T10:02:31.482113Z,4127`), so a page costs the same however long the log grows. `AuditLog` builds the query; the host page's "All entries for this host" link filters by host id. Onboarding approvals and rejections target the request; the log links a request to its host through the host's "Enrolled" entry and a re-enrollment approval's `host_id` (requests are pruned, the log is not), using two small partial indexes.
- **Settings** (`/settings`): the liveness thresholds.
- **Data sources** (`/data-sources`, P2-D06, VT-D03): advisory data freshness, the scheduled feed and "Refresh now", advisory file uploads, recent imports ("Advisory data", above), and the Debian tracker, KEV, and EPSS panels.
- **Agents** (`/agents`, P1-RELEASES): imported releases, which key signed each, and how many hosts in the fleet run it; imports from GitHub and by upload (below). Rollouts join this page with P1-UPDATES.
- **Install an agent** (`/agents/install`, P1-D08): the exact commands for the newest imported release that is not a pre-release (or `?version=`): install curl and minisign (ending with `sudo -k`), download the binary, manifest, and signature from the agent hostname into a new `mktemp -d` directory (with the server's certificate authority, if curl needs one, from `agent/trust` on GitHub), check the signature with `minisign` and the release public key from the repository on GitHub (at the release's tag, never from this server; #181), then the binary against the signed manifest of exactly that version, format, and target, run `fleet-agent install`, then approve; and the pre-registered-token and cloud-init variants. Every URL on the page comes from the one release shown. The page shows the key that signed the release, and warns when `FLEET_RELEASE_KEY_CURRENT` or `FLEET_RELEASE_KEY_NEXT` differs from the repository's `agent/release-keys` (copied into the image). A pre-registered host's token page shows the same download and check.
- **Host actions** (P1-D04): pre-register (the one-time token and install commands appear only in the response to that POST, marked `no-store`), edit, and, each behind a confirmation page and a CSRF-protected POST: revoke, re-enroll (instructions for `fleet-agent install --reenroll`, or a new one-time token), and retire (the hostname must be typed).
- **Onboarding approval** (P1-D07, `/onboard`): the installer's link opens `/onboard/<code>`, and signing in returns there. The page shows the code to match, what the VM reported, and, when the machine ID or hostname matches existing hosts, a choice between re-enrolling one and adding a new host. The code box answers unknown, expired, and decided codes alike. Code lookups are rate-limited per operator, and `/onboard/<code>` links that find nothing count against the same limit. The fleet page says while VMs are waiting, and the lists and outcomes update live.
- **Escaping.** Everything a host or operator supplied is rendered through Rails' escaping; nothing is marked `html_safe`. Inventory meters use width classes rather than inline styles.

### Live updates

Status changes reach open pages within seconds, over Turbo Streams on Action Cable (Solid Cable):

- Code that changes what the fleet shows calls `FleetBroadcast.hosts_changed(ids)` inside its transaction: heartbeat status changes, liveness evaluation, enrollment transitions, edits, and the first inventory. `FleetBroadcastJob` is enqueued only after the outermost transaction commits.
- The job sends a Turbo **page refresh**. Each open fleet list or host page re-requests itself with its own filters and sort, and morphs the result in, so list membership, order, counts, empty states, and the host header always agree with a fresh load. The stream element is `data-turbo-permanent`, so the subscription survives the morph, and a filter form the operator is editing is left alone (`keep_edits_controller.js`).
- `/cable` is mounted only on the dashboard hostname. A connection needs a live operator session from the dashboard cookie (`ApplicationCable::Connection`); it is rechecked every 30 seconds and closed at once on sign-out. Production accepts handshakes only from `https://$FLEET_DASHBOARD_HOST`.
- When the connection drops, the top bar reads "Reconnecting" and a banner warns that statuses may be out of date. After any interruption, however short, the page refreshes itself once to catch up, since broadcasts are not replayed. A first connection that never succeeds also ends in the banner (`app/javascript/controllers/live_status_controller.js`).

## Agent API and enrollment

The agent API lives under `/api/v1` (`app/controllers/api/v1`) on the agent hostname. Its contract is `../docs/api`: the conventions, error codes, schemas and examples.

- **Validation.** Request bodies are validated at runtime against `../docs/api/schemas`, so those files must be present wherever the server runs:
  - The path comes from `FLEET_API_SCHEMAS_DIR`, which defaults to `../docs/api/schemas`.
  - The server refuses to boot without the schemas.
- **Request guard.** `lib/middleware/agent_api_request_guard.rb` caps `/api/` bodies at 1 MB and stops Rails parsing or logging agent JSON. `Api::V1::BaseController` then reads, size-checks (per endpoint) and validates the raw body, and renders every failure as the documented error envelope.
- **Authenticated endpoints** inherit from `Api::V1::AuthenticatedController`. The host is always `current_host`, from the credential; never look a host up from the request. A spec enforces both rules.

Settings and their defaults: [docs/operations/configuration.md](../docs/operations/configuration.md).

### Onboarding

The default way to enroll (DEC-17). The installer starts a request and an operator approves it; nothing becomes a host until then.

- **`POST /api/v1/onboarding`** is unauthenticated, but served only on the agent hostname and limited per client address. It is also capped in how many requests may await approval, in total and per address. It creates an `onboarding_requests` row, not a host. The response carries:
  - a **device code**, which only the installer holds and which is stored as a digest;
  - a **user code**, such as `WDJB-MJHT`, for the operator to match with the terminal;
  - the approval URL on the dashboard.
- **Deciding.** An operator approves (`Onboarding::Approve`), either as a new host with the fields they enter or as the re-enrollment of a host they choose, or rejects (`Onboarding::Reject`). Both are audited. The approval page arrives with P1-DASH-ACTIONS (#10).
- **`POST /api/v1/onboarding/token`** is polled with the device code:
  - `202` while the request waits;
  - `429` when polled faster than the interval;
  - `403 onboarding_rejected` after rejection;
  - `410 onboarding_expired` when the code is unknown, expired, or already used;
  - `201` once approved, with the credential, exactly once. The host is created, or re-enrolled, in that same transaction.
- **Cleanup.** Requests expire after 10 minutes and are deleted a day later by `OnboardingPruneJob` (`config/recurring.yml`).

Settings and their defaults: [docs/operations/configuration.md](../docs/operations/configuration.md).

### Pre-registration

Until the dashboard's host actions arrive (P1-DASH-ACTIONS), hosts are created and enrolled from the command line. Each task prints the enrollment token once, and only its digest is stored.

```sh
bin/rails hosts:create DISPLAY_NAME="Media server" VM_HOSTNAME=vm-01.example.lan TAGS=media,lab
bin/rails hosts:enroll_token VM_HOSTNAME=vm-01.example.lan   # re-enrollment; or HOST_ID=...
```

`VM_HOSTNAME` is used instead of `HOSTNAME` because shells set `HOSTNAME` to the local machine's name.

- **Re-enrollment.** Issuing a token for an active or revoked host moves it to `pending`. An active host's old credential keeps working until the new token is redeemed, then stops immediately. Issuing a token also expires any earlier unredeemed token for the host.
- **Revocation.** `Host#revoke!` and `Host#retire!` revoke the host's credential in the same transaction.

### Agent releases

Signed agent releases ([docs/releases.md](../docs/releases.md), ADR 0018, ADR 0021) are imported into the server, which serves them to installers and agents on the agent hostname (P1-RELEASES).

- **Verification** (`app/services/releases`): the same checks as the agent (`agent/src/release`), in the same order, with Ruby's OpenSSL (Ed25519 and BLAKE2b-512; no extra gem). The minisign signature and its global signature over the trusted comment must verify against a configured release key, current or next, in minisign's pre-hashed mode; then the manifest must follow its format (strict SemVer without build metadata, the one target, a SHA-256, a size of 1 byte to 64 MiB, no other fields); then the binary must have exactly that size and SHA-256. A release that fails is refused with the reason. This is defence in depth: agents verify independently.
- **Importing.** From GitHub: an operator enters a version on the Agents page and `AgentReleaseImportJob` downloads the tag `agent-v<version>`'s assets from `https://github.com/$FLEET_RELEASE_REPOSITORY/releases/download/...` (the server needs outbound HTTPS to `github.com` and GitHub's download host). The signature is checked before the binary is downloaded. An unreachable GitHub is retried with backoff, then reported. `agent_release_imports` shows each import's outcome on the page. By upload: the three files of a GitHub release, verified while the operator waits, for a server without internet access.
- **Audit.** Every import (`release.imported`), refusal (`release.import_refused`), and failed GitHub import (`release.import_failed`) is audited with the operator as actor, with the version and the reason.
- **Storage.** `agent_releases` keeps the exact manifest and signature bytes; the binary is a file in `FLEET_RELEASES_DIR` (a persistent volume; Active Storage is not used), written to a staging file and renamed into place once verified. Releases are immutable, and never deleted while a host in the fleet runs them: the model and the `agent_releases_guard` trigger refuse it. A rollout holds a restricting foreign key to its release too (P1-UPDATES).
- **Downloads.** `GET /api/v1/releases/<version>/manifest`, `signature`, and `binary` on the agent hostname only (`docs/api/README.md`): no credential, limited per address, never `426`, with `ETag`, `Content-Length`, and byte ranges so a broken download resumes.

Settings and their defaults: [docs/operations/configuration.md](../docs/operations/configuration.md).

### Docker image

The image needs the agent API schemas, the rule file schema, the task catalog, and the agent's compiled-in certificate authorities and release public keys too, so build it from `server/` with `docs/api`, `agent/trust`, and `agent/release-keys` as named build contexts (`.github/workflows/cd.yml` does this):

```sh
docker build --build-context api=../docs/api --build-context trust=../agent/trust --build-context release-keys=../agent/release-keys -t fleet-security .
```

It runs Puma directly (`puma -C config/puma.rb`: plain HTTP on 3000 inside the container, HTTPS on 3443 with the server's certificate, ADR 0024), without Thruster: `HostSeparation` trusts forwarded headers only from the proxy that connected, and behind Thruster every request would come from loopback. Deploying it: [docs/operations/install-server.md](../docs/operations/install-server.md).

## Secrets

- `config/master.key` is generated locally and **never committed** (it is ignored). `config/credentials.yml.enc` is committed but cannot be read without that key. Back the key up with the database backup (NFR-2): a restored database without the key is not enough to run production.
- A fresh clone does not have the key. Development and test do not need it, and neither does the deployment, which sets `SECRET_KEY_BASE` instead ([configuration.md](../docs/operations/configuration.md#secrets)).
- Logs filter credentials, tokens, authorization headers, and session material (`config/initializers/filter_parameter_logging.rb`, covered by `spec/config/filter_parameters_spec.rb`).

## Layout notes

- `Dockerfile` is the Rails production image. `.github/workflows/cd.yml` builds and runs it on the server (P1-O03): one container on the existing PostgreSQL container's network, serving HTTPS on port 443 with the server's Cloudflare Origin CA certificate, for agents and the Cloudflare tunnel (ADR 0024, `config/puma.rb`, `lib/tls/server_tls.rb`).
- Kamal, Action Mailer, Action Mailbox, Action Text, Active Storage, and jbuilder were deliberately not generated.
