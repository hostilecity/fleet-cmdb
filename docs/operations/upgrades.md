# Upgrades that need a step of their own

Almost every upgrade is a merge to `main`: the deploy builds the image, starts the container, and the container migrates the database as it starts (`db:prepare`, [install-server.md](install-server.md#7-upgrade-change-a-setting-roll-back)). This page lists the upgrades that can need more, what they cost, and what to do.

**How such an upgrade shows itself.** A migration that would take too long at container start refuses before it changes anything, with a log line that starts `fleet-cmdb upgrade step needed:`. The container then stays up without serving: it does not restart into the migration again. `docker ps` still shows it `Up` (the image has no health check), while `/up` refuses connections, so the deploy's wait for `/up` fails and prints the container's log. **The dashboard and the agent API are down until the step is done**, for its whole length (hours on a very large database). Agents keep running and retry. They do not queue or replay what they missed (requirements, FR-1.2): when the server is back they send their current state. So changes in between are recorded as the state they led to, not one by one, and the hosts' status history has a gap for the outage.

## The rename to Fleet Security (#500)

**No step.** The server's folder moved from `cmdb/` to `server/`, and screens say "Fleet Security" ([ADR 0038](../decisions/0038-fleet-security.md)). No migration, no setting and no name on the server VM changes: the deploy replaces the same `fleet-cmdb` container on the same databases and volume, and backups carry on. Operators stay signed in and their second factors keep working. An authenticator app keeps showing "Fleet CMDB" for an account added before; one added later shows "Fleet Security".

- **Rolling back.** Re-run the Deploy run before this one ([install-server.md](install-server.md#7-upgrade-change-a-setting-roll-back)): a run ships its own commit with its own workflow, so it finds `cmdb/` again. Or revert on `main`.
- **Your own clone.** After pulling, move what git ignores from the old folder (`cmdb/.env`, `cmdb/config/master.key`, `cmdb/storage/`) to `server/`, then delete `cmdb/`.

### Rename the GitHub repository

The owner does this once, after the change above is deployed. **Never create a new repository called `fleet-cmdb`:** it would end GitHub's redirects, and the server, the install commands and op-works would then ask the new, empty one.

1. **Have two pull requests written, reviewed and green, but not merged:**
   - **here**, the follow-up that names the new repository: the install page and guide, the release import's default, the release docs, the backup unit, and the agent's own texts;
   - **in op-works**, its console's list of agent releases, and its install scripts. The list comes from `api.github.com` and follows no redirect, so from the rename until this is deployed the console refuses to install the agent on a VM. Agents already installed are not affected.
2. Check that no workflow is running (**Actions**), above all no Deploy or Agent release.
3. **Settings > General > Repository name:** `fleet-security`, then **Rename**. Environments, secrets, variables, rulesets, branch protection, releases and issues stay with the repository.
4. Merge the op-works pull request and deploy it.
5. Make the first two checks below, then merge the follow-up here. Its deploy is the third.
6. On each clone: `git remote set-url origin https://github.com/hostilecity/fleet-security.git`.
7. The checks, in this order:

   | Check | Expected | If not |
   |---|---|---|
   | **Settings > Actions > Runners** | The self-hosted runner is Idle | GitHub does not document this case. Remove the runner and register it again for the new address, with the same labels |
   | **Settings > Environments, Rules, Branches** | `production` and `release`, the `agent-v*` tag ruleset, and `main`'s required checks are there | Set them again ([docs/releases.md](../releases.md#repository-settings-the-release-relies-on)) |
   | The follow-up's **Deploy** run on `main` | Green, and `/health` as before | The app is still the old one: read the failed step |
   | `curl -fsSLo /dev/null -w '%{http_code}\n' https://raw.githubusercontent.com/hostilecity/fleet-cmdb/refs/tags/agent-v0.2.0/agent/release-keys/current.pub`, then the same with `fleet-security` | `200` twice | If the old name fails, only older copies of the install commands are affected: once the follow-up is deployed, the server uses the new one |
   | `gh attestation verify <0.2.0 binary> --repo hostilecity/fleet-cmdb` | Verified ([docs/releases.md](../releases.md#verifying-a-download-by-hand)) | Report it on #500 |

8. **Make a small agent release, 0.2.1**, once the follow-up has deployed. 0.2.0 is the newest release and is on every VM already, so the release workflow, the import and an agent update can only be checked with a new one. It also carries the agent's own new name: its systemd units and two installer messages say "Fleet CMDB" up to 0.2.0.
   1. Make the release ([docs/releases.md](../releases.md#making-a-release)).
   2. Download its binary from GitHub and run `gh attestation verify fleet-agent-0.2.1-x86_64-unknown-linux-musl --repo hostilecity/fleet-security`. It must verify under the **new** name.
   3. Import 0.2.1 on the **Agents** page. If that fails, the page says why; if `FLEET_RELEASE_REPOSITORY` is set in the variable `FLEET_EXTRA_SETTINGS`, it must name the new repository.
   4. Update one VM before the rest: start a rollout with that VM alone as the canary ([install-agent.md](install-agent.md#remotely-in-a-rollout)). Once it shows "Confirmed on 0.2.1", the next stage waits 30 minutes (`FLEET_ROLLOUT_STAGE_OBSERVE_MINUTES`, [configuration.md](configuration.md)) and then opens by itself. A failure or a rollback stops the rollout.
   5. In those 30 minutes, check that VM: `fleet-agent --version` prints 0.2.1 and `systemctl show -p Description fleet-agent` says "Fleet Security agent". Its page in the dashboard shows it online.
      - **All is well:** do nothing, or choose **Advance to the next stage** to go on at once.
      - **You need longer:** choose **Halt**. No other VM is offered the release until you choose **Resume**, which starts the 30 minutes again. If the setting is 0 there is no wait, so choose **Halt** as soon as the VM shows "Offered 0.2.1, waiting for its result": it finishes its update, and a VM not yet offered it would not start.
      - **Something is wrong:** choose **Cancel rollout**. The other VMs stay on their version.
9. Optional: the name on Google's sign-in screen. In the Google Cloud console, open **Google Auth Platform > Branding** (it was "OAuth consent screen") of the project the server's client ID belongs to, and set **App name** to `Fleet Security`. Only the owner can: it is not in this repository, and sign-in works whatever it says.

## Lost CIS and matching jobs come back by themselves (#529)

**No step.** Migration `20261225529001` adds the function `pending_config_snapshot_id` and the table `host_job_requests`, then looks at every host once, in batches of 10,000, and stores a request for each one whose latest report was never evaluated because its job was lost. It took 2 minutes at 1,000,000 hosts, so about 12 s at 100,000 and 1 s at 10,000. If it gives up because a lock was not granted within 3 s, run the deploy again: it starts over safely.

- **After it, some hosts may say that their latest config report is not evaluated yet.** They showed old CIS results before without saying so. Their jobs are queued within 10 minutes, at most 5,000 every 10 minutes.
- **Failed CIS jobs from before the upgrade** stay on **Failed jobs**, and count for `/health` for their 24 hours, even once the host is evaluated: they do not say which request they were for.
- **Rolling back.** The older code ignores both: leave them. It stores no request for the reports it takes, though, and the migration does not run a second time. **After rolling forward again, run this once:**

  ```sh
  docker exec fleet-cmdb bin/rails runner 'require Rails.root.join("db/migrate/20261225529001_create_host_job_requests"); CreateHostJobRequests.new.fill'
  ```

  It looks at every host as the migration did, and changes nothing for a host that needs nothing. It can run while agents report. Without it, a host whose job the older version lost says on its own pages, in its rows and in the operator API that its report waits. But the Compliance page does not count it, **No open failures** still lists it, a rule's page shows its result with no note, and nothing queues its job until its next changed report. The same holds for any report an older version takes while the migration runs. The deploy removes the older containers first, so on this server there is none.
- **To drop both,** run `bin/rails db:migrate:down:primary VERSION=20261225529001` before deploying the older image. The next upgrade then creates and fills them again.

## Hosts whose reboot state isn't known (#503)

**No step.** Migration `20261224503001` adds `host_applicability.reboot_unknown_reason`, fills it from the warnings of the inventories already stored, and builds a small partial index concurrently. No table is rewritten. If it gives up because a lock was not granted within 3 s, run the deploy again: it starts over safely.

- **After it, some hosts may read "Not known" where they read "0 work items" or "Nothing to install".** Their agent could not tell whether a reboot is required, and had said so before; the host's page now shows the reason.
- **Rolling back.** The older code ignores the column. To drop it, run `bin/rails db:migrate:down:primary VERSION=20261224503001` before deploying the older image.

## The baseline of each host, and its filter (#388)

**No step.** Migration `20261222388001` adds `host_configs.baseline_state` and `host_compliance_summaries.baseline_state` with a constant default, so no row is rewritten, and the triggers that keep them; `20261222388002` builds two partial indexes concurrently. Each table is changed in a transaction of its own, which gives up if its lock is not granted within 3 s, for example while a long matching transaction is open. **If the migration gives up, run the deploy again**: it starts over safely, and builds an index again that a stopped run left unusable.

- **Mirrors.** Ubuntu's and Debian's own archive hosts are allowed as they are. If your VMs install from a mirror, name it in `FLEET_UBUNTU_APT_HOSTS` or `FLEET_DEBIAN_APT_HOSTS` ([configuration.md](configuration.md#the-baseline)), at any time.
- **What shows at first.** Every host reads "Baseline not known" in the fleet list, and "Deviates or not known" lists every active host, until its next config report (every 6 hours). A host whose agent is older than #387 stays there: its agent does not report the baseline's facts. A Ubuntu host also needs its running kernel checked (#384).
- **New caveats in the operator API**, served from the first request on, for existing hosts too. A gate that accepts no unknown host code then refuses every host that has one, so decide first which ones it accepts ([fleet-operations.md](fleet-operations.md#service-credentials)):
  - `kernel_not_matched`, `kernel_track_hwe`: the running kernel, or its metapackage;
  - `apt_sources_outside_baseline`, `security_source_missing`, `vendor_packages_untracked`, `snaps_installed`: where packages come from. The third is on every host with Docker's or PostgreSQL's packages;
  - `pro_services_incomplete`, `pro_contract_expired`, `livepatch_active`: Ubuntu Pro;
  - `auto_updates_off`, `needrestart_not_list`: updates and restarts. A stock Ubuntu host has the second, and `apt_sources_outside_baseline` for its backports and multiverse;
  - `baseline_unknown`: every host whose agent does not send the new facts. Update the agents first.
- **Rolling back.** The older code ignores the columns; the triggers keep running and do no harm. A report the older code records keeps the state of the last one the newer code did, which the next report after rolling forward replaces. To drop the columns, run `bin/rails db:migrate:down:primary VERSION=20261222388002`, then `bin/rails db:migrate:down:primary VERSION=20261222388001`, before deploying the older image.

## Hosts with Ubuntu Pro are matched on a Pro profile (#389)

**No step and no migration.** A Ubuntu host moves to a Pro profile when its config report shows Ubuntu Pro with an ESM service, which needs the Pro facts in the server's manifest and an agent that reads them (UB-AGENT-EVIDENCE, #387). Until both are there, nothing changes.

- **What runs.** Each such host's next config report (within 6 hours by default) queues its own match, so the move is spread over one report interval. A move writes the stored profile of every active finding of the host: about 0.7 to 1 s and 3 to 8 MB of write-ahead log for a host with 4,480, holding only that host's row ([benchmark.md](benchmark.md#hosts-moving-to-a-ubuntu-pro-profile-389)). The first Pro host also has its package chunks matched for the Pro profile once, which later hosts with the same packages reuse.
- **What an operator sees.** On a host with the service, findings whose fix is in that ESM service go from Needs attention to Fix available, marked "(Pro)", and those whose Pro fix is already installed resolve as fixed.
- **Rolling back.** The older code knows the Pro profiles but gives no host one: its next match of each Pro host moves the host back to the standard profile. It does not write the stored profile of the findings already open, so until this version is back their reasons can read "Re-triage pending". Matching happens at the host's next package report; `bin/rails vulnerabilities:match` does it for every host at once.

## Ubuntu's statuses decide Ubuntu hosts' buckets, and Pro-only fixes are Needs attention (#386)

**No step.** Migration `20261219386001` adds `vulnerability_findings.pro_fix` and `host_compliance_summaries.pro_fix_count`, `NOT NULL` with a constant default, so no row is rewritten (each `ALTER` gives up if its lock is not granted within 3 s), and replaces the summary functions with versions that count it (`host_compliance_counts` v07, `host_compliance_summaries_refresh` v06, `host_compliance_summaries_changed` v08).

- **What runs.** Migration `20261219386002` queues one background re-match of every chunk evaluated for a profile reading `Ubuntu:26.04:LTS`, then of the hosts on sets holding them, when any Ubuntu chunk has been matched, as #383's and #384's did (below), at the same cost. Ubuntu verdicts' bases then read Ubuntu's triage (F2, I3, I4, N3, L4), and a fix only Ubuntu Pro publishes, which the host cannot install, becomes N3 (Needs attention) with the finding's `pro_fix` flag and the host's Pro-only fix count. Until it reaches a host, the host keeps its earlier buckets and draws no Pro-only fix line. No Debian chunk or host is touched.
- **Rolling back.** The older code ignores the columns and writes no flag, so a Ubuntu host's findings keep the flags of their last transitions under the new code. Dropping the columns is `bin/rails db:migrate:down:primary VERSION=20261219386001` before deploying the older image (`20261219386002` undoes nothing). Buckets do not go back by themselves: matching a Ubuntu host with the older code reuses the bases stored on its chunks, so they stay as they are. The older rules apply only once a chunk itself is matched or re-triaged again (an advisory, KEV, EPSS or tracker change that reaches it, or a re-match of its sources).

## Ubuntu's triage beside the Debian tracker (#385)

**Run the migrations and start the new image together.** `20261214385001` adds Ubuntu's columns and per-tracker checks to `triage_entries`, and a `tracker` to `triage_signal_changes` (the queued rows are backfilled as Debian's). `20261214385002` replaces the pending changes' unique index `(kind, cve_id)` with `(kind, tracker, cve_id)`, concurrently. No row is rewritten; both take seconds.

**The older image does not run against them.** Its Debian triage import hands changes over without a `tracker`, which the new check refuses, so it fails after `…385001`. Its KEV, EPSS and Debian triage imports upsert on `ON CONFLICT (kind, cve_id)`, whose index is gone after `…385002`, so they fail with "no unique or exclusion constraint matching". This includes the window between running the migrations and the new code starting: the failed imports are retried and recorded on the failed-jobs page, and the next refresh after the new image starts imports normally. Nothing is lost: the data stays as it was until then.

**Rolling back.** Before starting the older image, run `bin/rails db:migrate:down:primary VERSION=20261214385002`, then `bin/rails db:migrate:down:primary VERSION=20261214385001`, in that order. The first drops a Ubuntu tracker change whose CVE also has a Debian one and restores the old index; the second drops every Ubuntu triage row and Ubuntu's queued changes, and restores Debian's checks. Ubuntu's imports stay in `triage_imports` but describe rows that are gone, so after rolling forward again the next Ubuntu refresh (or `bin/rails advisories:triage_refresh TRACKER=ubuntu`) imports everything again.

## Debian's `bpftool` and `usbip` are compared at their kernel's version (#465)

**No step on one VM** (the deploy removes the old containers before the new one migrates). **With several nodes** ([scaling.md](scaling.md)), stop every old node before the one-off container migrates. If any old node was still running then, run `bin/rails vulnerabilities:rematch SOURCES=linux PROFILE=Debian:13` once every node runs the new image: an old worker can take the queued run, match with the old table and finish it with nothing changed. Migration `20261221465001` changes no table. It queues one background re-match of `linux` for Debian's profiles, when any Debian chunk has been matched, shown on **Data sources** as a re-match after a change to how packages are matched.

- **What changes.** On Debian 13 hosts with `bpftool`, kernel findings wrongly resolved as fixed reopen, and advisories that were published already fixed open, as Fix available when the installed version is older than the fix. On hosts with `usbip`, findings whose fix is installed resolve. **A rise in open findings on hosts with `bpftool` is expected and correct:** they were vulnerable before, and the server did not say so. An ordinary `apt upgrade` clears them.
- **Cost.** Every chunk holding a `linux` package is matched again (its preparation is that of an import that changed one `linux` advisory), then only the hosts on package sets holding `bpftool` or `usbip` move their findings: the run carries a bound, as an import's does ([ADR 0034](../decisions/0034-rematch-only-changed-verdicts.md)). Measured on 100 hosts, 10 of them with `bpftool`, and 400 `linux` advisories: the run reached the 10 hosts, not the 100, and opened their 2,000 findings in 4.1 s on a busy 2-CPU machine. No Ubuntu chunk or host is touched. If an earlier import's run has not finished, this one takes over its hosts too.
- **Rolling back.** The older code has no Debian row, and keeps the new verdicts until a `linux` import or `bin/rails vulnerabilities:rematch SOURCES=linux PROFILE=Debian:13`, which bring the wrong ones back.
- **Rolling forward again.** The migration is recorded as run and queues nothing, so if the older image matched `linux` in between, its wrong verdicts (a false "fixed" on `bpftool`) stay until the next import that changes `linux`. Once the newer image is up again, run `docker exec fleet-cmdb bin/rails vulnerabilities:rematch SOURCES=linux PROFILE=Debian:13`. It has no bound, so it re-matches every Debian host holding a `linux` package.

## Ubuntu kernels are triaged, with their modules packages and `kernel_not_matched` (#384)

**No step.** Migration `20261214384001` adds `host_vulnerability_evaluations.kernel_not_matched` and `kernel_release`, nullable columns with no default, so no row is rewritten; it gives up if its lock is not granted within 3 s.

- **What runs.** Migration `20261214384002` queues one background re-match of every chunk evaluated for a profile reading `Ubuntu:26.04:LTS`, then of the hosts on sets holding them, when any Ubuntu chunk has been matched, as #383's did (below). Ubuntu hosts' kernel packages move from ordinary triage to I1, I2, K1 and K2 (headers, `linux-libc-dev` and `linux-lib-rust-*` become Ignorable, the running kernel's image and modules package take the kernel's step), `bpftool` is compared at its source's version (`config/signed_sources.yml`'s new Ubuntu row: its fixed `linux` advisories open as Fix available), and each Ubuntu evaluation gets `kernel_not_matched` and the kernel release it was checked against. No Debian chunk or host is touched. Its cost is that of #383's re-match. Until it reaches a host, the host keeps its earlier buckets and shows no kernel notice.
- **Debian's view, one change.** The kernel fix note now follows Debian's image pattern, so a `linux-image-*-dbg` debug-symbol package (I2, Ignorable; its counts are unchanged) no longer says on the not-triaged list and its package page that `apt-get upgrade` does not replace it. Bullseye-backports names, which the old pattern also matched, are outside the fleet profile and never evaluated.
- **Rolling back.** The older code ignores the columns, and its next match of each Ubuntu host triages its kernel packages as ordinary again, `bpftool` at its own version. Dropping the columns is `bin/rails db:migrate:down:primary VERSION=20261214384001` before deploying the older image (`20261214384002` undoes nothing; not `db:rollback`, which would undo #385's newer migrations first).

## A re-enrolled host is not evaluated until its new machine reports (#430)

**No step.** Migration `20261221430000` adds one column each to `cis_results` and `cis_result_changes`: no row is rewritten, and it gives up after 3 s if its locks are not granted (run the migration again). `20261221430001` replaces one function (`cis_rule_counts_sync`). `20261221430002` queues one matching job and one CIS evaluation job per 500 hosts whose re-enrollment is under way (pending with an earlier credential, or re-enrolled and not reported yet), so they read as not evaluated too. It checks only the hosts with more than one agent credential, or pending, and brings their keys in the kept rule counts in line.

- **What changes.** From a re-enrollment until the new machine's reports are evaluated, the host's pages, the fleet list and the operator API's compliance read say it is not evaluated, instead of the previous machine's counts. Its findings are kept and none is resolved. The history of its check results gains an entry only for a check whose result differs on the new machine. A host whose re-enrollment is started but never finished stays not evaluated.
- **Rolling back.** Before starting the older image, run these two, in this order: `bin/rails db:migrate:down:primary VERSION=20261221430002`, which changes nothing now but lets the next upgrade mark the waiting hosts again (without it, they would show the previous machine's results as current), then `bin/rails db:migrate:down:primary VERSION=20261221430001`, which restores the older `cis_rule_counts_sync`; with the new one, the older code's daily reconcile reports drift each day for every host still waiting. The columns can stay. The older code evaluates such a host again at its next changed report, advisory import or rule change. For a host waiting for its new machine then, the older code records each check's next result as coming from not evaluated.

## Ubuntu verdicts keep their Pro fix, Pro-only advisories open findings, and signed Ubuntu kernels get their findings (#383)

**No step.** Migration `20261214383001` adds `chunk_matches.pro_fixed_version` and `pro_pocket`, and `advisory_packages.pocket`: nullable columns with no default, so no row is rewritten. Their checks are added `NOT VALID`, so adding them reads no row; `20261214383003` then validates them (SHARE UPDATE EXCLUSIVE: imports and matching keep writing) on tables of at most 2 GB of heap, which `chunk_matches` (it grows with distinct chunks, not hosts) and `advisory_packages` (about 100 MB) are. A larger table is left `NOT VALID`, new rows still checked, and logged: run `docker exec fleet-cmdb bin/rails vulnerabilities:validate_triage_checks` with the server up. Each statement gives up if its lock is not granted within 3 s.

- **What runs.** Migration `20261214383002` queues one background re-match of every chunk evaluated for a profile reading `Ubuntu:26.04:LTS`, then of the hosts on sets holding them, when any Ubuntu chunk has been matched (scope "all changed" for that ecosystem, shown on **Data sources** as a re-match after a change to how packages are matched). It gives the running kernel's signed image (`linux-image-7.0.0-44-generic`, source `linux-signed`) its `linux` findings, and every verdict the Pro fix its advisory names. No Debian chunk or host is touched. Its cost is a full Ubuntu match plus every Ubuntu host's transitions: 0.21 s a host with about 4,500 open findings as measured ([benchmark.md](benchmark.md#ubuntu-matching-at-100000-hosts-383)), so **about 29 process-hours at a million hosts, half of them Ubuntu**, divided by the evaluation workers. **Data sources** shows the run until it finishes. It is safe to leave running: it is checkpointed, a resume carries on, and a later all-changed Ubuntu import supersedes it. A narrower scope would not help, since every Ubuntu host holds a `linux-signed` image.
- **New findings.** Since ADR 0036 Amendment 3 (owner, 2026-12-14), an advisory that names a source only under `Ubuntu:Pro:26.04:LTS`, which is how Canonical publishes nearly every ESM-Apps (universe) fix, opens a finding on a standard Ubuntu host: never fixable and never Fix available, with the Pro fix beside it when there is one. Ubuntu hosts with universe packages gain findings at this re-match (about 200 for a host with `imagemagick`; 2,507 such (record, source) pairs in 169 sources in December 2026). Debian hosts gain none.
- **Pockets.** Pro entries stored before the upgrade have no pocket (NULL, which reads as "not an ESM pocket" and is never a fix). The next Ubuntu advisory import writes each such record again once, with its pocket, and counts its Pro sources as changed, so their chunks are matched again (about 2,500 records on 2026-12-08, `Ubuntu:Pro:26.04:LTS`), so that import's run re-matches those sources a second time: the Ubuntu hosts holding any of the 169 sources. To do it at once, refresh the Ubuntu feed from **Data sources**. Until then a Pro fix has no pocket. Nothing reads the pocket yet (UB-TRIAGE-RULES and UB-PRO will), so no page or count changes in between.
- **A re-match of `linux` now names both distributions** (`bin/rails vulnerabilities:rematch SOURCES=linux`), since both families' signed rows map to it. Such a run is superseded only by a later re-match, never by an advisory import; `PROFILE=` limits one to a profile ([health-and-jobs.md](health-and-jobs.md)).
- **Rolling back.** The older code ignores the new columns and keeps writing verdicts without them, which the checks allow. While it runs, every chunk it matches again loses its Pro-only verdicts (Amendment 3) and its signed-image mapping, and those findings resolve; once rolled forward, those chunks read as current, so a feed refresh or `vulnerabilities:rematch SOURCES=linux` does not bring them back. **After rolling forward, run `bin/rails vulnerabilities:match`** (every chunk matched again, then every host's transitions; the cost of the upgrade's re-match above, and of Debian's too), so the Pro-only and kernel findings come back, then refresh the Ubuntu feed for the pockets. Dropping the columns is `bin/rails db:rollback STEP=3` before deploying the older image (`20261214383003` and `20261214383002` undo nothing; `20261214383001` drops the columns and their checks).

## Each host's distribution in the summaries (#392)

**No step.** The migration adds the summaries' distribution columns without rewriting a row, then copies each host's distribution for at most 5 seconds while the container starts. It copies first the hosts whose inventory names a release outside the fleet profile and that still read as evaluated, so none keeps a tier from before its upgrade, then the rest in host id order. `SummaryDistributionBackfillJob` copies what is left once the server is up: about 2 minutes at 1,000,000 hosts (8,000 hosts a second, measured on #437). Until a host's row is copied, the fleet list shows "Not known yet" in its Distribution cell, the Risk page counts it in a "Not known yet" row, Data sources says "Not known yet" with how many hosts are not counted yet, and it is in no distribution filter's list. Nothing reads as "Not reported" or as a distribution it does not have. A row not copied yet keeps its tier only while its host is in the fleet profile, where the tier is still true. The copy rewrites every summary row once, so the table and its indexes carry that many dead rows until autovacuum reclaims them; a `VACUUM (ANALYZE) host_compliance_summaries` afterwards speeds that up. If the job fails or is lost, a daily task (4:53) starts it again, and `bin/rails compliance_summaries:rebuild` copies the rest at once, since every sync writes the real values. To see how many rows are left: `bin/rails runner 'p HostComplianceSummary.where(distribution: "unsynced").count'`.

## Per-rule fleet counts for the rules list (#415)

No step is needed, and the upgrade adds about five seconds of downtime. The rules list and a rule version's page now read per-rule fleet counts the database keeps ([ADR 0037](../decisions/0037-per-rule-fleet-counts.md)) instead of counting every CIS result on every view. The migration `CreateCisRuleCounts` makes the tables and triggers in one short transaction, then counts the hosts already there in `db:prepare`, before the server starts (so it is downtime): for about 5 seconds, in batches of 200 hosts that each lock their hosts' rows for a few tens of milliseconds, then it enqueues `CisRuleCountsBackfillJob`, which counts the rest in the background, 10 minutes a run, on the `evaluation` queue. Until every host is counted the two pages count from the CIS results as before, at the old cost (seconds at 100,000 hosts), so nothing shows a partial count. The whole backfill took about 22 s at 100,000 hosts with 7.2 million results (#415); a million hosts take about ten times as long (extrapolated, not measured). A rebuild or a second backfill run at the same time shares the job's cursor, so none of them ends the others early. If the migration's log says it could not enqueue the job, or the job ends failed (a worker killed during a deploy, as for #406 above), finish it when convenient:

```sh
docker exec fleet-cmdb bin/rails rules:backfill_counts
```

From then on `CisRuleCountsFoldJob` folds the counts every minute, and `CisRuleCountsReconcileJob` heals any drift every day. `bin/rails rules:check_counts` compares them with a count from the results, `rules:reconcile_counts` heals them at once, and `rules:rebuild_counts` counts again ([cis-rules.md](cis-rules.md#the-rules-lists-fleet-counts)).

**Rolling back** to an image from before #415 is safe: the old image never reads the new tables, but the triggers stay in the database and keep the counts right. Nothing folds them meanwhile, so the deltas pile up (a few hundred rows per evaluation chunk that changes results); after rolling forward again the fold job works through them, about 2 s a minute, and every view of either page reads all the deltas not folded yet until it has (a full read of that table, no index: millions of rows after days). So after a rollback longer than an hour or so, fold them at once with `docker exec fleet-cmdb bin/rails runner 'CisRuleCounts.fold!'`, or after one longer than a day run `rules:rebuild_counts` instead (review of #424). The migration's `down` drops the tables and triggers; rolling forward after that backfills again.

## CIS results only for rules that can apply (#406)

No step is needed, and the upgrade adds about five seconds of downtime. The evaluator no longer stores a result for a rule that cannot apply to a host's operating system ([ADR 0036](../decisions/0036-ubuntu-2604-lts.md) section 7). The migration `DeleteCisResultsThatCannotApply` deletes the ones it stored before. It runs in `db:prepare`, before the server starts and after the deploy has stopped the old container, so it is downtime: it deletes for about 5 seconds (the deadline is checked after each batch, so 5 seconds plus at most one batch, well under a second; batches of 50 hosts, each holding its hosts' rows well under a second and skipping a host an evaluation holds), then enqueues `CisStaleResultsPruneJob`, which deletes the rest in the background, 10 minutes a run, on the `evaluation` queue, once the server is up. A row not deleted yet reads exactly as the result the server now derives, so nothing waits for the job. Only one runs at a time. If the migration's log says it could not enqueue the job, or the job ends failed, delete the rest when convenient:

```sh
docker exec fleet-cmdb bin/rails rules:prune_stale_results
```

It prints how many it deleted, and can be run again (`AFTER=<host id>` starts after a host).

**A deploy during the job.** A deploy that stops the jobs container within its shutdown timeout releases the job, and it carries on from where it was once the new container's worker starts. If the worker is killed instead, the job ends failed (Solid Queue's `ProcessExitError`) and is not retried, and nothing enqueues it again at the next boot. Nothing is wrong meanwhile, since the rows left read as before; run `rules:prune_stale_results` as above to finish (the evaluator also drops each host's rows when it next evaluates it).

**Which servers have such rows:** those with hosts on a release some rules don't cover: for example both starter files imported, or a Debian 12 or Ubuntu 26.10 host, another distribution enrolled, or a custom rule with a narrower `applies_to`. Each such host had a stored not applicable row for every rule that cannot apply to it. On the benchmark seed (100,000 hosts, half Ubuntu, both starter files) there were 7.2 million: the measured time is in #412. A million-host fleet has about ten times as many; that figure is extrapolated, not measured.

**Rolling back** to an image from before #406 is safe, and its `down` does nothing: the old evaluator stores those rows again as it evaluates each host. Until then:

- a host's Configuration tab shows the rules that cannot apply to it as **Not evaluated** rather than Not applicable;
- the rules list counts only stored rows, so it leaves those hosts out of a rule's counts (a rule for a distribution none of whose hosts has a stored row reads "Not evaluated: no config report yet");
- the old evaluator's first full run (any rule change's fleet-wide run) records a history row, none to not applicable, for every host and rule it stores again: about 7.2 million on the 100,000-host seed, in that day's partition.

Each host shows Not applicable again after its next evaluation. **Rolling forward again** does not re-run the migration, so delete the rows the old image stored with `rules:prune_stale_results` (the evaluator also drops each host's as it evaluates it).

## The service_credential audit actor (#346)

**A step for the PostgreSQL superuser, if the audit log's guard is installed** (it is on every server set up as [install-server.md](install-server.md#the-audit-logs-guard-once-as-the-postgresql-superuser) says). Service credentials for the operator API ([ADR 0033](../decisions/0033-operator-api.md)) add a new kind of actor to the audit log, `service_credential`. The migration `AddServiceCredentialActorType` widens the audit log's `audit_entries_actor_type_valid` constraint, which is a change to the audit log itself. Once the guard is installed the app cannot make it: the guard's event triggers refuse it, and the constraint also reaches `audit_entries_default`, the superuser's default partition, which the app's role does not own. So disabling the event triggers alone is not enough.

The deploy shows itself as above: the container logs `fleet-cmdb upgrade step needed: the audit log's actor types must be widened …`, nothing is changed, and the dashboard and the agent API are down until the step is done. It takes a minute. **Pause the guard only once the deploy has stopped at the step**, so the guard is never off while an app is serving (review of #349):

1. **Wait for the deploy to stop at the step** (the log line above; the old container is already gone). Then **pause the guard**, as the superuser, in a session connected as install-server.md says ("How the superuser connects, every time", with `PIN` set for your PostgreSQL version):

   ```sh
   docker exec -it -e PGOPTIONS="$PIN" postgres sh -c 'psql -X -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-postgres}" -d cmdb_production'
   ```

   and paste this at the prompt. It disables both event triggers and drops the default partition, which is always empty (it refuses every row), in one transaction, so it does all of it or nothing:

   ```sql
   BEGIN;
   SET LOCAL lock_timeout = '5s';
   ALTER EVENT TRIGGER fleet_audit_guard_ddl DISABLE;
   ALTER EVENT TRIGGER fleet_audit_guard_drop DISABLE;
   DROP TABLE public.audit_entries_default;
   COMMIT;
   ```

   Dropping a table evaluates nothing, so none of `cmdb`'s code runs as the superuser. From here until step 3 the guard does not hold, so do the three steps together.
2. **Restart the waiting container:** `docker restart fleet-cmdb` on the server VM. Until step 3, `/health` shows `"audit_guard":"warning"`. The migration adds the new constraint without checking the rows (`NOT VALID`, under a 3-second lock timeout), then validates it with a lock that lets audit writes carry on. Every existing entry already passes.
3. **Run the guard's step again**, exactly as at install time ([install-server.md](install-server.md#the-audit-logs-guard-once-as-the-postgresql-superuser)): `ops/postgres/audit-guard.sql`, connected the same way. It recreates both event triggers and the default partition, and checks everything as it always does. `/health` then shows `"audit_guard":"ok"` again.

A server without the guard (development, CI, or one where the step was never run) needs nothing: the migration runs at container start as usual. `spec/db/audit_guard_spec.rb` runs these exact statements from this page against an installed guard.

## Kept findings show when they were last checked (#447)

**No step.** Migration `20261221447001` adds `host_vulnerability_evaluations.kept_from_at` and `kept_from_ecosystem`, nullable columns with no default, so no row is rewritten; it gives up if its lock is not granted within 3 s. There is no backfill: a host that was already not evaluated at the upgrade keeps saying "from its last evaluation", since that time was not stored.

- **Rolling back.** Before starting the older image, run `bin/rails db:migrate:down:primary VERSION=20261221447001`, which drops the columns; the next upgrade adds them again. Do not leave them: the older code neither clears nor updates them, so a host it evaluates and then stops evaluating would show an older date, and perhaps another release, after the next upgrade. The dates stored so far are lost, so a host not evaluated then says "from its last evaluation" again.

## Re-matching only the hosts whose chunk verdicts changed (#273)

Nothing to do. The migration `AddVerdictsVersionToChunkEvaluations` adds `chunk_evaluations.verdicts_version` with a constant default, then attaches its sequence, so the table is not rewritten. Then it builds one index. On 1.8 million rows (ADR 0028's count at a million hosts) the column took 20 ms and the index 0.4 s. `CreateAdvisoryRunSets` adds an empty table.

- **What changes.** An import's run re-matches only the hosts on package sets holding a chunk whose verdicts changed ([ADR 0034](../decisions/0034-rematch-only-changed-verdicts.md), P2-S11). An import that changes an advisory's text or aliases, or adds a CVE fixed before the installed kernel, re-matches no host. One that changes what a kernel is affected by, or its fix, still re-matches every host on that kernel. A run queued before the upgrade has no bound and runs as before.
- **The re-matches of how packages are matched** (`vulnerabilities:rematch`, `vulnerabilities:rematch_backports`) are unchanged: they re-match every host holding the sources.
- **Measured** on the fleet of #270's measurement (below): 1,000 Debian 13 hosts with 3,192 open findings each, 100 of them with headers and `linux-libc-dev`, on 20 package sets; 2 CPUs, test-mode Rails, medians of 3. Each import changed one `linux` entry.

  | Import | Before: hosts, preparation, transitions | After: hosts, preparation, transitions |
  | --- | --- | --- |
  | Text and aliases only | 1,000, 1.8 s, 78.6 s | 0, 0.65 s, 0 s |
  | A new CVE fixed before the running kernel | 1,000, 1.6 s, 72.0 s | 0, 0.76 s, 0 s |
  | A fix added that the kernels lack | 1,000, 1.6 s, 69.1 s | 1,000, 2.0 s, 79.6 s |

  The last row is the same work before and after: every kernel host's findings move. Its runs took 68 to 84 s before and 76 to 88 s after, which is within this machine's noise. Its preparation is 0.4 s longer, because each match now reads the chunk's stored verdicts back to compare them. In the other rows preparation is shorter, because unchanged chunks are no longer rewritten.
- **At a million hosts.** Each import that changes no verdict saves a fleet-wide run: at this machine's 70 to 80 ms a host that is about 20 thread-hours, and at #270's 41.5 ms a host about 11.5.
- **Finding the hosts.** As a run splits, it finds the sets holding a changed chunk once, one probe of the sets' GIN index per changed chunk, and stores them in `advisory_run_sets`. Each batch then probes that table by key. Timed with the real statements, on synthetic rows at 300,000 hosts, 270,000 sets of 64 chunks (one per bucket) and 537,600 chunk evaluations, medians of 3:

  | Changed chunks | Sets reached | Recording the sets | A batch of 1,500 host ids | The split's whole read |
  | --- | --- | --- | --- | --- |
  | 0 | 0 | under 0.01 s | 7.5 ms | 0.09 s |
  | 30 | 961 | 0.02 s | 6.7 ms | 0.14 s |
  | 300 | 9,572 | 0.16 s | 9.8 ms | 0.26 s |
  | 3,000 | 81,906 | 1.1 s | 41 ms | 0.49 s |
  | 8,400 (one bucket's chunks, so every set) | 270,000 | 3.0 s | 59 ms | 0.70 s |

  - "The split's whole read" is the statement the split numbers its hosts from: the hosts on recorded sets (current and moved-from) and the hosts never evaluated, in one `IN` over a `UNION`. The never-evaluated probe of every host is about 0.1 s of it.
  - Recording costs about 11 to 15 µs per set reached. At a million hosts, with ADR 0028's 900,000 sets, a kernel-wide change (28,000 changed chunks) took 12.7 to 13.2 s to record in the review's measurement, and the whole split about 12 to 15 s with the 2.2 s host read. That is inside the watch's 10 minutes, and far less than the old rule's batches on the same rows.
  - **Locks meanwhile.** The split runs in one transaction that holds the row locks of this run and of every run it supersedes. For those 12 to 15 s, the batch jobs of those runs (counting a finished batch), `EvaluationRunWatchJob`, and a click on **Re-match again** or **Re-match the remaining hosts** for a covered failed run all wait for it, then carry on.
  - **Cleanup.** The rows go after the commit that finishes or supersedes the run: about 0.3 s to delete 900,000, leaving that many dead tuples for autovacuum after each kernel-wide run. A failed run keeps its rows for its retry, so a failed run that nobody retries and no later import covers keeps them indefinitely (about 70 MB for a kernel-wide one); press **Re-match the remaining hosts** on **Data sources**, or let the next import of its sources supersede it. ADR 0034, Consequences, has the detail.
  - Batch and split times grow with the hosts they return, not with the number of changed chunks multiplied by the sets.
  - The first version of this change probed every set with an `&&` overlap per batch, and the review measured 10 s a batch at 3,000 changed chunks and 41 to 47 s at 8,400. Its earlier figure of "12 ms" for the split timed only the changed-hosts subquery, on a run where no chunk had changed.
- **Failed runs without a bound** (a failed `vulnerabilities:rematch`, or an import run that failed before the upgrade) are still superseded by the next import of their sources. That run then splits under the old rule, every host holding the sources, so Data sources clears as before.

## Triage buckets for every open finding (#259)

Nothing to do: the upgrade queues its own work.

- **What runs.** The migration `TriageEveryFinding` queues one background re-triage of every host (an `EvaluationRun` of kind `triage`, reason "all"): every chunk verdict's base bucket is computed, then every host's findings get their bucket, rule, and KEV flag. It runs on the `evaluation` queue after the container starts, and its progress line on **Data sources** reads "Re-triaging every host's findings". If it stops, **Re-triage again** there, or `bin/rails vulnerabilities:triage`, starts it again.
- **What operators see meanwhile.** The open counts do not change. Until the run reaches a host, its bucket counts read 0 and do not yet add up to its open count. Nothing shows buckets yet: the host tab (VT-HOST-TAB, #260) and the fleet columns (VT-SCORES, #262) are later slices.
- **Cost.** About what a full re-match (`bin/rails vulnerabilities:match`) costs: each host's transitions read its verdicts and write each active finding once. The measurements are in the VT-BUCKETS PR and [vt-buckets.md](../backlog/specs/vt-buckets.md#as-built-259).
- **Large databases.** `ValidateTriageChecks` validates the two new checks at container start only on tables of at most 2 GB of heap, seconds of scanning with a warm cache and up to about a minute with a cold one after a restore (a scan that lets writes go on, though it holds off autovacuum on that table while it runs). Above that it leaves them `NOT VALID` (new rows are still checked) and logs it; run `docker exec fleet-cmdb bin/rails vulnerabilities:validate_triage_checks` while the server runs.
- **Rolling back.** The older code resolves findings without clearing their bucket, which the new check on `vulnerability_findings` refuses, so every package report that resolves a finding would fail. Drop the two checks first, then deploy the older image. The columns, counts, and functions can stay; the older code ignores them:

  ```sql
  ALTER TABLE vulnerability_findings DROP CONSTRAINT vulnerability_findings_bucket_valid;
  ALTER TABLE chunk_matches DROP CONSTRAINT chunk_matches_base_valid;
  ```

  (`docker exec -i fleet-cmdb bin/rails dbconsole` runs them.) After rolling forward again, run `bin/rails vulnerabilities:validate_triage_checks`, which clears the buckets the older code left on resolved findings, adds both checks back, and validates them, then `bin/rails vulnerabilities:triage`: findings the older code opened meanwhile have no bucket until it, or their host's next report, gives them one.

## Backports are matched against the release they are built from (#274)

Nothing to do: the next full advisory import does the work.

- **What changes.** Packages from trixie-backports (versions with `~bpo13+`) are also matched against `Debian:14` (forky) advisories, and trixie's data and Debian's triage for trixie no longer resolve, clear, or show beside their findings ([health-and-jobs.md](health-and-jobs.md#advisory-data)). Hosts with no backport see no change.
- **What runs at the upgrade.** `IndexBackportPackageEntries` builds a small partial index on the backports in `package_chunk_entries`, concurrently. `AddBackportVerdicts` (`20261122274003`; it adds a column only if it is missing) adds two columns to `chunk_matches`, with constant defaults, so nothing is rewritten. Nothing is re-matched yet: until a full import keeps `Debian:14`, backports are matched as before.
- **The first full import after the upgrade** (the scheduled refresh when OSV next changes its archive, most days; without the feed, `bin/rails advisories:import FILE=all.zip FULL=1`) stores `Debian:14`. It writes every stored advisory that names forky again: a record as modified as the stored one is written again when it names an ecosystem the stored one lacks. That import's line on **Data sources** therefore shows almost every DEBIAN-CVE record as "updated", and rewrites their `Debian:13` rows too, about one `advisory_packages` table's worth of dead rows for autovacuum. Only the `Debian:14` packages count as changed, and every stored backport's sources with them, so it re-matches only the hosts holding a backport. Findings trixie's fix had resolved on a backport whose source forky has no data for are reopened then. Malformed records or `Debian:14` entries in that import do not hold it back: they are skipped and counted, and **Data sources** shows the state. The next import is back to "unchanged".
- **What operators will see on a host with a backports kernel.** New findings for CVEs fixed in trixie's 6.12 series but not in the backport's, with forky's fix shown but not counted as Fix available. Fewer findings Ignorable or Low risk through Debian's triage for trixie. Some findings kept open that trixie's data had resolved. Each is expected.
- **Storage.** The `Debian:14` packages about double `advisory_packages` (one row per advisory, ecosystem, and source), and advisories that name only forky add `advisories` rows.
- **Rolling back.** The older code skips `Debian:14` and resolves the backports' findings on trixie's data again at their next match. After rolling forward, run `bin/rails vulnerabilities:rematch_backports`: it re-matches every backport's source, and only the hosts holding a backport.

## Backports-sloppy builds and the backports releases' freshness (#304)

Nothing to do, now or at forky's release.

- **What runs at the upgrade.** `CreateBackportSourceVersions` adds an empty table; the next Debian Security Tracker refresh fills it with forky's (and, later, Debian 15's) version of each source it lists, a few tens of thousands of small rows. No re-match. Data sources gains two rows, `Debian:14` and `Debian:15`.
- **At forky's release.** OSV starts publishing `Debian:15`. The first full import that has it stores it (another release's worth of `advisory_packages` rows, about as many as `Debian:14`'s) and counts every stored backport's sources as changed under `Debian:15`, so it re-matches only the hosts holding a backport, once, as #274's first import did. Only backports above forky's version of their source (or of a source the tracker does not list) are matched against it. Findings that `Debian:14` or trixie showed fixed, on such a backport whose source `Debian:15` has no data for, reopen as kept then.
- **Rolling back.** The older code ignores `Debian:15` rows and the new table, and matches against `Debian:14` alone. After rolling forward, run `bin/rails vulnerabilities:rematch_backports`.

## Signed kernel images get their findings (#270)

Nothing to do: the upgrade queues its own work. It is listed here because what the dashboard shows changes a lot, and so does the cost of kernel advisory imports.

- **What changes.** The running kernel's signed image (`linux-image-6.12.48+deb13-amd64`, source `linux-signed-amd64`), the `linux-image-amd64` metapackage, and `shim-signed` are now matched as `linux` and `shim`, the names Debian's advisories use (`server/config/signed_sources.yml`, [health-and-jobs.md](health-and-jobs.md#advisory-data)). Before, they never got a finding.
- **What runs.** The migration `RematchSignedSources` queues one background re-match of `linux` and `shim`: the chunks holding them are matched again and every host on a set holding them moves its findings. It runs on the `evaluation` queue after the container starts. Its progress line on **Data sources** reads "Re-matching the hosts a change to how packages are matched affects" ([health-and-jobs.md](health-and-jobs.md#fleet-wide-evaluation)). If it stops, **Re-match again** there starts it again, and so does `bin/rails vulnerabilities:rematch SOURCES=linux,shim`.
- **What operators will see: a large jump in kernel findings on every amd64 and arm64 Debian host. That is expected and correct.**
  - Each kernel advisory that affects the running kernel now opens a finding on the signed image and on the `linux-image-amd64` metapackage. Hosts with headers or `linux-libc-dev` already had it on those. Every old kernel image still installed also gets the advisories fixed after it.
  - On a minimal server (no headers, no `linux-libc-dev`), the kernel's findings appear for the first time: 451 to 2,952 open findings a host in the measurement below. On a host with headers they go up by about 60% (4,201 to 6,702). The open and fixable counts on the fleet list, the Compliance page, and each Vulnerabilities tab rise with them.
  - Severity, Debian's triage, and the fixes are those of the `linux` advisories. Since VT-BUCKETS (#259) the triage buckets sort them: images installed but not running and the metapackages are Ignorable; the running image's fix is "reboot" or "install the new kernel, then reboot" ("Triage buckets", below).
- **Upgrading `linux-libc-dev` no longer clears the kernel's findings.** They resolve on the image when the image is removed (`apt autoremove` after booting the new kernel), and on the metapackage when it moves to the fixed version.
- **The update task cannot clear the metapackage's findings.** A new `linux-image-amd64` depends on a new image package, and the update task (`apply_package_updates`) runs `apt-get upgrade` without installing new packages (DEC-16), so apt keeps the metapackage back and its findings stay "Fix available". `apt upgrade` or `apt full-upgrade` on the host installs the new image and moves the metapackage; then reboot into the new kernel. Since VT-BUCKETS (#259) the metapackage's findings are Ignorable (no runtime code) and the running image carries the kernel's work; the host tab shows it as a kernel work item from VT-HOST-TAB (#260).
- **Kernel advisory imports now reach the whole amd64 and arm64 fleet.** An import re-matches the hosts holding a package whose advisories changed. Before, a `linux` change reached only the hosts with headers or `linux-libc-dev`; now it reaches every host with a signed image. Debian changes some `linux` entry most days, so most 6-hourly imports become fleet-wide runs. They write only the findings that change. Since #273 an import re-matches only the hosts whose chunk verdicts changed, so most of these runs reach no host ("Re-matching only the hosts whose chunk verdicts changed", above).
- **Cost.** Measured on a container with 2 CPUs, in test-mode Rails, on 1,000 Debian 13 hosts: the simulator's 800 packages plus the signed image, the metapackage, shim and grub on all of them, and headers and `linux-libc-dev` on 100. The data was 1,250 kernel advisories (half fixed in 6.12.88-1), one for shim, and the simulator's 150. Times are medians of 3.

  | What | Before | After |
  | --- | --- | --- |
  | Open findings, minimal host / host with headers | 451 / 4,201 | 2,952 / 6,702 |
  | Hosts a routine kernel import re-matches (one `linux` entry changed) | 100 | 1,000 |
  | That import's re-match | 6.9 s (69 ms a host) | 41.5 s (41.5 ms a host) |
  | The upgrade's one-off re-match (2,501 new findings a host) | | about 570 ms a host |

  So a homelab finishes the upgrade's re-match in seconds, and 10,000 hosts take about 95 minutes on one evaluation thread. Each kernel import afterwards re-matches every amd64 and arm64 host, at a cost that grows with each host's open findings: 41.5 ms a host on this fleet (90% minimal hosts, 3,327 findings on average), and 69 ms on hosts with headers before this change. At 10,000 hosts that is about 7 to 12 minutes of one thread; at 1,000,000 hosts, about 11.5 thread-hours on a fleet like this one and 14 to 24 thread-hours at about 4,000 findings a host or with headers. More `EVALUATION_THREADS` divide both.
- **Rolling back.** The findings stay until the chunks are matched again (`bin/rails vulnerabilities:match`). The old code then reads the images' source as `linux-signed-amd64`, which no advisory names, so it resolves their findings as **not affected**. That resolution is an artefact of the rollback, not evidence that the kernel is fixed. **After rolling forward again, run `bin/rails vulnerabilities:rematch SOURCES=linux,shim`**: the migration has already run and does not queue its re-match again, and the old code's match marked every chunk current, so otherwise those resolutions stay until the next import that changes `linux` (days) or `shim` (possibly months).

## Package sets (#196, ADR 0028)

The upgrade moves every host's package list and every package snapshot into content-addressed package sets, copies each finding's details, and drops `host_packages` and the snapshots' JSON lists.

- **Small databases (a homelab):** nothing to do. The migration runs at container start when its estimate is at most 90 s. The estimate (`PackageStoreBackfill#estimate`) adds:
  - 30 ms for each distinct package list (a host's current one and each kept snapshot), and 0.02 ms for each package in those lists;
  - 0.18 ms for each package of each distinct chunk of the lists to move (a chunk already stored counts too): every package when that still fits in 90 s, otherwise the packages of the distinct chunks, counted in SQL (for at most 30 s; past that, every package);
  - 0.1 ms for each snapshot or host row, and 0.12 ms for each finding.

  The rates are about three times those measured on a quiet machine with 2 CPUs, so a busy VM still finishes within the deploy's 300 s wait. The estimate counts in that order and stops once it is past 90 s, so on a large database it reads only part of it, and the refusal then says only "more than 90 s": `bin/rails packages:backfill` prints what is left, and the rates above give the time.

  | Case | Estimate | Measured, load 1 | Measured, load 9 to 11 |
  | --- | --- | --- | --- |
  | 50 hosts from one image, 30 service packages of their own, weekly upgrades for 13 weeks: 700 lists, 581,000 packages, 33,053 in distinct chunks | 39 s | 12 s | |
  | 50 hosts in 3 roles, 90 days: 121 lists, 97,402 packages, 700 rows, 20,000 findings | 26 s | 2.5 s | 9 s |
  | 1,500 lists of 20 packages | 51 s | 14 s | |
  | 300,000 findings on 30 hosts | 36 s | 5.4 s | |
  | The same findings, with ids spread up to 2,000,000,000 | 36 s | 5.0 s | |
  | 400,000 snapshot rows over 20 lists | 41 s | 8.7 s | 38 s |
  | 10 lists of 3,000 packages on 200,000 rows | 26 s | 2.4 s | |
  | 500 distinct lists of 3,000 packages | 315 s (refused) | 92 s | 302 s |

- **Large databases:** above that estimate, the migration refuses at container start (see above). Measured on 2 shared CPUs, the backfill is linear in the number of distinct lists: about 25 to 50 minutes for 100,000, and 4 to 9 hours for 1,000,000 (`docs/decisions/0028-content-addressed-package-sets.md`, "As built", item 1).

When it refuses, on the server VM, as the deploy user:

1. **Keep the deploy and the backup away while it runs.** A deploy would replace the waiting container and kill the backfill, and a backup's `pg_dump` would block the restart's migration.
   - Disable the Deploy workflow (GitHub: Actions, Deploy, "Disable workflow"; or `gh workflow disable Deploy`), and merge nothing to `main` until you are done.
   - Stop the backup timer: `systemctl --user stop fleet-cmdb-backup.timer`.
   - The step runs under the backup lock (below), so a backup or deploy that starts anyway waits for it: a deploy for up to 20 minutes, then it fails without replacing the app; a backup for up to an hour.
2. **Run the backfill in the waiting container, then restart it, under the lock,** with the script the deploy installs beside the backup's (`ops/backup/package-backfill.sh`). The waiting container has the app's settings; a new one would not (the deploy deletes its settings file).

   ```sh
   nohup ~/.local/share/fleet-cmdb/backup/package-backfill.sh > ~/packages-backfill.log 2>&1 &
   tail -f ~/packages-backfill.log    # progress every 1,000 lists; Ctrl-C stops only the tail
   ```

   It takes the backup lock as the backup does (`ops/backup/lock.sh`): it waits up to an hour for a running backup or drill, refuses at once while a restore runs or while an unfinished restore left its marker (checked again once it holds the lock), and writes its holder line (`package backfill since <time>, pid <pid>`). Then it runs `bin/rails packages:backfill` in the container, restarts it, and keeps the lock until the app answers `/up` on ports 3000 and 3443, so the restart's migrations finish before anything else takes it. It ends with `done: fleet-cmdb serves again`, or says why it stopped:
   - **Interrupted** (Ctrl-C in a foreground run, or `kill` of the script) during the backfill: it stops the backfill in the container (the batch in progress rolls back) and does not restart the app, which still waits. The lock is released. Run step 2 again to carry on. If the backfill had not stopped after a minute, it says so; a second one reports `another package backfill is running` until it does.
   - **Interrupted while it waits for `/up`:** it keeps waiting, and keeps the lock, so the migrations finish alone. A second interrupt stops it; the lock is then released although the migrations may still run (check `docker logs fleet-cmdb`, and keep the timer stopped and Deploy disabled until the app serves).
   - **The app exits and restarts by itself, stops, or refuses again** after the restart: it stops waiting at once, releases the lock, and prints the end of the app's log.
   - **No `/up` within 30 minutes** (`FLEET_BACKFILL_UP_WAIT`, in seconds): it releases the lock although the migrations may still run. Keep the backup timer stopped and the Deploy workflow disabled until the app serves (`docker logs fleet-cmdb`).
3. **Check, and turn things back on.**

   ```sh
   docker exec fleet-cmdb bin/rails packages:check_snapshots   # "every reference is sound"
   systemctl --user start fleet-cmdb-backup.timer
   ```

   Enable the Deploy workflow again. If `FLEET_JOBS_CONTAINER` is `true`, the failed deploy never started the jobs container, so run the workflow once (Actions, Deploy, "Run workflow") to bring it back.

- The backfill is resumable: if it is stopped or interrupted, run step 2 again and it carries on with what is left. It only adds; it never deletes anything. A second one started while one runs refuses (`another package backfill is running`).
- **The backfill's lock key changed in #359** (from (196, 3) to (1961, 1)), so a backfill of a release from before it and one of a release after it do not see each other's lock, and could run side by side. The deploy cannot cause that: it replaces the old containers, which ends their backfill and its lock, before it starts the new one, and it waits for the backup lock that `package-backfill.sh` holds. So only a backfill run by hand outside the script while a deploy runs, or on two nodes of different releases, could overlap. Keep to step 1, and let a running backfill finish or stop before you deploy. This matters only for a database that still has `host_packages` (one from before #196): on any other, the backfill does nothing and takes no lock.
- Do not run `bin/rails db:migrate:redo` or roll the migrations back: rolling back `BackfillPackageSets` empties the package store, matched verdicts included.
- The old space stays: the findings keep their wider rows, and `package_snapshots` keeps the space of its JSON lists, until rows are rewritten (old snapshots also leave with retention). To get it back at once on a large database, rebuild the tables at a quiet time (`VACUUM FULL vulnerability_findings` and `VACUUM FULL package_snapshots`, which lock each table while they run).
- After the upgrade no package chunk is matched yet: findings keep the state they had and show their copied details, and each host's chunks are matched at its next package report or advisory import. `bin/rails vulnerabilities:match` matches everything at once.

## Vulnerability fix counts (#256)

The upgrade adds per-host counts of open findings with a fix to the compliance summaries, then recounts every host (migrations `20261120256001` and `20261120256002`; [compliance-summaries.md](compliance-summaries.md)).

- **Small databases (a homelab):** nothing to do. The recount runs at container start when its estimate is at most 90 s. The estimate (`ComplianceFixRecount#estimate`) adds 0.5 ms for each host and 5 microseconds for each open or reopened finding, about three times the rates measured on 2 shared CPUs (0.17 ms a host and about 1.6 microseconds a finding, [benchmark.md](benchmark.md)). It counts only until it is past 90 s, so the refusal on a large database says "more than 90 s". So the step is needed from about 180,000 hosts with no findings, or about 16,000 hosts with 1,000 open findings each. 100,001 hosts, 1,201 of them with 4,450 open findings each, took 25 s.
- **Large databases:** above that, the migration refuses with `fleet-cmdb upgrade step needed` before it recounts anything (see the top of this page: the container stays up without serving). The recount is linear in hosts and findings: about 2 hours for a million hosts with 4,450 open findings each.

When it refuses, on the server VM, as the deploy user:

1. **Keep the deploy away while it runs:** disable the Deploy workflow (`gh workflow disable Deploy`) and merge nothing to `main`. A deploy would replace the waiting container and stop the recount; that loses nothing, since it is resumable, but the new container would refuse again. Backups can run meanwhile: the recount only updates summary rows.
2. **Recount in the waiting container, then restart it:**

   ```sh
   nohup docker exec fleet-cmdb bin/rails compliance_summaries:recount_fixes > ~/fix-recount.log 2>&1 &
   tail -f ~/fix-recount.log    # what is left, then progress every 10,000 hosts; Ctrl-C stops only the tail
   docker restart fleet-cmdb    # when the log ends with "Done": the migration finds nothing left and finishes
   ```

   The task recounts 100 hosts at a time, each batch committed with its progress (the last host id done, in `compliance_fix_recounts`). If it stops (interrupted, the container restarted, the connection lost), run it again: it carries on after the last batch committed. Running it after the recount is finished says "Nothing to recount".
3. **Check, and turn the deploy back on:** `docker exec fleet-cmdb bin/rails compliance_summaries:check` ("Every host's compliance summary matches its rows"), then enable the Deploy workflow again. If `FLEET_JOBS_CONTAINER` is `true`, run the workflow once to bring the jobs container back.

- Do not roll `20261120256002` back to recount again: `compliance_summaries:rebuild` recounts every host whenever needed, with the server up.

## Exposure scores (#262)

The upgrade adds each host's exposure tier, points, work items, and run times to the compliance summaries, and each finding's listener (migrations `20261123262001` and `20261123262002`; [compliance-summaries.md](compliance-summaries.md)). The second builds the fleet list's Exposure and Work indexes concurrently (dropping and rebuilding one a stopped build left invalid), validates the listener check, writes each finding's listener from the listener evidence in force (in SQL, before the recount, so no host is scored without its listener points), and recounts every host. Until a host is recounted, its tiles, fleet list cells, and the Compliance page's bucket line say "not scored" or "Not triaged yet", never 0.

- **Small databases:** nothing to do. The listener backfill and the recount run inline at container start when their estimates add up to at most 90 s: 50 ms for each evaluated host with listener evidence (hosts with the library scan enabled, about three times the 18 ms measured), and the recount's 0.5 ms a host and 20 microseconds an open finding (about 2.5 times measured). So the step is needed from about 1,800 hosts that run the library scan, or about 4.5 million open findings, or a mix of the two.
- **Large databases:** the migration refuses with `fleet-cmdb upgrade step needed` before it writes anything. Follow the steps of the fix counts above with `compliance_summaries:recount_scores` in place of `compliance_summaries:recount_fixes` (its progress row is in `compliance_score_recounts`). Run it in the waiting container only, as those steps say: the server and the jobs container are down then, so no package report's re-triage runs beside the backfill. The task writes the listeners only while the recount has not started, so running it again after the recount, or with the upgrade finished, writes nothing. A refused attempt repeats only the index and check steps, which then find nothing to do, and once the recount has started the backfill is no longer counted, so the restart after the step finishes the upgrade.
- **The listener check:** on a `vulnerability_findings` heap over 2 GB the migration leaves `vulnerability_findings_listener_valid` NOT VALID and says so. Validate it with the server up, when convenient: `docker exec fleet-cmdb bin/rails vulnerabilities:validate_triage_checks`.
- Rolling back: `bin/rails db:migrate:down:primary VERSION=20261123262002` then `VERSION=20261123262001` drop the indexes, the columns, and the triggers, and restore the earlier functions.

## Kernels not running and the Risk page (#263)

The upgrade adds the Risk page's tables (`vulnerability_daily_totals`, `vulnerability_quick_wins`) and two counts to each host's summary (version 5 of the counts): its open findings on kernels that are not running (rule I1, `vuln_kernel_not_running`) and its suspended decisions due (`vuln_decisions_suspended`) (migrations `20261202263001` and `20261202263002`). On the hosts already there at the upgrade, both counts are NULL until the host is recounted. A host enrolled later starts at 0, its true count, since it has no finding yet. Meanwhile the Risk page says the kernels not running are "not counted yet" and leaves out the tidy-up row, and it counts the suspended decisions from the decisions themselves. It never shows a lower figure. The upgrade never stops for either step: the server starts, and the work below goes on with it up.

- **Indexes.** The second migration builds four small indexes concurrently: the suspended decisions by host and newest first, the hosts' runs, and the hosts with a suspended decision due. It also builds the quick wins' partial index on the open Fix available findings, but only when `vulnerability_findings` is at most 2 GB of heap (as the triage checks' validation). That build reads the whole table while the container is not serving yet. Above 2 GB it says so and skips it. Then, with the server up, run:

  ```sh
  docker exec fleet-cmdb bin/rails vulnerabilities:index_quick_wins
  ```

  It builds the index `CONCURRENTLY`, so reports and pages go on meanwhile. An invalid index left by a stopped build is dropped and built again. Until the index is built, `VulnerabilityQuickWinsJob` builds nothing and logs why, and the Risk page says the quick wins need this index and names this command. The job runs hourly and builds at its next run after the index is built.
- **The recount.** It runs inline at container start when its estimate is at most 90 s, at the exposure scores' rates (0.5 ms a host and 20 microseconds an open finding). Measured: 45 s for 100,001 hosts, 1,501 of them with 3,560 open findings each. Above that the migration finishes anyway, and `ComplianceKernelRecountJob` recounts online. It runs hourly, for at most 50 minutes each time, from the last batch committed (`compliance_kernel_recounts`), and drops its progress table when every host is done. Each batch locks its 100 summary rows in host order in one statement, as a summary flush does, so it runs beside the server. To do it all at once, with the server up: `docker exec fleet-cmdb bin/rails compliance_summaries:recount_kernels` (resumable). The task and the job hold the same advisory lock while they recount. If the job is recounting when you run the task, the task says so and does nothing; run it again later, or let the job carry on. If the task is running, the job's hourly run does nothing.
- **Size.** The partial index takes about 68 bytes an entry, so about 5.3 GB at a million hosts with 78 Fix available findings each. Its write cost: every update that moves a finding between buckets is no longer a HOT update, and neither is a rule change inside Fix available (for example K2 to K1 after a kernel install), since the index includes the rule (measured in [benchmark.md](benchmark.md#risk-page-263-vt-risk-page)).
- **Rolling back:** `bin/rails db:migrate:down:primary VERSION=20261202263002` then `VERSION=20261202263001` drop the indexes, the tables, and the columns, and restore version 4 of the functions.

## The decisions due list (#329)

`20261203329001` swaps two small indexes, each built `CONCURRENTLY` before the one it replaces is dropped `CONCURRENTLY`, so reports, flushes, and decisions go on meanwhile. Nothing else to do.

`CREATE INDEX CONCURRENTLY` waits for every transaction older than it to finish, so a long-running transaction (a backup's dump, a stuck console session) holds the migration until it ends. Other reads and writes go on meanwhile. Measured in the review of #339: an open write held for 8 s made the swap take 7.8 s instead of 1.6 s at 100,001 hosts, and other writes took about 30 ms meanwhile.

- `host_compliance_summaries_decisions_due` (the active hosts whose summary counts a suspended decision due, or has not counted them yet, by name) replaces `host_compliance_summaries_suspended_due`.
- `index_finding_decisions_due_expiry` (the active decisions by last day and id) replaces `index_finding_decisions_active_expiry`.
- An index a stopped build left INVALID is dropped and built again on the next run.
- Rolling back: `bin/rails db:migrate:down:primary VERSION=20261203329001` builds the old two and drops the new.

## The summaries' nothing_evaluated column is dropped (#337)

Migration `20261203337001` drops `host_compliance_summaries.nothing_evaluated`, a stored generated column that nothing has read since #335 ([compliance-summaries.md](compliance-summaries.md)). Nothing to do at any size.

- **No rewrite.** The drop changes only the catalogue, so it takes the same few milliseconds at a million hosts as at ten. Old rows keep the value on disk, unread, until each is next written.
- **The lock.** It needs an ACCESS EXCLUSIVE lock on the summaries for that moment. While it waits for the lock, every summary flush (CIS results, matching, liveness changes, inventory) and every fleet page waits behind it. So it waits at most 3 s (`lock_timeout`), then pauses 5 s and tries again, 5 times in all. If a long transaction holds the summaries through every try, the migration fails having changed nothing, and its error names the query below. To find the session holding the lock, at any time (the migration's own session is gone once it has given up):

  ```sql
  SELECT a.pid, a.state, now() - a.xact_start AS open_for, a.query
    FROM pg_locks l JOIN pg_stat_activity a USING (pid)
   WHERE l.relation = 'host_compliance_summaries'::regclass AND a.pid <> pg_backend_pid()
   ORDER BY a.xact_start;
  ```

  End that transaction (or wait for it), then let the migration run again:
  - **One VM (the default deploy):** the container exits and `--restart unless-stopped` starts it again, so it keeps trying by itself. If the blocker lasts longer than `deploy.sh`'s 5-minute wait for `/up`, the deploy job fails with "the app did not answer /up", but the container keeps retrying in the background and serves once the migration succeeds. Check `docker logs fleet-cmdb` before deploying again: a new deploy is not needed.
  - **A one-off migration container** (step 3 of the PgBouncer setup in [scaling.md](scaling.md)) runs with `--rm` and does not restart: run it again, then start the nodes.
- **Write cost.** Each summary write no longer computes the column. Measured on 200,000 rows: no difference beyond noise (about 60 to 100 microseconds a row either way, dominated by the indexes), and the same heap size, since the boolean fitted in padding.
- **Rolling back:** `bin/rails db:migrate:down:primary VERSION=20261203337001` adds the column back with the same expression. Adding a stored generated column computes it for every row, so that **rewrites the whole table** under the exclusive lock: fleet pages and summary flushes wait for it (4.5 s measured at 200,000 rows, so half a minute or more at a million). The drop itself took 1 ms on the same table. It takes the lock with the same timeout and retries.
