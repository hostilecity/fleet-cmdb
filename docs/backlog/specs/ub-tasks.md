# UB-TASKS: The update and restart tasks on Ubuntu 26.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

DEC-16 and DEC-15 apply unchanged (ADR 0036, decided here 8), with owner decision 5 (2026-12-07) for needrestart. This issue proves that on Ubuntu and fixes what differs.

## UB-A05: `apply_package_updates`

- The same apt vectors. **`NEEDRESTART_SUSPEND=1` on the upgrade step's unit** (step 2), on Debian and Ubuntu alike, so needrestart's apt hook does not run (needrestart(1): "the apt-get(8) hook will not run needrestart"). On Ubuntu the hook would otherwise run Ubuntu mode (`-m u`), which `NEEDRESTART_MODE=l` is not shown to stop (LP #2068543). `NEEDRESTART_MODE=l` stays in the fixed environment. The agent's own `needrestart -b -r l` (step 4) is a direct call, not the hook, so it still runs. The image's `$nrconf{restart}='l'` (B6) is the second control; the agent does not change the VM's configuration (threat model U8, D7).
- **Phased updates.** A phased package never appears as an `Inst` line, so the held-back reader (`agent/src/tasks/apply_updates/apt.rs`, which reads only `Inst` lines from the simulation) misses it today. The agent parses apt's "deferred due to phasing" block from the upgrade step's output, from UB-SPIKE's captured 26.04 fixture, and reports each package in `packages_held_back` with the reason `phased`. The task never sets `Always-Include-Phased-Updates`.
  - *As built:* apt 2's header ("The following upgrades have been deferred due to phasing:") and apt 3's ("Not upgrading yet due to phasing:") are read from the upgrade's output **and** the simulation's (phasing applies to both), so a cut upgrade output still loses none. Each phased package is in `packages_held_back`, and the reason is a new detail, `packages_phased`: the subset of `packages_held_back` being phased in, sent with it (absent when it is), so the existing list keeps its type. The server keeps it and the task page's "Held back" row (approved mockup `task.html`) marks those names "(phased)". UB-SPIKE has no captured phasing fixture yet (#379's VM half), so the fixture was captured on the Ubuntu VM leg instead (`apt-get -s upgrade` against Ubuntu's archive, apt 3.2.1ubuntu0.1, which still prints apt 2's header "The following upgrades have been deferred due to phasing:"); the leg also runs the task on a 0% phased package from a local repository, and checks that the task reports what the real archive phases.
  - *Found on the VM leg (2026-12-12):* in the task's transient unit apt does **not** phase: any property that gives the unit its own mount namespace (`PrivateTmp=`, `InaccessiblePaths=`, `ProtectKernelLogs=`) makes apt include every phased update, as in a chroot, while the same `apt-get -s upgrade` in a root shell or a unit without them defers it (scenario 370's probe). So the upgrade and the simulation set `APT::Get::Never-Include-Phased-Updates=true`: a phased update waits on every VM until Ubuntu publishes it to all machines. Conservative choice, kept by the owner's review round (Amendment 2 of ADR 0036, proposed, awaits the owner's OK). apt exempts versions from a `-security` archive before it reads the option, so security fixes are not held; the VM leg pins that with a 0% update from a local `fvt-security` suite. The remaining cases (sources without the security pocket, CVE fixes only in `-updates`) are #453. `-o Dir::Bin::ischroot=/bin/false` might restore per-machine phasing and is unproven.
  - *Also as built (review of #436):* the refusal sentence on the task page takes the system from the agent's own refusal output, never the inventory; a result refused by an older server with 400 is sent once more as `not_supported` (`wire.rs`); a kernel metapackage held back adds "a new kernel is available ... this task never installs one (DEC-16)" to the output, and the guide says it; the output says the suspended needrestart hook is deferred, not cancelled.
- **Origins and output:** tests with captured Ubuntu 26.04 output for `update`, `upgrade`, the simulation (`Inst … (… Ubuntu:26.04/resolute-security [amd64])`), a lock held by `unattended-upgrades`, and needrestart's batch output with a 7.0 kernel.
- `reboot_required` is read as today. A kernel upgrade still names the kernel; no reboot.

## UB-A05a: Hosts outside the fleet profile

Owner decision (2026-12-07, second round on #394): for a host upgraded in place to an unsupported release, **the agent refuses update and restart tasks**; inventory and findings keep working, with the "not in the fleet profile" caveat.

- Before it runs anything, the agent reads `/etc/os-release` and checks `ID`, `VERSION_ID` and the architecture against the same table as the installer's preflight (UB-AGENT-INSTALL: `debian` `13`, `ubuntu` `26.04`, x86_64). Outside it, `apply_package_updates` and `restart_service` are refused with the code `not_in_fleet_profile` and a message naming what it found, and nothing is run. An unreadable os-release refuses too. `refresh_reports` is not refused.
  - *As built:* `agent/src/tasks/fleet_profile.rs` uses the installer's own table (`install::is_supported`), and `Registry::prepare` checks it before the type's own checks for every type whose catalog privilege is more than `read_only` (so a future type that changes the VM is refused too; a read-only one never is). The message is the refusal's `output` (refusals had none before), and the result schema gains the code for `refused` only.
- The code is added to the task result contract (`docs/api/tasks/`, the agent and the server), and the dashboard shows it in words on the task ("This host runs Ubuntu 26.10, outside the fleet profile; the agent refuses this task").
- The task creation page lists such hosts, from the summary's distribution copy, as "outside the fleet profile: the agent will refuse", so an operator is not surprised; the server still sends the task, since the agent's check is the control.
  - *As built:* the summary has no distribution copy on `main` yet (only `os_name`), so the confirmation step reads the targeted hosts' current inventories through `HostDistribution` (the operator API's read), one statement for the whole batch. A host with no current inventory is not named.
- Inventory, package and config reports go on as today, and the host keeps `unmapped_distribution` on its Vulnerabilities tab and `distribution_not_in_profile` in the compliance read (UB-DEVIATIONS).
- This applies to Debian hosts too (a Debian 13 host upgraded to 14), which is the point of the decision.

## UB-A06: `restart_service`

- Nothing changes. Socket units are **already refused by the name check**: only names ending in `.service` are accepted (`agent/src/tasks/restart_service.rs`), and `ssh.socket` is refused as `invalid_params`. A test pins that reason, so nobody adds `.socket` handling. The always-refused `.service` names are checked against 26.04's, which with Debian 13's led to `sshd-*` being added (#452).

## UB-A07: Words and docs (plan once-over, 2026-12-07)

- `docs/api/tasks/task-catalog.json`'s description of `apply_package_updates` and the dashboard's guide (`task_creations/guides/_apply_package_updates.html.erb`: "the VM's configured Debian sources", "change the Debian release", the fixed environment) name both systems, the added `NEEDRESTART_SUSPEND=1`, and phased packages reported as held back.
- `docs/operations/agent-task-privileges.md` adds `NEEDRESTART_SUSPEND=1` to the fixed environment and the Ubuntu VM test; `troubleshooting.md`'s "findings with a fixed version after updates" adds the Ubuntu check (`resolute-security` in `apt-cache policy`, and a `ubuntu.sources` example with `mirror.example.lan`).
- The threat model's D7 and U8 "Proven by" columns name this issue's VM test.

## Test notes

- Unit tests with the captured outputs.
- The Ubuntu VM leg (UB-AGENT-INSTALL) runs the task with needrestart installed in **Ubuntu's default mode** (no `$nrconf{restart}`, `-m u` in the hook), so the agent's own control is what is tested:
  - a test unit whose own package is **not** upgraded, but which maps a library that is (upgraded from a local repository the leg serves), keeps its main PID, and needrestart's list in the result names it;
  - packages whose maintainer scripts restart their own daemons may do so (threat model Q6); the test does not assert on them;
  - a held-back package and a phased package (from the local repository, with a phasing percentage of 0) are reported, the phased one with the reason `phased`;
  - no reboot;
  - the following package report shows the new versions.
- The Debian leg runs the same library check.
- On both systems' VMs, `restart_service` on every SSH service they ship (template instances included), and on aliases of them, is refused by the always-refused list, and on every SSH socket by the name check (#452).
- Unit tests with os-release fixtures (ubuntu 26.10, ubuntu 24.04, debian 14, none): both tasks refused with `not_in_fleet_profile`, nothing spawned; ubuntu 26.04 and debian 13 run. A request spec for the words on the task and the task creation page.

## Open questions

None. needrestart is settled by [owner decision 5](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07).

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 7 (`reboot_required` stays `true` or `null`) and 8 (DEC-16 unchanged: no security-only scope, phased updates not forced).
