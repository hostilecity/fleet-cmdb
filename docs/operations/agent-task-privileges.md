# Agent task privileges

What each remote task type may do on a VM, how the agent gets that privilege under its hardened systemd unit, and why it is the least that works ([P3-A05](../backlog/specs/p3-agent-exec.md), [DEC-03](../decisions/0003-agent-privilege.md), FR-3.3). The code is `agent/src/tasks/executor/` ([P3-A03](../backlog/specs/p3-agent-exec.md)). A pull request that adds a task type adds its row here and in the threat model's section 6.2.

## The model in one paragraph

The agent runs as root under `fleet-agent.service` (`agent/src/install/fleet-agent.service`): the whole file system read-only except its state directory, one capability (`CAP_DAC_READ_SEARCH`), no new privileges, a system call filter. **That unit is not loosened for tasks.** Each program a task runs declares the privilege it needs (`Program::privilege`), and it runs only for a type whose catalog `privilege` is at least that. A `read_only` or `service_manager` program runs as a child of the agent, inside the same sandbox. A `package_manager` program runs as its own transient systemd unit (`fleet-agent-task-<task id>-<step>.service`) outside the sandbox, started with `systemd-run` over the local socket the unit already allows for the update supervisor, with fixed properties. Every program the executor starts (`spawn.rs` for a child, `unit.rs` for a task unit): absolute path and fixed arguments in the agent's code, at most one validated operand after `--`, no shell, environment exactly `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LANG=C`, `DEBIAN_FRONTEND=noninteractive`, `NEEDRESTART_MODE=l`, `APT_LISTCHANGES_FRONTEND=none`, `UCF_FORCE_CONFFOLD=1` (the last three for package upgrades: needrestart's apt hook only lists, apt-listchanges neither pages nor mails, ucf keeps local files; P3-AGENT-UPDATES), plus, for the upgrade step's unit alone, `NEEDRESTART_SUSPEND=1` (`Program::unit_setenv`; UB-TASKS), working directory `/`, standard input from `/dev/null`, a deadline, bounded output. The read-only work a task does inside the agent goes through the report collectors instead, as the scheduled reports do: `refresh_reports` asks the report loops, and `apply_package_updates` lists packages with `/usr/bin/dpkg-query --show` (`agent/src/packages.rs`). Those programs come from a fixed list with fixed arguments too, run by `agent/src/facts/host.rs` (`run`) with the environment cleared and set to `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`, `SYSTEMD_PAGER=`, `SYSTEMD_COLORS=0`, standard input from `/dev/null`, inside the agent's sandbox. In recovery mode (`fleet-agent-recovery.service`, ADR 0030) the agent only heartbeats, reports no task capabilities, and runs no task.

## Per-task-type privilege table

| Task type | Catalog `privilege` | Runs as | Privilege used | Why it is the minimum that works |
|---|---|---|---|---|
| `refresh_reports` (P3-A04) | `read_only` | Inside the agent (its collectors) or a child of the agent, in the agent's sandbox | The agent's own: root with `CAP_DAC_READ_SEARCH`, file system read-only except `/var/lib/fleet-agent` | It does what the scheduled reports already do under the same unit (`scripts/sandbox-smoke.sh` proves no fact is lost). Nothing is added |
| `restart_service` (P3-A06) | `service_manager` | `/usr/bin/systemctl restart -- <unit>`, a child of the agent, in the agent's sandbox | Root's right to ask systemd, over `/run/systemd/private` (`AF_UNIX`, already allowed), to restart a unit | Restarting needs the service manager and nothing else: no file write, no capability. systemd itself does the restart outside the sandbox, which is the point. The unit name is the validated operand; the local allowlist and the protected list (DEC-15) decide which (P3-A06) |
| `apply_package_updates` ([P3-AGENT-UPDATES](../backlog/specs/p3-agent-updates.md)) | `package_manager` | Steps 1 to 4 in transient units `fleet-agent-task-<id>-<n>.service`, outside the agent's sandbox: `apt-get update`, `apt-get upgrade`, an `apt-get --simulate upgrade` for held back packages, and `needrestart -b -r l` when installed (`agent/src/tasks/apply_updates/apt.rs`). The lock probe, the dpkg listings, and the reboot flag are read in the agent, read-only | Root, all capabilities, writes to `/usr`, `/etc`, `/boot`, `/var`, `/root`; minus the agent's credential and state, kernel log, personality and realtime changes, foreign system call ABIs, the shared `/tmp` | dpkg and maintainer scripts write system directories, install setuid programs, change ownership, probe devices, and rebuild initramfs images. None of that is possible inside the agent's unit, and loosening the unit would loosen it for all agent code all the time (threat model F-1). The unit's properties keep what cannot break an upgrade |

`IMPLEMENTED` in `agent/src/tasks/mod.rs` lists `refresh_reports` and `restart_service` ([P3-AGENT-TASKS](../backlog/specs/p3-agent-tasks.md), #36) and `apply_package_updates` ([P3-AGENT-UPDATES](../backlog/specs/p3-agent-updates.md), #37). `refresh_reports` runs no program at all: it asks the agent's own report loops for fresh reports. `restart_service` runs only `/usr/bin/systemctl` with `restart`, `is-active`, or `status --no-pager --full --lines=20`, each followed by `--` and the validated unit name. `scripts/task-privilege-smoke.sh` runs the real `restart_service` type under the unit's sandbox against a throwaway, unprotected `cmdb-privsmoke-restart.service`, and the `apply_package_updates` checks (its apt-get simulation in a task unit; the lock probe and the dpkg listing inside the sandbox). `apply_package_updates` runs a real upgrade in `scripts/vm-test.sh`. A type's row becomes true on the test VM when its smoke test passes under the installed unit.

## The agent's unit, reviewed option by option

No option of `fleet-agent.service` had to change for tasks. (#182 later added memory and task limits, below.) Each sandbox option was checked against what each privilege needs:

| Option | `read_only` | `service_manager` | `package_manager` |
|---|---|---|---|
| `ProtectSystem=strict` | Fine: writes only the state directory | Fine: `systemctl` writes nothing | Would break it: runs in its own unit instead |
| `CapabilityBoundingSet=CAP_DAC_READ_SEARCH`, `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes` | Fine | Fine: talking to systemd as uid 0 needs no capability | Would break it (setuid programs, `chown`): own unit |
| `ProtectHome=read-only`, `PrivateTmp=yes`, `PrivateDevices=yes`, `PrivateIPC=yes` | Fine | Fine | Would break it (grub probes devices): own unit |
| `ProtectKernel*`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectProc=invisible` | Fine | Fine | Would break it (initramfs, modules): own unit |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` | Fine | Needs `AF_UNIX`, already there for the update supervisor | `systemd-run` needs `AF_UNIX`, already there |
| `SystemCallFilter=@system-service ~@privileged @resources` | Fine | Fine | Own unit |

`systemd-analyze security` (systemd 255, `scripts/check-unit.sh`): **1.9 OK before and after** this change, because the unit did not change. For comparison, the properties of a task unit (`agent/src/tasks/executor/unit.rs`, `PROPERTIES`) score 8.7 "EXPOSED", against 9.4 "UNSAFE" for a plain service running the same program: by design, since a package upgrade needs most of what the score counts.

### Memory and task limits (#182)

The unit has had limits since #182: `MemoryMax=128M`, `MemorySwapMax=0`, `OOMPolicy=stop`, `TasksMax=64`. They count everything in the agent's cgroup, so they apply to tasks too, but only to the parts that run there:

| Task type | Counted against the agent's limits | Not counted |
|---|---|---|
| `refresh_reports` | All of it: the collectors and their children, such as `dpkg-query` (about 81 MiB on a 20,000-package host, the heaviest path measured) | — |
| `restart_service` | The `systemctl` child, its output readers and watchdog: a few MiB and four tasks | The restart itself, which systemd does in the restarted unit |
| `apply_package_updates` | The lock probe, the two dpkg listings (each waits for any other listing in the agent, such as the package report's, so only one runs at a time), `systemd-run`, and the journal reads | apt-get, dpkg, maintainer scripts, and needrestart, in `fleet-agent-task-<id>-<n>.service` units of their own, with no limit |

If the agent reaches `MemoryMax` while a task runs, the kernel kills it and systemd stops the unit (`OOMPolicy=stop`), including a `systemctl` child. A `restart_service` request already sent to systemd is carried out by systemd. After the restart (`Restart=on-failure`, 10 seconds) the ledger has the task `started`, and it is reported `interrupted`, as after any crash; an upgrade in its task unit runs on and is collected (L8). At `TasksMax`, a step that cannot start a process or thread fails with the error, and the task is reported failed; a network request that cannot start its DNS thread instead fails the agent's loop, and the agent is restarted (the task is then `interrupted`). The task units' properties are unchanged: an upgrade can need far more memory than the agent, and it is the workload, not the agent. Details and measurements: [`agent/contrib/README.md`](../../agent/contrib/README.md#memory-and-task-limits-182).

## The task unit's properties

Fixed in `agent/src/tasks/executor/unit.rs`; no task parameter reaches them.

| Property | Why |
|---|---|
| `Type=exec`, `RemainAfterExit=yes` | `systemd-run` returns once the program started; the unit's result stays readable until the agent collects it (and removes the unit) |
| `KillMode=control-group`, `TimeoutStopSec=60`, `RuntimeMaxSec=<deadline + 60 s>` | Stopping ends every process of the task; `SIGTERM` first, `SIGKILL` 60 seconds later (DEC-16's gentle stop); systemd enforces the deadline even if the agent is gone |
| `WorkingDirectory=/`, `StandardInput=null`, output to the journal, `--setenv` of the three fixed variables | The same execution contract as a direct child. Output goes to the journal so the task keeps running if the agent stops (a pipe to a dead agent would fail maintainer scripts); the agent reads it back by invocation id. systemd adds its own `INVOCATION_ID`, `JOURNAL_STREAM`, and `SYSTEMD_EXEC_PID`, which carry no secret |
| `InaccessiblePaths=-/etc/fleet-agent -/var/lib/fleet-agent` | The task cannot read the agent's credential or tamper with its ledger (threat model C11) |
| `PrivateTmp=yes`, `ProtectKernelLogs=yes`, `LockPersonality=yes`, `RestrictRealtime=yes` | Cannot break a package upgrade, and narrow it a little: maintainer scripts get a private `/tmp` (as `apt-daily-upgrade.service` runs unattended-upgrades with no sandbox at all, this is already stricter), and daemons they restart are started by systemd in their own units, not under these properties |
| Not set: `ProtectSystem=`, `ProtectHome=`, `RestrictSUIDSGID=`, `PrivateDevices=`, `NoNewPrivileges=`, `ProtectKernelModules=`, `SystemCallArchitectures=`, `SystemCallFilter=`, a capability bound | Each breaks something dpkg or a maintainer script does: writes to `/usr`, `/etc`, `/boot`, `/var/lib/dpkg`, `/var/cache/apt`, `/root`; setuid programs and `chown`; grub probing devices; initramfs and module tools; restarting services over D-Bus (`invoke-rc.d`, `deb-systemd-invoke`). |

The sandbox is not a boundary against code execution inside the agent process: root over the system bus can start any unit (threat model F-2). The guarantee is that agent code never runs anything the server chose (threat model section 8, `scripts/check-task-spawns.sh`). A polkit rule limiting which units the agent may start is left for a later ADR (threat model Q7).

### Reviewed for real upgrades (P3-AGENT-UPDATES)

Against what a real `apt-get upgrade` does (unpacking into `/usr` and `/etc`, `/var/lib/dpkg` and `/var/cache/apt`, maintainer scripts, triggers, `needrestart`'s apt hook, restarts of the packages' own services, kernel and initramfs updates):

- **Removed `SystemCallArchitectures=native`.** On a multiarch VM (i386 packages on amd64), dpkg triggers run the foreign architecture's programs (for example `gdk-pixbuf-query-loaders` for `:i386`), which this filter kills. It protected nothing the rest of the list does not.
- **Added to the fixed environment:** `NEEDRESTART_MODE=l`, so needrestart's apt hook lists instead of restarting services under `DEBIAN_FRONTEND=noninteractive` (threat model D7); `APT_LISTCHANGES_FRONTEND=none`, so apt-listchanges neither waits for a pager nor sends mail; `UCF_FORCE_CONFFOLD=1`, so files managed by ucf keep local changes as `--force-confold` keeps dpkg's. They mean nothing to other programs and are set for every task, so the environment stays one fixed list.
- **Added for the upgrade step only (UB-TASKS, ADR 0036 decision 5, owner 2026-12-07):** `NEEDRESTART_SUSPEND=1` on the unit of `apt-get upgrade` (`agent/src/tasks/apply_updates/apt.rs` `UPGRADE_SETENV`, passed by `unit.rs` `start_args` as a fixed `--setenv=` property before `--`, never as an argument of apt-get). needrestart's apt hook then does not run at all. On Ubuntu that hook runs Ubuntu's own mode (`-m u`), which restarts services and which `NEEDRESTART_MODE=l` is not shown to stop (LP #2068543); on Debian it changes nothing. It is not in the fixed list, because the agent's own `needrestart -b -r l` (step 4) must still run and list the services on old code. The image's `$nrconf{restart}='l'` (baseline B6) is the second control; the agent never changes the VM's needrestart configuration. **The suspension defers the hook; it does not cancel it.** `apt-pinvoke` returns before it removes `/run/needrestart/unpacked`, so the next apt run on the VM without the variable (an operator's `apt-get remove`, or `unattended-upgrades`) runs needrestart, and on a VM not in list mode (the deviation `needrestart_not_list`) that run may restart the services the task listed. The agent leaves the file alone, and the task's output says so after every upgrade on a VM with needrestart. The Ubuntu VM leg's positive control runs the same upgrade in a unit with the task units' properties but without the variable, and the hook restarts the library's user, so the kept PID comes from the variable (review of #436).
- **Phased updates (UB-TASKS):** in a unit with its own mount namespace (`PrivateTmp=`, `InaccessiblePaths=`, `ProtectKernelLogs=`) apt treats itself as in a chroot and includes every phased update, so the upgrade and the simulation set `APT::Get::Never-Include-Phased-Updates=true`. Versions from a `-security` archive stay exempt (apt's `IsSecurityUpdate`), pinned on the VM leg by a 0% update from a local `fvt-security` suite that the task installs.
- **Kept `KillMode=control-group`.** At the deadline the whole tree gets `SIGTERM`, then `SIGKILL` 60 seconds later. `KillMode=mixed` (`SIGTERM` to apt-get only) looked gentler, but once apt-get exits systemd may kill the rest at once, so it would not reliably give dpkg more time; the result says to run `dpkg --configure -a` either way (DEC-16).
- **Kept the rest.** `InaccessiblePaths=` hides only the agent's own files, which no package writes (the agent is not installed from a package). `PrivateTmp=`, `ProtectKernelLogs=`, `LockPersonality=`, and `RestrictRealtime=` were exercised by the real upgrade in `scripts/vm-test.sh`.

`scripts/vm-test.sh` runs the task on Debian 13 and Ubuntu 26.04 LTS against a local repository: a package upgraded, a held one kept, `reboot_required` reported and the VM not rebooted, the service needrestart names not restarted, a package report sent; a service whose own package is not upgraded but which has an upgraded library loaded keeps its PID and is named (UB-TASKS); the lock held by another process; the agent restarted mid-upgrade; a maintainer script that hangs past a 60-second deadline; `restart_service` refusing `ssh.service` and `ssh.socket`; and both tasks refused with `not_in_fleet_profile` when `os-release` names a release outside the fleet profile. On Ubuntu, needrestart is left in Ubuntu's default mode (no `$nrconf{restart}`, `-m u` in the hook), so what keeps the PID is the agent's `NEEDRESTART_SUSPEND=1`; a positive control then upgrades the library by hand without it and the hook restarts the service. An update published with `Phased-Update-Percentage: 0` is kept back by apt and reported held back and phased. Scenario 378 runs the task once against Ubuntu's own archive and records what it did (phasing, `/run/reboot-required`), without asserting it.

## Agent restarts while a task runs

- `read_only`, interruptible: stopped at once and reported `failed`/`interrupted`.
- A direct child that cannot be interrupted (`restart_service`): up to 45 seconds to finish (below systemd's 90-second stop timeout), then stopped and reported `interrupted`.
- A transient unit that cannot be interrupted (`apply_package_updates`): left running. The ledger keeps the task `started`; the next agent start finds the unit, polls for nothing until it has ended, then reports its exit and output (threat model L8). The type decides the outcome from its steps' exits (`TaskImpl::recovered`): an upgrade (step 2) that ended with 0, or any later step, is `succeeded`, with `reboot_required` from `/run/reboot-required`, and a package report is requested; a failed upgrade is `nonzero_exit` or `lock_timeout`; only the index refresh is `interrupted`.

## Where each claim is in the code

Checked on `78047da`. Check the line numbers again when an agent change merges before a release is cut.

| Claim | Code |
|---|---|
| The agent's sandbox: root, `CAP_DAC_READ_SEARCH` only, `NoNewPrivileges=yes`, `ProtectSystem=strict`, the address families, the system call filter | `agent/src/install/fleet-agent.service:42`, `:43`, `:48`, `:64`, `:73` |
| Each type's privilege | `docs/api/tasks/task-catalog.json:10`, `:27`, `:52` |
| A program needing more than its type's privilege never runs | `agent/src/tasks/executor/mod.rs:243` |
| `package_manager` programs go to a task unit, the others run as children | `agent/src/tasks/executor/mod.rs:255` |
| The one place a task child starts: `env_clear`, the fixed environment, `/`, `/dev/null`, its own process group | `agent/src/tasks/executor/spawn.rs:44`, `:207` to `:216` |
| Programs are `&'static str` paths and arguments, at most one `ValidatedArg` after `--` | `agent/src/tasks/executor/spawn.rs:73`, `:94` |
| The task unit's properties and the helpers it uses | `agent/src/tasks/executor/unit.rs:33` to `:35`, `:56` to `:79` |
| The timeout is the lower of the server's and the catalog's | `agent/src/tasks/executor/mod.rs:477` |
| `restart_service`: checks before anything runs, then `systemctl` | `agent/src/tasks/restart_service.rs:60`, `:130` to `:138`, `:259` to `:287`; protected list `agent/src/tasks/settings.rs:262` |
| `apply_package_updates`: no parameters, the apt-get and needrestart vectors | `agent/src/tasks/apply_updates.rs:207` to `:220`; `agent/src/tasks/apply_updates/apt.rs:33` to `:85` |
| `refresh_reports`: no parameters, no program | `agent/src/tasks/refresh_reports.rs:55` to `:67` |

## Checking it

- `scripts/check-unit.sh` (CI): the unit's exposure stays at or below 2.0.
- `scripts/task-privilege-smoke.sh` (CI, root, systemd): runs the unit-test binary's `privilege_smoke_*` tests as a service with every `[Service]` option of the real unit: a `read_only` child cannot write `/usr`; `systemctl restart` from inside the sandbox restarts a unit; a `package_manager` program in a task unit can write `/usr`, gets the fixed environment, cannot read `/etc/fleet-agent`, and is stopped at its deadline; the update task's apt-get simulation runs in a task unit, and from inside the sandbox the agent sees a dpkg lock held by another process and lists the installed packages.
- `scripts/vm-test.sh` (Agent VM tests): the real upgrade scenarios above, on Debian 13 and Ubuntu 26.04 LTS.
- **Outside the fleet profile** (UB-TASKS, ADR 0036 decision 16, owner 2026-12-07): before anything runs, every task whose catalog privilege is more than `read_only` is refused with `not_in_fleet_profile` when `/etc/os-release` (or `/usr/lib/os-release`) and `uname` do not name the installer's table (`debian` `13`, `ubuntu` `26.04`, `x86_64`), or cannot be read (`agent/src/tasks/fleet_profile.rs`, checked in `executor/mod.rs` `Registry::prepare`). The refusal's output names what the agent read. `refresh_reports` is never refused for this.
- On the test VM, each task type's pull request (P3-AGENT-TASKS, P3-AGENT-UPDATES) runs it under the installed unit.
