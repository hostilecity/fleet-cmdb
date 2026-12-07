# UB-TASKS: The update and restart tasks on Ubuntu 26.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

DEC-16 and DEC-15 apply unchanged (ADR 0036, decided here 8). This issue proves that on Ubuntu and fixes what differs.

## UB-A05: `apply_package_updates`

- The same apt vectors. The fixed environment already sets `NEEDRESTART_MODE=l` (`agent/src/tasks/executor/unit.rs`). Ubuntu's needrestart restarts services by default since 24.04, so the Ubuntu VM test checks that **no service's main PID changes** during the task, with needrestart installed and in its default mode. If the variable is not enough, the agent adds what is needed to the fixed environment or the step's vector, never a change to the VM's configuration, and the PR says which (threat model U8).
- **Phased updates:** the read-only simulation step names packages that apt keeps back. Where apt's output says a package is deferred by phasing, it is reported in `packages_held_back` with the reason `phased`. The task never sets `Always-Include-Phased-Updates`.
- **Origins and output:** tests with captured Ubuntu 26.04 output for `update`, `upgrade`, the simulation (`Inst … (… Ubuntu:26.04/resolute-security [amd64])`), a lock held by `unattended-upgrades`, and needrestart's batch output with a 7.0 kernel.
- `reboot_required` is read as today. A kernel upgrade still names the kernel; no reboot.

## UB-A06: `restart_service`

- The always-refused set covers SSH however 26.04 starts it: the service unit and, where the image uses one, the socket unit (from UB-SPIKE). The test lists both names. The other refused units are checked against 26.04's names.

## Test notes

- Unit tests with the captured outputs.
- The Ubuntu VM leg (UB-AGENT-INSTALL) runs the task:
  - a package upgraded from `-security`;
  - a held-back and, where available, a phased package reported;
  - no service PID changed;
  - no reboot;
  - the following package report shows the new versions.
- `restart_service` on `ssh.service` and on the socket unit is refused on the VM.
