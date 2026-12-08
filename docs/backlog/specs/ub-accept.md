# UB-ACCEPT: Ubuntu 26.04 LTS acceptance on an op-works image

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 8 on 2026-12-07; its 11 conservative defaults still await the owner's OK, and a change to one changes this spec in the same PR as the code.

The owner runs this, as for the phases. The builder prepares the checklist and the consolidated delivery note.

## UB-X01: Checklist

On a VM from the op-works Ubuntu 26.04 image, enrolled on the test server:

| AC | Check | Evidence |
|---|---|---|
| AC-4.1 | One install command and one approval; then the installer on a 26.10 VM refuses and changes nothing | Install output, host page, the 26.10 VM's untouched paths |
| AC-4.2 | The package report matches `dpkg-query`; an imported advisory opens a finding; an upgrade resolves it; a Pro-only fix is Needs attention, named, never Fix available | Host tab before and after; spec names from UB-MATCH |
| AC-4.3 | Bucket table specs; the running kernel's fix is K1 or K2 with one work item | UB-TRIAGE-RULES and UB-KERNEL specs; host tab |
| AC-4.4 | The Ubuntu rule file imports and evaluates; Debian hosts show not applicable; `DISABLE_MISSING` scoped | Rules page, Configuration tab |
| AC-4.5 | With needrestart in Ubuntu's default mode: the update task reboots nothing; a service whose package was not upgraded but which uses an upgraded library keeps its PID and is listed; held-back and phased packages are reported; a signed update and a forced rollback | Task output, VM test log |
| AC-4.6 | A second VM changed to deviate (snap installed, `-proposed` enabled, unattended-upgrades off, needrestart's list mode removed) shows each deviation and the API caveats; a Docker or PGDG package shows "vendor, not tracked" without a deviation | Host page, compliance read output |

Also check that a Debian host's results, counts and Data sources rows did not change across the milestone.

## Notes

- The delivery note names each owner decision taken for ADR 0036 and every recommended default used instead of a decision.
- UB-PRO is not part of acceptance; if it was built, its specs are named.
