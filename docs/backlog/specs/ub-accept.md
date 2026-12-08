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

Also check (plan once-over, 2026-12-07):

- a Debian host's results, counts and Data sources rows did not change across the milestone;
- **one fleet view** (owner decision 3): with both distributions enrolled, the fleet list, the Compliance page and the Risk page list and count both, show each host's distribution, filter by it, and give each distribution's data date; no Ubuntu host's pages show Debian wording (UB-NEUTRAL's guard is green);
- the CIS-aligned rules evaluate on the op-works VM with the facts UB-AGENT-EVIDENCE proved (no unexpected `not readable`);
- the op-works image follows `docs/operations/ubuntu-image.md` (UB-HANDOFF): its first host shows no deviation and no `baseline_unknown`.

## Notes

- The delivery note names each owner decision taken for ADR 0036 and every recommended default used instead of a decision.
- UB-PRO is not part of acceptance; if it was built, its specs are named.
- No 72-hour soak on Ubuntu is part of acceptance: the agent is the same binary, and the owner runs soaks in later stages without blocking acceptance, as for the phases. If the owner wants one, it is a new issue.

## Open questions

- **When is the op-works Ubuntu 26.04 image available, and on which test server does the owner run acceptance?** Both are needed to finish ([ADR 0036 section 9](../../decisions/0036-ubuntu-2604-lts.md#9-the-op-works-baseline), decided here 11). UB-HANDOFF says what the image must do.

Pending ADR 0036 defaults: the delivery note names each of the 11 that the owner has not yet confirmed and was used, with the issues that used it (ADR 0036, "Decided here", lists them by issue). Decided here 10 (no gate) applies to the whole milestone.
