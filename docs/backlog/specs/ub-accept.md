# UB-ACCEPT: Ubuntu 26.04 LTS acceptance on an op-works image

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

The owner runs this, as for the phases. The builder prepares the checklist and the consolidated delivery note. The commands, in order, with what each should show, are in the runbook, [ubuntu-acceptance.md](../../operations/ubuntu-acceptance.md).

## UB-X01: Checklist

On a VM from the op-works Ubuntu 26.04 image, enrolled on the test server:

| AC | Check | Evidence |
|---|---|---|
| AC-4.1 | One install command and one approval; then the installer on a 26.10 VM refuses and changes nothing | Install output, host page, the 26.10 VM's untouched paths |
| AC-4.2 | The package report matches `dpkg-query`; an imported advisory opens a finding; an upgrade resolves it; a Pro-only fix is Needs attention, named, never Fix available | Host tab before and after; spec names from UB-MATCH |
| AC-4.3 | Bucket table specs; the running kernel's fix is K1 or K2 with one work item | UB-TRIAGE-RULES and UB-KERNEL specs; host tab |
| AC-4.4 | The Ubuntu rule file imports and evaluates; Debian hosts show not applicable; `DISABLE_MISSING` scoped | Rules page, Configuration tab |
| AC-4.5 | On a VM upgraded in place to 26.10, both tasks are refused with `not_in_fleet_profile` while reports go on (owner, 2026-12-07). With needrestart in Ubuntu's default mode: the update task reboots nothing; a service whose package was not upgraded but which uses an upgraded library keeps its PID and is listed; held-back and phased packages are reported; a signed update and a forced rollback | Task output, VM test log |
| AC-4.6 | A second VM changed to deviate (snap installed, `-proposed` enabled, unattended-upgrades off, needrestart's list mode removed) shows each deviation and the API caveats; if op-works attaches Ubuntu Pro, a Pro VM with both ESM services shows no Pro deviation, and with `esm-apps` disabled shows `pro_services_incomplete` naming it (B4 as amended by the owner, 2026-12-08); a Docker or PGDG package shows "vendor, not tracked" without a deviation; on a Debian host, a package from Debian's allow-listed vendor repository shows "vendor, not tracked" with `vendor_packages_untracked`, and another repository gives `apt_sources_outside_baseline` (owner decision 10) | Host page, compliance read output |

**Merge-order condition (ADR 0036 Amendment 3; verification of #461, 2026-12-14):** UB-TRIAGE-RULES (#386) must merge before any Ubuntu host is enrolled in production, and before the initiative is signed off. Until it does, a finding whose only fix is in Ubuntu Pro (UB-MATCH, #383) is never Fix available but sits in its base bucket, Low risk for most (521 of 737 on the 2026-12-08 archive), rather than Needs attention (N3). CD deploys every push to `main`, so the order is kept by enrolment, not by deploy. Check it first: #386 is merged, and no Ubuntu host was enrolled in production before it.

Also check (plan once-over, 2026-12-07):

- a Debian host's results, counts and Data sources rows did not change across the milestone;
- **one fleet view** (owner decision 3): with both distributions enrolled, the fleet list, the Compliance page, the Risk page and Data sources list and count both and show each host's distribution or each distribution's data date; the fleet list and the Compliance page filter by it (the Risk page has totals per distribution, no filter); no Ubuntu host's pages show Debian wording (UB-NEUTRAL's guard is green);
- the CIS-aligned rules evaluate on the op-works VM with the facts UB-AGENT-EVIDENCE proved (no unexpected `not readable`);
- the op-works image follows `docs/operations/ubuntu-image.md` (UB-HANDOFF): its first host shows no deviation and no `baseline_unknown`;
- the operator API's host and compliance reads give each host's `distribution` (UB-API, owner decision 9), with `in_fleet_profile` false on a 26.10 VM.

## Notes

- The delivery note names each owner decision taken for ADR 0036 (1 to 12, the approved defaults included), and its Amendment 1 (owner, 2026-12-08: Ubuntu Pro allowed, ESM only, replacing decision 1 and B4).
- UB-PRO is not part of acceptance; if it was built, its specs are named.
- No 72-hour soak on Ubuntu is part of acceptance: the agent is the same binary, and the owner runs soaks in later stages without blocking acceptance, as for the phases. If the owner wants one, it is a new issue.

## Open questions

- **When is the op-works Ubuntu 26.04 image available, and on which test server does the owner run acceptance?** Both are needed to finish ([ADR 0036 section 9](../../decisions/0036-ubuntu-2604-lts.md#9-the-op-works-baseline), decided here 11). UB-HANDOFF says what the image must do.

ADR 0036 defaults (decided by the owner 2026-12-07): all 11 and the once-over's 4 are decided, so the delivery note names the owner decisions it relied on (1 to 12) rather than defaults awaiting an OK. Decided here 10 (no gate) applies to the whole milestone.
