# UB-TRIAGE-RULES: Ubuntu's statuses in the triage rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

## UB-S15: The rules

`VulnerabilityTriage` reads the host's tracker through the generalised store (UB-TRIAGE-SOURCE). The rule order and ids are VT-M1's. For a Ubuntu verdict, implement [ADR 0036's table in section 5](../../decisions/0036-ubuntu-2604-lts.md#5-triage-rules-for-ubuntu):

- **F2:** `released` at a version newer than installed, the advisory with no fix, and `needs_pro` false. With `needs_pro` true on the standard profile, it is not F2.
- **I3:** `not_affected` or `dne` while the advisory lists the source.
- **I4:** `released` at a version not newer than installed.
- **I5:** never for Ubuntu.
- **N3:** `ignored` (ADR 0036, decided here 1). The reason is "Ubuntu will not fix this in 26.04", plus VEX's reason when one is stored.
- **N4, L2, L3:** the CVSS vector only. Ubuntu has no scope, so with no vector a finding goes on to L5.
- **L4:** `deferred` ("Ubuntu deferred the fix"), or priority `negligible` ("Ubuntu rates it negligible: theoretical, or needing a very special situation").
- **Pro-only fix:** on the standard profile, a verdict with `pro_fixed_version` and no `fixed_version` is triaged by the no-fix rules. Its reason adds "A fix (X) is published for Ubuntu Pro subscribers; this host has no Ubuntu Pro." `host_compliance_summaries` gains `pro_fix_count` (open findings with a Pro-only fix), recounted by ADR 0026's triggers. The host tab shows it beside the buckets. It is never in Fix available, work items, quick wins or progress.
- Missing, turned-off or stale Ubuntu data behaves as VT-M1's "No tracker entry", and the tier says "not checked against Ubuntu's triage" (ADR 0036, honesty rule 3).

## Test notes

- One spec row per row of ADR 0036's table, plus:
  - KEV and EPSS overriding L4 (N1, N2 first);
  - an `ignored` network-reachable finding (N3 before N4, as in VT-M1's order);
  - a Pro-only fix on a network-reachable CVE (N4, with the Pro note);
  - stale Ubuntu data (rules still use it; the qualifier is shown).
- Debian's triage specs pass unchanged.
- The daily re-triage after a Ubuntu tracker change touches only Ubuntu hosts on sets with chunks whose base changed (spec).
