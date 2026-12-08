# UB-TRIAGE-RULES: Ubuntu's statuses in the triage rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 8 on 2026-12-07; its 11 conservative defaults still await the owner's OK, and a change to one changes this spec in the same PR as the code.

## UB-S15: The rules

`VulnerabilityTriage` reads the host's tracker through the generalised store (UB-TRIAGE-SOURCE). The rule order and ids are VT-M1's. For a Ubuntu verdict, implement [ADR 0036's table in section 5](../../decisions/0036-ubuntu-2604-lts.md#5-triage-rules-for-ubuntu):

- **F2:** `released` at a version newer than installed, the advisory with no fix, and `needs_pro` false. With `needs_pro` true on the standard profile, it is not F2.
- **I3:** `not_affected` or `dne` while the advisory lists the source.
- **I4:** `released` at a version not newer than installed.
- **I5:** never for Ubuntu.
- **N3:** `ignored` (ADR 0036, decided here 1). The reason is "Ubuntu will not fix this in 26.04", plus VEX's reason when one is stored.
- **N4, L2, L3:** the CVSS vector only. Ubuntu has no scope, so with no vector a finding goes on to L5.
- **L4:** `deferred` ("Ubuntu deferred the fix"), or priority `negligible` ("Ubuntu rates it negligible: theoretical, or needing a very special situation").
- **Pro-only fix (owner decision 6):** on the standard profile, a verdict with `pro_fixed_version` and no `fixed_version` is **N3, Needs attention**, at N3's place in the order (after I3, I4, O1, N1 and N2). The reason: "No security fix for this host without Ubuntu Pro (fixed in X for Ubuntu Pro)." `host_compliance_summaries` gains `pro_fix_count` (open findings with a Pro-only fix), recounted by ADR 0026's triggers. The host tab shows it beside the buckets as "Pro-only fix". It is never in Fix available, work items, quick wins or progress.
- **The views** (the host tab's count and reasons, the Pro-only line) follow UB-DASH's mockup UB-D01, which covers them; they are built only after the owner approves it.
- **No Debian wording on a Ubuntu host** (plan once-over, 2026-12-07). `VulnerabilityTriage::Reasons` takes the host's distribution: F1 ("Debian fixed it for this release") reads "Ubuntu fixed it for 26.04" on a Ubuntu host, and every reason shared by both distributions names the host's own. The fallback for N1 and N4 ("Debian's tracker says it can be attacked remotely") never appears for Ubuntu, which has no scope. On the Vulnerabilities tab, the score note ("never Debian's urgency") reads "never the distribution's urgency or priority", and the kernel and Ignorable section notes (`_sections.html.erb`: "from Debian's tracker", "Debian or this host's own state") name the host's distribution. `config/triage_controls.yml`'s suggested controls for N3 ("Debian no longer fixes this package", "check again when Debian publishes a fix") get Ubuntu variants for `ignored` and for a Pro-only fix. The Risk page's "the daily EPSS and Debian tracker re-triage" (`RiskHelper::MARK_WORDS`) names both. A spec renders each string for a Ubuntu verdict and finds no "Debian".
- Missing, turned-off or stale Ubuntu data behaves as VT-M1's "No tracker entry", and the tier says "not checked against Ubuntu's triage" (ADR 0036, honesty rule 3).

## Test notes

- One spec row per row of ADR 0036's table, plus:
  - KEV and EPSS overriding L4 (N1, N2 first);
  - an `ignored` network-reachable finding (N3 before N4, as in VT-M1's order);
  - a Pro-only fix on a local-only CVE (N3, not L2) and one on a KEV-listed CVE (N1 first, with the Pro note);
  - stale Ubuntu data (rules still use it; the qualifier is shown).
- Debian's triage specs pass unchanged.
- The daily re-triage after a Ubuntu tracker change touches only Ubuntu hosts on sets with chunks whose base changed (spec).

## Open questions

None.

Pending ADR 0036 defaults this issue builds on (not blocking; a change to one changes this spec): decided here 1 (`ignored` is N3) and 2 (`negligible` is never Ignorable; it is L4).
