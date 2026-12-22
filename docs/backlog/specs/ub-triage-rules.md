# UB-TRIAGE-RULES: Ubuntu's statuses in the triage rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-S15: The rules

`VulnerabilityTriage` reads the host's tracker through the generalised store (UB-TRIAGE-SOURCE). The rule order and ids are VT-M1's. For a Ubuntu verdict, implement [ADR 0036's table in section 5](../../decisions/0036-ubuntu-2604-lts.md#5-triage-rules-for-ubuntu):

- **F2:** `released` at a version newer than installed, the advisory with no fix, and `needs_pro` false. With `needs_pro` true it is not F2, unless the host's profile took the Pro entry for that advisory (an enabled `esm-infra` or `esm-apps` pocket, UB-PRO). So a fix that needs Pro is never F2 on the standard profile, on a host without the service whose pocket carries it, or from a non-ESM pocket on any profile (ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08), review of #416).
- **I3:** `not_affected` or `dne` while the advisory lists the source.
- **I4:** `released` at a version not newer than installed.
- **I5:** never for Ubuntu.
- **N3:** `ignored` (ADR 0036, decided here 1). The reason is "Ubuntu will not fix this in 26.04", plus VEX's reason when one is stored.
- **N4, L2, L3:** the CVSS vector only. Ubuntu has no scope, so with no vector a finding goes on to L5.
- **L4:** `deferred` ("Ubuntu deferred the fix"), or priority `negligible` ("Ubuntu rates it negligible: theoretical, or needing a very special situation").
- **Pro-only fix (owner decision 6):** on the standard profile, a verdict with `pro_fixed_version` and no `fixed_version` is **N3, Needs attention**, at N3's place in the order (after I3, I4, O1, N1 and N2). The reason: "No security fix for this host without Ubuntu Pro (fixed in X for Ubuntu Pro)." `host_compliance_summaries` gains `pro_fix_count` (open findings with a Pro-only fix), recounted by ADR 0026's triggers. The host tab shows it beside the buckets as "Pro-only fix". It is never in Fix available, work items, quick wins or progress. `pro_fix_count` is defined here for the standard profile; UB-PRO owns its definition on the three Pro profiles.
- **Pro fixes the host cannot install** (ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08), 2026-12-08). Each is N3 at the same place in the order, counted in `pro_fix_count`, and never Fix available, with its own reason:
  - on the standard profile, a fix in an ESM pocket: the reason above ("No security fix for this host without Ubuntu Pro (fixed in X for Ubuntu Pro)");
  - on `+pro-infra` or `+pro-apps`, a fix in the pocket whose service is not enabled: "No security fix for this host without esm-apps (fixed in X in esm-apps)" (or esm-infra);
  - on **every** profile, a fix whose `pro_pocket` is `other` or null (a non-ESM pocket, A1): "Fixed only outside the ESM services this fleet allows (X)". It never says that attaching Pro would fix it, because an ESM-only host cannot install it. If #407 confirms these are Livepatch-only kernel fixes, K1 and K2 take kernel packages first, so this reason appears only where no kernel rule applies.
  - `config/triage_controls.yml`'s suggested controls get a variant for each of the three.
- **The views** (the host tab's count and reasons, the Pro-only line) follow the approved mockups (UB-MOCKUP, which blocks this issue).
- **No Debian wording on a Ubuntu host** (plan once-over, 2026-12-07). `VulnerabilityTriage::Reasons` takes the host's distribution: F1 ("Debian fixed it for this release") reads "Ubuntu fixed it for 26.04" on a Ubuntu host, and every reason shared by both distributions names the host's own. The fallback for N1 and N4 ("Debian's tracker says it can be attacked remotely") never appears for Ubuntu, which has no scope. On the Vulnerabilities tab, the score note ("never Debian's urgency") reads "never the distribution's urgency or priority", and the kernel and Ignorable section notes (`_sections.html.erb`: "from Debian's tracker", "Debian or this host's own state") name the host's distribution. `config/triage_controls.yml`'s suggested controls for N3 ("Debian no longer fixes this package", "check again when Debian publishes a fix") get Ubuntu variants for `ignored` and for a Pro-only fix. The Risk page's "the daily EPSS and Debian tracker re-triage" (`RiskHelper::MARK_WORDS`) reads "the daily EPSS and distribution triage re-triage" on every fleet, as `words.html` approves. A spec renders each string for a Ubuntu verdict and finds no "Debian".
- Missing, turned-off or stale Ubuntu data behaves as VT-M1's "No tracker entry", and the tier says "not checked against Ubuntu's triage" (ADR 0036, honesty rule 3).

**Merge-order condition (ADR 0036 Amendment 3; verification of #461, 2026-12-14):** UB-TRIAGE-RULES (#386) must merge before any Ubuntu host is enrolled in production, and before the initiative is signed off. Until it does, a finding whose only fix is in Ubuntu Pro (UB-MATCH, #383) is never Fix available but sits in its base bucket, Low risk for most (521 of 737 on the 2026-12-08 archive), rather than Needs attention (N3). CD deploys every push to `main`, so the order is kept by enrolment, not by deploy. This issue's Pro-only rule covers those verdicts: every verdict with `pro_fixed_version` and no `fixed_version`, whether it came from a standard entry or from a Pro entry alone (Amendment 3).

### As built (#386)

- **Rules** (`VulnerabilityTriage`): a tracker entry names its tracker; Ubuntu's are read from the pockets the host's profile installs from (`UbuntuTriage::Pockets`), so "`needs_pro` false" in F2 is that filter: on the standard profile an ESM pocket's `released` row never reaches the host. `released`, `not_affected` and `dne` are final; every other status is open. A Pro fix the host cannot install (`VulnerabilityTriage.pro_blocked_fix?`: a `pro_fixed_version`, no `fixed_version`, and a `pro_pocket` the profile does not install from, `other` and null included) is N3, before `ignored`.
- **The flag and the count:** `vulnerability_findings.pro_fix`, written by the transitions from the verdict: a Pro fix the host cannot install and no fix of its own (neither the advisory's nor Ubuntu's triage's, so never on F2). `host_compliance_summaries.pro_fix_count` counts the open Needs attention findings with it, and the line's filter lists exactly those (flag and Needs attention), whatever bucket a host rule moved a flagged finding to.
- **The Pro-only fix line** (approved mockup `app-vulns.html#pro_fix_count`) is drawn under the bucket strip only when the count is above 0. It says "N of the M Needs attention findings have a security fix only in Ubuntu Pro, which this host does not have" (on a Pro profile, "in esm-apps, which this host does not have enabled", or "only outside the ESM services this fleet allows"); it omits the mockup's "(esm-apps)" since the count spans pockets. Its "Show them" link is `?pro_fix=only&bucket=attention#attn` (the finding's flag), not the mockup's `?rule=pro_only`, since a Pro-only fix is a kind of N3, not a rule of its own. Each such finding's row carries the mockup's note, "Pro-only fix: counted above. Ubuntu's fix is in esm-apps, the ESM service that carries universe's fixes." (for esm-infra, "… main's fixes"; no second sentence for a non-ESM pocket). "Pro-only fix: counted above." is drawn only where the line is, on the tab's open list; its "All" view and the package page keep the second sentence alone.
- **Reasons:** `Reasons.sentence` words F1, F2, I3, I4, N3, L4 and L5 for Ubuntu in the words table's sentences; N1 and N2 add the Pro sentence when the fix is Pro-blocked. I3 is one sentence for `not_affected` and `dne` alike; L4 with both a deferred and a negligible CVE takes the deferred sentence. N4's "Debian's tracker says it can be attacked remotely" stays Debian's: a Ubuntu entry has no scope, so a Ubuntu N4 always has a vector. `Reasons.summary(rule, ecosystem)` gives the Low risk and Ignorable tables' summaries in Ubuntu's words; L4 is one row ("Ubuntu deferred the fix, or rates it negligible …"), not the mockup's two, since the rows are per rule.
- **Suggested controls:** `config/triage_controls.yml` entries take an optional `distribution` and, for N1, N2 and N3, `kinds` (`end_of_life`, `ignored`, `pro_only`, `pro_service`, `pro_other`). A Ubuntu host gets `likely_exploited_ubuntu`, `ubuntu_will_not_fix`, `pro_only`, `pro_service` and `pro_other`, never Debian's.
- **The Pro control on N1 and N2** (owner, 2026-12-21): an N1 or N2 finding whose only fix is in Ubuntu Pro also shows the matching Pro control (`pro_only`, `pro_service` or `pro_other`, the texts N3 uses) beside its own. N2's own then drops ", and check again when Ubuntu publishes a fix" (`pro_text`), since a fix exists. The controls are one list for the page's findings, so the clause stays while another N2 finding on the page has no Pro fix. Each control names only the rules of the findings it is for. When the host is not evaluated now, so the kind of Pro fix cannot be read, a flagged finding shows all three, as N3 does. An N1 or N2 finding with no Pro fix is unchanged.
- **Owner's approval (2026-12-21, on PR #467):** the differences from the mockups and the words not in `words.html`, listed here and in the PR, are approved as built.
- **Risk page mark:** "the daily EPSS and distribution triage re-triage", the words table's approved row for both distributions.
- **Upgrade:** a background re-match of the Ubuntu chunks ([upgrades.md](../../operations/upgrades.md)).

## Test notes

- One spec row per row of ADR 0036's table, plus:
  - KEV and EPSS overriding L4 (N1, N2 first);
  - an `ignored` network-reachable finding (N3 before N4, as in VT-M1's order);
  - a Pro-only fix on a local-only CVE (N3, not L2) and one on a KEV-listed CVE (N1 first, with the Pro note);
  - an N1 and an N2 with a Pro fix the host cannot install, on the standard profile and on one missing its ESM service (the Pro control beside their own), and with none (unchanged);
  - VEX `released` with `needs_pro` on a standard-profile host, on a `+pro-infra` host whose Pro fix is in `esm-apps`, and for an `other`-pocket fix on a `+pro` host: N3 with the matching reason, never F2 (Amendment 1);
  - stale Ubuntu data (rules still use it; the qualifier is shown).
- Debian's triage specs pass unchanged.
- The daily re-triage after a Ubuntu tracker change touches only Ubuntu hosts on sets with chunks whose base changed (spec).

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 1 (`ignored` is N3) and 2 (`negligible` is never Ignorable; it is L4). Amendment 1 (owner, 2026-12-08) and its default A1 (non-ESM pockets are never the fix), approved by the owner on 2026-12-08.
