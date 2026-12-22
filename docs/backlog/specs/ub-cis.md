# UB-CIS: CIS-aligned starter rules for Ubuntu 26.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

**Order** (owner, 2026-12-07, second round on #394): #395 may go ahead of #380 (UB-PROFILE) and #381 (UB-AGENT-INSTALL). It reads the facts UB-FACTS proves on 26.04 (review of #394). The cost #395's review measured, storing a `not_applicable` result for every host and rule of the other distribution, is fixed by [UB-CIS-SKIP](ub-cis-skip.md), which follows this issue and blocks UB-ACCEPT. The imprecise Debian wording #395's builder found is [DEB-CIS-WORDING](deb-cis-wording.md).

## UB-S19: The rule file

- `server/config/rules/ubuntu-26.04.yml`, `format_version: 1`, with a header like `debian-13.yml`'s, naming DEC-10, DEC-12 and DEC-36.
- Keys start with `ubuntu-2604-`. Each rule's `applies_to` is `[{ distribution: ubuntu, versions: ["26.04"] }]`.
- References read "CIS Ubuntu Linux 26.04 LTS v1.0.0 <section>". The builder needs the benchmark, which CIS gives after registration (owner item); without it, a reference names only the area the rule belongs to.
- Titles and remediations are **our own words**. Nothing is copied from the benchmark, and the product says "CIS-aligned" (DEC-10).
- **Scope:** the same fact areas as the Debian set, rule for rule where the check is the same, with Ubuntu's differences:
  - `sudo-rs` is the default `sudo` and reads `/etc/sudoers`: the file-permission rules apply;
  - with socket activation, `ssh.service` reads as `disabled` or `indirect` while `ssh.socket` is enabled, so the SSH service rules accept whichever units 26.04 uses (UB-SPIKE);
  - the host firewall is usually `ufw` (`firewall.backend`);
  - AppArmor running.
- A rule that needs a fact the manifest does not have is listed in the PR, not invented; adding the fact follows `docs/operations/config-facts.md`.
- Fixtures go in `server/spec/fixtures/cis_rules/ubuntu-26.04.yml`, with a passing and a failing value per rule and edge cases. `spec/rules/ubuntu_2604_rules_spec.rb` runs the same four checks as Debian's.
- **Delivered** (#390's PR) as 73 rules: one for each of the 71 Debian rules, on the same fact (20 SSH, 13 login and password policy, 1 local users, 2 firewall and automatic updates, 19 file permissions, 4 services that should run, 12 that should not), plus two ufw rules (`firewall.backend` is `ufw`; `ufw.service` enabled and running), since the benchmark's firewall section covers ufw only. References were mapped from the owner's copy of the benchmark (supplied 2026-12-07), which stays outside the repository. Where the benchmark differs from the Debian set, the Ubuntu rule follows it: the MAC rule also lists `umac-128-etm@openssh.com`. 64 rules map to Level 1 Server recommendations (`firewall-ufw` among them; `ufw-service` was counted too until the review of #483, below; `telnet-not-in-use` since #496) and 2 to Level 2 Server ones (`auditd-running`, `password-min-age`). Five are ours, beyond the benchmark, and cite the section they belong to: `ssh-password-login-off` (5.1), `firewall-enabled` (4), `automatic-updates` (1.2.2), `sudoers-access` (5.2) and `rsh-not-in-use` (2.1). The DHCP rule reads less than its recommendation (Kea) and cites 2.1; the telnet rule did too until #496, which made it and the rsh rule read the installed packages, and now cites 2.1.16. `ufw-service` also reads less than its recommendation, and cites 4.1 since UB-FACTS measured that 26.04 runs `ufw.service` with ufw off; its condition is unchanged and its title says what it does not show (review of #483). `password-complexity` (minclass 4) is stricter than the benchmark, which leaves it to site policy. The Level 2 and our own rules are kept for parity with `debian-13.yml`, decided conservatively under the owner's instruction to keep the work moving (2026-12-07; sign-off at the end), as were the ufw and MAC rules. No rule reads an SSH unit's state, so socket activation changes nothing; the forwarding rules' remediation says to set `X11Forwarding` and `AllowTcpForwarding` as well as `DisableForwarding`, which the manifest does not report. Recommendations that need a fact the manifest lacks are listed in the PR, not invented. The spec also evaluates the set on a Ubuntu host (pass, fail, not readable) and checks that a Debian host's pass rate is unchanged by the import (AC-4.4).

## UB-S20: Scoped `DISABLE_MISSING`

- A rule file may carry `platforms: [{ distribution: ubuntu, versions: ["26.04"] }]`. `debian-13.yml` gains its own.
- An import with `DISABLE_MISSING=1` (rake and dashboard) disables only missing rules whose every `applies_to` entry is within the file's platforms.
- Once rules for more than one distribution exist, an import with `DISABLE_MISSING=1` of a file **without** `platforms` is refused, with the reason in the preview ("this file does not say which platforms it covers, so it cannot disable missing rules safely"). With rules for one distribution only, it keeps today's behaviour.
- **"Within"**: a rule is within the file's platforms when every `applies_to` entry names a distribution in them and lists versions that are all in that platform's versions. An entry with no `versions` ("every release") is never within a single-release platform, so such an import never disables it.
- The preview lists the rules it would disable, as now.
- `docs/operations/cis-rules.md` documents both files and the scoping.
- **Delivered** (#390's PR): `platforms` is an optional top-level key of the rule file schema, each platform with `versions` required (decided conservatively, so "every release" cannot be a platform; owner's OK asked). A file whose own rules are not all within its platforms is refused as a whole, with a problem at `/platforms`, whatever the import's options (review of #395: a copied header would otherwise let it disable the other file's rules). `CisRules::Scope` holds "within" and the refusal; `CisRules::Import` checks the refusal under the rules' write lock before writing anything, and `CisRules::ImportPlan` refuses the preview with the same reason (the dashboard shows it on the problems page). "More than one distribution" counts the stored rules' current versions, enabled or not, together with the file's own rules, so a file that brings a second distribution is refused too. The preview names the missing rules left enabled because they are outside the file's platforms. Importing the Ubuntu file on a Debian fleet stores a not-applicable result, and a history row, for every host and Ubuntu rule (measured in #395); skipping them is #406 ([UB-CIS-SKIP](ub-cis-skip.md)). Specs: `spec/services/cis_rules/scoped_disable_missing_spec.rb`, the rake and request specs.

## Test notes

- Rule specs for the Ubuntu file.
- Specs that importing either file with `DISABLE_MISSING=1` disables none of the other's rules; that a file without `platforms` is refused for `DISABLE_MISSING` once both exist; and that a rule with an every-release entry is never disabled.
- A Debian host gets `not_applicable` for every Ubuntu rule, and the reverse, and its pass rate is unchanged.

## Open questions

- **May #395 merge ahead of [UB-FACTS](ub-facts.md)?** The owner let #395 (this issue's PR) go ahead of its blockers #380 (UB-PROFILE) and #381 (UB-AGENT-INSTALL) on 2026-12-07. The review of #394 then made UB-FACTS, which proves on 26.04 the fact readers these rules read, a blocker of this issue. Recommended: build and review #395 now, and merge it after UB-FACTS, so no rule is merged against a reader that may read 26.04 wrongly.

The owner item of ADR 0036's decided here 6 (a copy of the benchmark for the section references) is met: the owner supplied CIS Ubuntu Linux 26.04 LTS v1.0.0 to the builder on 2026-12-07, outside the repository, under its terms.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 6 (the CIS-aligned rules do not wait).
