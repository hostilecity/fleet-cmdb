# UB-CIS: CIS-aligned starter rules for Ubuntu 26.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

## UB-S19: The rule file

- `cmdb/config/rules/ubuntu-26.04.yml`, `format_version: 1`, with a header like `debian-13.yml`'s, naming DEC-10, DEC-12 and DEC-36.
- Keys start with `ubuntu-2604-`. Each rule's `applies_to` is `[{ distribution: ubuntu, versions: ["26.04"] }]`.
- References read "CIS Ubuntu Linux 26.04 LTS v1.0.0 <section>". The builder needs the benchmark, which CIS gives after registration (owner item); without it, a reference names only the area the rule belongs to.
- Titles and remediations are **our own words**. Nothing is copied from the benchmark, and the product says "CIS-aligned" (DEC-10).
- **Scope:** the same fact areas as the Debian set, rule for rule where the check is the same, with Ubuntu's differences:
  - `sudo-rs` is the default `sudo` and reads `/etc/sudoers`: the file-permission rules apply;
  - the SSH service rules accept whichever units 26.04 uses (UB-SPIKE);
  - the host firewall is usually `ufw` (`firewall.backend`);
  - AppArmor running.
- A rule that needs a fact the manifest does not have is listed in the PR, not invented; adding the fact follows `docs/operations/config-facts.md`.
- Fixtures go in `cmdb/spec/fixtures/cis_rules/ubuntu-26.04.yml`, with a passing and a failing value per rule and edge cases. `spec/rules/ubuntu_2604_rules_spec.rb` runs the same four checks as Debian's.

## UB-S20: Scoped `DISABLE_MISSING`

- A rule file may carry `platforms: [{ distribution: ubuntu, versions: ["26.04"] }]`. `debian-13.yml` gains its own.
- An import with `DISABLE_MISSING=1` (rake and dashboard) disables only missing rules whose every `applies_to` entry is within the file's platforms.
- A file without `platforms` keeps today's behaviour, and the preview says so.
- The preview lists the rules it would disable, as now.
- `docs/operations/cis-rules.md` documents both files and the scoping.

## Test notes

- Rule specs for the Ubuntu file.
- Specs that importing either file with `DISABLE_MISSING=1` disables none of the other's rules.
- A Debian host gets `not_applicable` for every Ubuntu rule, and the reverse, and its pass rate is unchanged.
