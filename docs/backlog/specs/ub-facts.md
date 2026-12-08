# UB-FACTS: Prove the existing config fact readers on Ubuntu 26.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Split out of UB-AGENT-EVIDENCE by the review of #394 (2026-12-07). The CIS-aligned rules for Ubuntu (UB-CIS, #390, built in #395) read the facts the agent already reports, whose readers were written and tested on Debian 13 (`agent/tests/fixtures/facts/debian13/`). This issue proves each reader on 26.04, from UB-SPIKE's fixtures, so UB-CIS depends on it alone. The owner let #395 go ahead of #380 and #381 (2026-12-07); whether it may also merge before this issue is UB-CIS's open question.

## UB-A08: The readers on 26.04

- Tests over UB-SPIKE's 26.04 fixtures, committed under `agent/tests/fixtures/ubuntu/facts/` (UB-SPIKE's path), for:
  - `sshd` (`sshd -T`, stock, and with SSH started by `ssh.socket`);
  - login and password policy (`login.defs`, `common-password`, `pwquality.conf`);
  - users and groups (`passwd`, `group`);
  - automatic updates (`apt-config dump`, on and off);
  - the firewall (`ufw` on and off, and `nft list ruleset` with ufw on);
  - systemd units (`ssh.service` and `ssh.socket`, `show` and `is-enabled`);
  - file permissions (`/etc/sudoers` under `sudo-rs`).
- Each gives the values a 26.04 host has. A reader that needs a change for 26.04 is changed here, with Debian's tests unchanged.
- `FakeHost::ubuntu2604()` beside `FakeHost::debian13()`, for later agent tests (UB-AGENT-EVIDENCE, UB-TASKS).
- A fact that cannot be read on 26.04 is listed in the PR with its reason, never hidden, and UB-CIS's PR is told.
- `docs/operations/agent-config-facts.md` says the fixtures now cover both systems.

## Test notes

- `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`.
- No real hostnames or addresses in the fixtures (`vm-01.example.lan`, 192.0.2.0/24).

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none.
