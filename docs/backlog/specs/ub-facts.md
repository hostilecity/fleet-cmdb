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

## As built (#400)

- **One reader was wrong on 26.04: `sshd`.** With `ssh.socket`, `sshd -T` fails until the first connection after a boot (`/run/sshd` is missing), so all 20 `sshd.*` facts were unreadable and 19 SSH rules could not be judged. For that failure alone the reader now runs `sshd -G`, a second fixed command of the same program with no new privilege. UB-SPIKE measured its output identical to `sshd -T`'s with SSH by socket, idle, and by service. Warnings that sshd prints before that error do not hide it (the reader takes sshd's last line, and the whole line has to match). It works on Debian too: a host whose `ssh.service` is stopped now reports what sshd would start with (from OpenSSH 10.0's source and a test; not run on a Debian VM). Debian's tests pass unchanged.
- **Options on sshd's command line** (`SSHD_OPTS`, a drop-in's `ExecStart=`) are in neither output. Since #491 they make the `sshd.*` facts unreadable, and since #506 so does an sshd that another unit starts ([agent-config-facts.md](../../operations/agent-config-facts.md)); a stock server has none that matter, before the first connection too.
- Every other reader gives 26.04's values as it was.
- **Unreadable on a stock server**, each because the host states nothing: `login_defs.umask` (no `UMASK` in 26.04's `login.defs`) and the eight `pwquality.*` facts (`libpam-pwquality` is not installed). A test pins the list.
- **The rules over the same facts.** `facts/ubuntu_tests.rs` checks `server/spec/fixtures/cis_rules/ubuntu-26.04-stock-facts.json` against what the readers give, and `spec/rules/ubuntu_2604_stock_host_spec.rb` evaluates the 73 rules over it: 45 pass, 20 fail, 8 not readable, none against the evidence. `ubuntu-2604-ufw-service` passes with ufw off, so it is now a partial rule that cites 4.1 and says so in its title; `ubuntu-2604-firewall-enabled` fails beside it ([cis-rules.md](../../operations/cis-rules.md)).
- **Not proven here:** the readers under the agent's own unit on a 26.04 VM, which UB-AGENT-EVIDENCE's live check does (scenario 313 of `agent/scripts/vm-test.sh`, a report before the first SSH login), and op-works' image, whose values differ.

## Test notes

- `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`.
- No real hostnames or addresses in the fixtures (`vm-01.example.lan`, 192.0.2.0/24).

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none.
