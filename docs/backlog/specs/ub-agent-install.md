# UB-AGENT-INSTALL: The agent installs, reports and self-updates on Ubuntu 26.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

## UB-A01: Preflight

- `agent/src/install/preflight.rs` `check_os` takes a table of supported systems: `("debian", "13")` and `("ubuntu", "26.04")`, x86_64 only. `VERSION_ID` is compared exactly.
- The failure says "fleet-agent supports Debian 13 and Ubuntu 26.04 LTS on x86_64 (DEC-01, DEC-36)", names what it found (`PRETTY_NAME`), and changes nothing.
- The summary line prints the system found.
- The install module's doc comment and the dashboard's install page name both systems.

## UB-A02: Everything else stays the same, and is proven on Ubuntu

- The CA bundle path, the units, the state and version directories, `systemd-run` for the supervisor and the scan, and dpkg-query are expected to work unchanged.
- The collectors' Debian-only comments ("Debian's flag", "DEC-01: Debian 13") are reworded to name both systems where they apply to both.
- `reboot_required` keeps `true` or `null`, never `false` (ADR 0036, decided here 7).

## UB-A03: VM test

`agent-vm.yml` and `agent/scripts/vm-test.sh` gain a Ubuntu 26.04 leg on the self-hosted runner, so it costs no hosted minutes (the account's hosted minutes are limited). It uses a stock Ubuntu 26.04 cloud image until op-works publishes its image, then that image.

The leg checks:

- install and onboarding approval;
- the first heartbeat;
- the inventory against `hostnamectl`, memory and disk;
- the package report against `dpkg-query`;
- a signed update to a newer release, and a forced rollback of a failing one;
- recovery mode's unit;
- `systemd-analyze security` at most 1.9 for the service, and at most the service's for recovery;
- the agent starting under Ubuntu's AppArmor defaults with no profile of its own.

## Test notes

- Unit tests with os-release fixtures from UB-SPIKE: ubuntu 26.04 passes; ubuntu 26.10, ubuntu 24.04, debian 12 and a missing `VERSION_ID` fail.
- `cargo fmt --check`, `clippy -D warnings` and `cargo test` pass.
- The VM leg's log is linked in the PR.
