# UB-AGENT-INSTALL: The agent installs, reports and self-updates on Ubuntu 26.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-A01: Preflight

- `agent/src/install/preflight.rs` `check_os` takes a table of supported systems: `("debian", "13")` and `("ubuntu", "26.04")`, x86_64 only. `VERSION_ID` is compared exactly.
- The failure says "fleet-agent supports Debian 13 and Ubuntu 26.04 LTS on x86_64 (DEC-01, DEC-36)", names what it found (`PRETTY_NAME`), and changes nothing.
- The summary line prints the system found.
- The install module's doc comment and the dashboard's install page name both systems ("Needs Debian 13 or Ubuntu 26.04 LTS on x86_64 …", `agent_installs/show.html.erb`) (a text change only; it needs no mockup).
- **The install commands' packages** (`AgentReleasesHelper`: `curl` and `minisign`) are checked on Ubuntu 26.04. If UB-SPIKE finds `minisign` only in universe, the page and `install-agent.md` say it comes from universe, which the baseline enables (B3), and UB-HANDOFF tells op-works (plan once-over, 2026-12-07).
- **Docs** (plan once-over, 2026-12-07): `docs/operations/install-agent.md` ("VM requirements", the preflight step) and `agent/README.md` (the install steps, the trust store, the VM test) name both systems; `docs/operations/running-locally.md` (the agent in a container and the VM scripts, "Debian 13 VMs") and `agent-packages.md` (the package fixtures) name both systems and the Ubuntu fixtures (review of #394).

## UB-A02: Everything else stays the same, and is proven on Ubuntu

- The CA bundle path, the units, the state and version directories, `systemd-run` for the supervisor and the scan, and dpkg-query are expected to work unchanged.
- The collectors' Debian-only comments ("Debian's flag", "DEC-01: Debian 13", the TLS client's "Debian's system trust store") are reworded to name both systems where they apply to both.
- `reboot_required` keeps `true` or `null`, never `false` (ADR 0036, decided here 7).

## UB-A03: VM test

`agent-vm.yml`, `agent/scripts/vm-test.sh`, `vm-test-packages.sh` and `update-test-lib.sh` gain a Ubuntu 26.04 leg on a **GitHub-hosted `ubuntu-24.04` runner**, as Debian's leg runs. The repository is public, so standard hosted runners are free and do not count against the account's minutes. The workflow runs on `pull_request`, and a self-hosted runner on the LAN must never run a public repository's pull request code. The leg boots a stock Ubuntu 26.04 cloud image in the runner, as Debian's boots its image.

The leg checks:

- install and onboarding approval;
- the first heartbeat;
- the inventory against `hostnamectl`, memory and disk;
- the package report against `dpkg-query`;
- a signed update to a newer release, and a forced rollback of a failing one;
- recovery mode's unit;
- `systemd-analyze security` at most 1.9 for the service, and at most the service's for recovery;
- the agent starting under Ubuntu's AppArmor defaults with no profile of its own;
- the library and listener scan reading `/proc/<pid>/maps` of an AppArmor-confined listener. A process whose maps a profile hides is reported as unreadable, never as a listener that loads nothing, so N5 is not silently skipped.

## As built (2026-12-08)

- **Preflight:** `preflight::SUPPORTED_SYSTEMS` is `[("debian", "13"), ("ubuntu", "26.04")]`, compared exactly with `ID` and `VERSION_ID` (no prefix, number or `ID_LIKE` match). The refusal names what was found (`PRETTY_NAME`, or `ID VERSION_ID`) and says "fleet-agent supports Debian 13 and Ubuntu 26.04 LTS on x86_64 (DEC-01, DEC-36)"; nothing is changed. The install page names both systems and says minisign comes from universe on Ubuntu (UB-SPIKE: curl in main, minisign only in universe); a request spec ties the page's wording to the preflight's table.
- **VM leg:** `agent-vm.yml` runs every group on both systems, one GitHub-hosted job per (system, group), never a self-hosted runner. The image is Ubuntu's official `ubuntu-26.04-server-cloudimg-amd64.img` from a pinned dated build (`release-20261129`), checked against the `SHA256SUMS` published beside it, which must carry a good signature (`VALIDSIG`) by Ubuntu's cloud image key `D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81`, fetched over HTTPS from keyserver.ubuntu.com into a keyring of its own. That is a signature check, where Debian's leg compares Debian's unsigned `SHA512SUMS` with a pinned hash. `UBUNTU_IMAGE_SHA256` can pin the hash too; each run prints it.
- **The packages group (370 to 373) runs on Debian only** until [UB-TASKS](ub-tasks.md): on Ubuntu, needrestart's apt hook runs in Ubuntu's mode, and the control that stops it (`NEEDRESTART_SUSPEND=1`) is UB-TASKS's, which turns the group on for Ubuntu. Recovery mode's scenario (307) refuses a task but runs no apt, so it runs on Ubuntu.
- **On Ubuntu, the apt timers are switched off after the first boot** and the test waits for apt to be idle (test scaffolding), so unattended-upgrades, on by default there, cannot change the packages under the dpkg-query check or hold the lock the install's `apt-get` needs.
- **New scenarios in the `install` group:** 310 compares the inventory report with `hostnamectl`, `os-release`, `uname`, `getconf`, `/etc/machine-id`, `/proc/meminfo` and `findmnt` (each reported disk's filesystem and size); 311 reads `systemd-analyze security` for the installed units on the VM's own systemd (the service at most 1.9, recovery mode no higher). Both also run on Debian. 312 (Ubuntu) checks AppArmor is on with Ubuntu's profiles loaded, no profile names the agent, the service runs `unconfined` with no denial of an agent process while it reports and scans, and the scan names the library of a listener confined by a test profile (`fvt-confined`). Then a test profile on the scan unit that denies reading other processes (`fvt-hide-maps`, by a drop-in, as a profile that hid maps would) makes the report say `library_scan: "failed"`, `complete: false`, no `libraries` or `loaded_by_listeners`, and the warning "the library scan gave no result: permission denied reading /proc/…", while the listening services are still reported. An unconfined scanner can always read a confined process's maps (AppArmor checks a tracee's profile only for a confined tracer), so the denial has to sit on the scanner's side to be exercised.

## Test notes

- Unit tests with os-release fixtures from UB-SPIKE: ubuntu 26.04 passes; ubuntu 26.10, ubuntu 24.04, debian 12 and a missing `VERSION_ID` fail.
- `cargo fmt --check`, `clippy -D warnings` and `cargo test` pass.
- The VM leg's log is linked in the PR.

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 5 (an HWE kernel is not refused: preflight checks the system, never the kernel) and 7 (`reboot_required` stays `true` or `null`).
