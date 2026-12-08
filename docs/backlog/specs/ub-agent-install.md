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
- **VM leg:** `agent-vm.yml` runs every group on both systems, one GitHub-hosted job per (system, group), never a self-hosted runner. The image is Ubuntu's official `ubuntu-26.04-server-cloudimg-amd64.img` from a pinned dated build (`release-20261129`) with its SHA-256 pinned (`UBUNTU_IMAGE_SHA256`). The `SHA256SUMS` published beside it must carry a good signature by Ubuntu's cloud image key `D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81`, from a key that is neither revoked nor expired (`agent/scripts/verify-signed-sums.sh`: `GOODSIG` and `VALIDSIG` with that primary key, and no `REVKEYSIG`, `EXPKEYSIG`, `KEYREVOKED`, `KEYEXPIRED`, `BADSIG` or `ERRSIG`; `verify-signed-sums-selftest.sh` proves it with throwaway keys, a revoked one included). The key is committed (`agent/scripts/ubuntu-cloudimg-signing-key.asc`, from Ubuntu's `ubuntu-keyring` package), so no keyserver is asked; a revocation by Ubuntu needs that file updated. Ubuntu deletes old dated builds after some months, so the pin is bumped then (the workflow's comment says how).
- **The packages group (370 to 373) runs on Debian only** until [UB-TASKS](ub-tasks.md): on Ubuntu, needrestart's apt hook runs in Ubuntu's mode, and the control that stops it (`NEEDRESTART_SUSPEND=1`) is UB-TASKS's, which turns the group on for Ubuntu. Recovery mode's scenario (307) refuses a task but runs no apt, so it runs on Ubuntu.
- **The install waits for apt's lock** (review of #419, baseline B5). The install page's tools command, the guide's and the cloud-init snippet's (which now runs that command itself instead of cloud-init's `packages`) use `apt-get -o DPkg::Lock::Timeout=600`, so apt waits up to 10 minutes for dpkg's lock that the system's own apt-daily or unattended-upgrades run may hold on a fresh VM. `apt-get update` does not wait for its lists lock that way (apt 2.8, measured), so the scripted path (`install_tools_script`: the cloud-init snippet and the VM test's install) tries it again, at most 10 times 30 s apart, then stops with the reason; the interactive guide keeps one line and says to run it again if apt is busy (decided 2026-12-08, review of #419). Scenario 291 holds the lists lock for 45 s while the line runs, and it must try again and succeed. On Ubuntu the VM leg installs with the apt timers **on**, as on a real first boot. Only after the install are they switched off (test scaffolding), and the test waits until apt-daily and apt-daily-upgrade are not running and nothing holds apt's or dpkg's locks (taken and released with the same fcntl lock apt uses, never matched by process name), printing the jobs and processes if it gives up.
- **New scenarios in the `install` group:** 310 compares the inventory report with `hostnamectl`, `os-release`, `uname`, `getconf`, `/etc/machine-id`, `/proc/meminfo` and `findmnt` (each reported disk's filesystem and size); 311 reads `systemd-analyze security` for the installed units on the VM's own systemd (the service at most 1.9, recovery mode no higher). Both also run on Debian. 312 (Ubuntu) checks AppArmor is on with Ubuntu's profiles loaded, no profile names the agent, the service runs `unconfined` with no denial of an agent process while it reports and scans, and the scan names the library of a listener confined by a test profile (`fvt-confined`). Then a test profile on the scan unit that denies reading other processes (`fvt-hide-maps`, by a drop-in, as a profile that hid maps would) makes the report say `library_scan: "failed"`, `complete: false`, no `libraries` or `loaded_by_listeners`, and the warning "the library scan gave no result: permission denied reading /proc/…", while the listening services are still reported. The kernel's ptrace denial by `fvt-hide-maps` must appear in the same `journalctl -k` query the no-denial check uses, so that check cannot pass because denials go elsewhere. An unconfined scanner can always read a confined process's maps (AppArmor checks a tracee's profile only for a confined tracer), so the denial has to sit on the scanner's side to be exercised. **Awaiting the owner's OK** (#419): UB-A03 speaks of a profile on the listener hiding its maps; this puts it on the scanner instead, because no listener profile can hide maps from the unconfined scanner.

## Test notes

- Unit tests with os-release fixtures from UB-SPIKE: ubuntu 26.04 passes; ubuntu 26.10, ubuntu 24.04, debian 12 and a missing `VERSION_ID` fail.
- `cargo fmt --check`, `clippy -D warnings` and `cargo test` pass.
- The VM leg's log is linked in the PR.

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 5 (an HWE kernel is not refused: preflight checks the system, never the kernel) and 7 (`reboot_required` stays `true` or `null`).
