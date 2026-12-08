# UB-AGENT-EVIDENCE: Report the Ubuntu baseline evidence as config facts

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 8 on 2026-12-07; its 11 conservative defaults still await the owner's OK, and a change to one changes this spec in the same PR as the code.

## UB-A04: Facts

These are added to `cmdb/config/fact_manifest.yml` with schemas. The agent reads each read-only, with no new privilege, no network call and no change to the unit's sandbox (exposure stays at most 1.9). A fact the agent cannot read is reported as unreadable with a reason (FR-2.1). On Debian, the Ubuntu-only facts are `not_applicable`.

| Fact | Type | Source (confirmed by UB-SPIKE) |
|---|---|---|
| `pro.attached` | boolean | The Pro client's public status file only, read without a network call. The reader opens only the paths UB-SPIKE names; it never opens anything under the client's `private/` directory (which holds the machine token) |
| `pro.services` | list of strings | The same file: the enabled services' names only (`esm-infra`, `esm-apps`, `livepatch`) |
| `livepatch.state` | string (`absent`, `disabled`, `enabled`, `applied`) | The Livepatch client's local state |
| `snaps.count` | integer | snapd's state on disk; 0 when snapd is absent |
| `apt.sources` | list of strings (`<host> <suite> <components>`) | `/etc/apt/sources.list` and `/etc/apt/sources.list.d/` (one-line and deb822 `.sources`), enabled entries only; at most 64 |
| `needrestart.mode` | string (`a`, `i`, `l`, `ubuntu_auto`, `absent`) | The **effective** mode: the explicit `$nrconf{restart}` from `/etc/needrestart/needrestart.conf`, then `conf.d/*.conf` in needrestart's reading order, the last set winning; otherwise `ubuntu_auto` when `/etc/apt/apt.conf.d/99needrestart` passes `-m u`; otherwise upstream's `i`. A file that cannot be parsed is unreadable, never a guess |
| `apt.vendor_packages` | list of strings (`<name> <arch> <version> <repository>`), at most 512, with a count | Installed packages whose exact version is offered by a repository the baseline allow-lists (the list comes from the manifest's parameters, never a free path from the server), read from that repository's own index files under `/var/lib/apt/lists/`, streamed. Only allow-listed repositories' files are read |
| `kernel.metapackage` | list of strings | The installed flavour metapackages (`linux-generic`, `linux-generic-hwe-26.04`), from the package listing the agent already has |

- **No token, account, contract or machine id** is read or reported from the Pro client. If its status file carries them, the reader extracts only the fields above and drops the rest before anything leaves the parser (threat model U4).
- Hosts and suites in `apt.sources` are the VM's own configuration. They are stored and shown like other config facts, escaped (NFR-1).

## UB-A04a: The existing facts on Ubuntu (plan once-over, 2026-12-07)

The CIS-aligned rules (UB-CIS) read the facts the agent already reports, whose readers were written and tested on Debian 13 (`agent/tests/fixtures/facts/debian13/`). Each is proven on 26.04 here:

- tests over UB-SPIKE's 26.04 fixtures (`agent/tests/fixtures/facts/ubuntu2604/`) for `sshd` (`sshd -T`, also with SSH started by `ssh.socket`), login and password policy (`login.defs`, `common-password`, `pwquality.conf`), users and groups, automatic updates (`apt-config dump`), the firewall (`ufw` on and off), systemd units (`ssh.service` and `ssh.socket`) and file permissions (`/etc/sudoers` under `sudo-rs`), each giving the values a 26.04 host has;
- a `FakeHost::ubuntu2604()` beside `FakeHost::debian13()`;
- the Ubuntu VM leg (UB-AGENT-INSTALL) sends a config report and checks that every manifest fact is read or `not_applicable`; a fact left `unreadable` on 26.04 is listed in the PR with its reason, never hidden.

## UB-A04b: Bounds, display and growth (plan once-over, 2026-12-07)

- **The vendor index reader** opens only the index files of allow-listed repositories, by a name built from the manifest's parameters (host, suite, component, architecture), never a path or glob from the server; it streams each file, stops at a size cap per file (sized from UB-SPIKE, with headroom), skips lines over 64 KiB, and reports `unreadable` with the reason when a cap is reached (threat model U10).
- **The Configuration tab** groups the new facts under an area of their own, "Ubuntu baseline" (`ConfigArea`), instead of "Other", following mockup UB-D01.
- **Growth.** `apt.vendor_packages` changes when a vendor package is upgraded, and each change is a config snapshot (DEC-07). The PR gives the snapshot's size with 512 entries and the expected changes a month for a host with Docker's repository, and `docs/operations/agent-config-facts.md` documents the new facts.

## Test notes

- Agent tests over UB-SPIKE's fixtures for each fact, attached and detached, present and absent, unreadable, and a deb822 file with a disabled entry.
- A test that the Pro reader's output holds no field other than the two above, for a fixture that has a token-like field, **and** a test that it never opens anything under `private/` (a fixture tree where opening it fails the test).
- One needrestart fixture per effective mode (UB-SPIKE).
- Manifest specs on the server.

## Open questions

- **Which vendor repositories are on the allow-list?** [Owner decision 7](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07) names Docker's and PostgreSQL's PGDG "for example". The manifest's parameters need the exact list, each repository's host and suite, before `apt.vendor_packages` can be finished. The same answer fills UB-DEVIATIONS' baseline file.

Pending ADR 0036 defaults this issue builds on (not blocking): decided here 3 (Livepatch is reported, never credited) and 5 (`kernel.metapackage` is what `kernel_track_hwe` reads).
