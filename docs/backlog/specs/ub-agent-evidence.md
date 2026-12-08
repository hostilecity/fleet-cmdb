# UB-AGENT-EVIDENCE: Report the Ubuntu baseline evidence, and package sources on both distributions

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 12 and approved its 11 defaults and the plan once-over's 4 on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-A04: Facts

These are added to `cmdb/config/fact_manifest.yml` with schemas. The agent reads each read-only, with no new privilege, no network call and no change to the unit's sandbox (exposure stays at most 1.9). A fact the agent cannot read is reported as unreadable with a reason (FR-2.1). **`apt.sources` and `apt.vendor_packages` are reported on Debian hosts too** ([owner decision 10](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07), 2026-12-07: vendor-repository caveats fire on both distributions, "for example when Docker is present or installed from a vendor repository"). On Debian, the other facts (Pro, Livepatch, snaps, needrestart's mode, the kernel metapackage) are `not_applicable`; snap caveats stay Ubuntu-only.

| Fact | Type | Source (confirmed by UB-SPIKE) |
|---|---|---|
| `pro.attached` | boolean | The Pro client's public status file only, read without a network call. The reader opens only the paths UB-SPIKE names; it never opens anything under the client's `private/` directory (which holds the machine token) |
| `pro.services` | list of strings | The same file: the enabled services' names only (`esm-infra`, `esm-apps`, `livepatch`) |
| `livepatch.state` | string (`absent`, `disabled`, `enabled`, `applied`) | The Livepatch client's local state |
| `snaps.count` | integer | snapd's state on disk; 0 when snapd is absent |
| `apt.sources` | list of strings (`<host> <suite> <components>`) | `/etc/apt/sources.list` and `/etc/apt/sources.list.d/` (one-line and deb822 `.sources`), enabled entries only; at most 64 |
| `needrestart.mode` | string (`a`, `i`, `l`, `ubuntu_auto`, `absent`) | The **effective** mode: the explicit `$nrconf{restart}` from `/etc/needrestart/needrestart.conf`, then `conf.d/*.conf` in needrestart's reading order, the last set winning; otherwise `ubuntu_auto` when `/etc/apt/apt.conf.d/99needrestart` passes `-m u`; otherwise upstream's `i`. A file that cannot be parsed is unreadable, never a guess |
| `apt.vendor_packages` | list of strings (`<name> <arch> <version> <repository>`), at most 512, with a count | Installed packages whose exact version is offered by a repository the host's distribution's baseline file allow-lists (Debian's in `debian-13.yml`, Ubuntu's in `ubuntu-26.04.yml`, UB-DEVIATIONS; Docker and PGDG publish separate repositories per distribution). The lists come from the manifest's parameters, keyed by distribution, never a free path from the server, read from that repository's own index files under `/var/lib/apt/lists/`, streamed. Only allow-listed repositories' files are read |
| `kernel.metapackage` | list of strings | The installed flavour metapackages (`linux-generic`, `linux-generic-hwe-26.04`), from the package listing the agent already has |

- **No token, account, contract or machine id** is read or reported from the Pro client. If its status file carries them, the reader extracts only the fields above and drops the rest before anything leaves the parser (threat model U4).
- Hosts and suites in `apt.sources` are the VM's own configuration. They are stored and shown like other config facts, escaped (NFR-1).

## UB-A04a: The existing facts on Ubuntu (plan once-over, 2026-12-07)

The CIS-aligned rules (UB-CIS) read the facts the agent already reports, whose readers were written and tested on Debian 13 (`agent/tests/fixtures/facts/debian13/`). Each is proven on 26.04 here:

- tests over UB-SPIKE's 26.04 fixtures (`agent/tests/fixtures/facts/ubuntu2604/`) for `sshd` (`sshd -T`, also with SSH started by `ssh.socket`), login and password policy (`login.defs`, `common-password`, `pwquality.conf`), users and groups, automatic updates (`apt-config dump`), the firewall (`ufw` on and off), systemd units (`ssh.service` and `ssh.socket`) and file permissions (`/etc/sudoers` under `sudo-rs`), each giving the values a 26.04 host has;
- a `FakeHost::ubuntu2604()` beside `FakeHost::debian13()`;
- the Ubuntu VM leg (UB-AGENT-INSTALL) sends a config report and checks that every manifest fact is read or `not_applicable`; a fact left `unreadable` on 26.04 is listed in the PR with its reason, never hidden.

## UB-A04c: Package sources on Debian (owner decision 10, 2026-12-07)

- The same readers run on Debian 13: `apt.sources` reads trixie's deb822 `debian.sources` and any one-line or deb822 files, and `apt.vendor_packages` reads only the index files of the repositories Debian's allow-list names.
- **Fixtures:** this issue commits Debian 13 ones beside the existing ones in `agent/tests/fixtures/facts/debian13/`: the stock `debian.sources`, a Docker repository for Debian in deb822 form, a disabled entry, and a trimmed copy of that repository's index file. No real hostnames: `deb.example.lan`, `vendor.example.lan`.
- **Both VM legs** (Debian's and Ubuntu's, `agent-vm.yml`) serve a small local "vendor" repository from the runner, allow-listed through the test server's manifest parameters, install one package from it, and check that the config report lists the repository in `apt.sources` and the package in `apt.vendor_packages`, and that a second local repository not on the list appears in `apt.sources` only.
- The facts' `applies_to` in the manifest names both distributions for these two facts, and Ubuntu only for the rest.

## UB-A04b: Bounds, display and growth (plan once-over, 2026-12-07)

- **The vendor index reader** opens only the index files of allow-listed repositories, by a name built from the manifest's parameters (host, suite, component, architecture), never a path or glob from the server; it streams each file, stops at a size cap per file (sized from UB-SPIKE, with headroom), skips lines over 64 KiB, and reports `unreadable` with the reason when a cap is reached (threat model U10).
- **The Configuration tab** groups the new facts under an area of their own instead of "Other" (`ConfigArea`): "Package sources" for `apt.*` on both distributions, and "Ubuntu baseline" for the rest, following mockup UB-D01.
- **Growth.** `apt.vendor_packages` changes when a vendor package is upgraded, and each change is a config snapshot (DEC-07). The PR gives the snapshot's size with 512 entries and the expected changes a month for a host with Docker's repository, and `docs/operations/agent-config-facts.md` documents the new facts.

## Test notes

- Agent tests over UB-SPIKE's fixtures for each fact, attached and detached, present and absent, unreadable, and a deb822 file with a disabled entry.
- A test that the Pro reader's output holds no field other than the two above, for a fixture that has a token-like field, **and** a test that it never opens anything under `private/` (a fixture tree where opening it fails the test).
- One needrestart fixture per effective mode (UB-SPIKE).
- Manifest specs on the server.

## Open questions

- **Which vendor repositories are on the allow-list, for Debian and for Ubuntu?** [Owner decisions 7 and 10](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07) name Docker's and PostgreSQL's PGDG "for example". The manifest's parameters need each distribution's exact list, each repository's host and suite, before `apt.vendor_packages` can be finished. The same answer fills UB-DEVIATIONS' two baseline files.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 3 (Livepatch is reported, never credited) and 5 (`kernel.metapackage` is what `kernel_track_hwe` reads).
