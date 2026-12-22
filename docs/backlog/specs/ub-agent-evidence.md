# UB-AGENT-EVIDENCE: Report the Ubuntu baseline evidence, and package sources on both distributions

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-A04: Facts

These are added to `server/config/fact_manifest.yml` with schemas. The agent reads each read-only, with no new privilege, no network call and no change to the unit's sandbox (exposure stays at most 1.9). A fact the agent cannot read is reported as unreadable with a reason (FR-2.1). **`apt.sources` and `apt.vendor_packages` are reported on Debian hosts too** ([owner decision 10](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07), 2026-12-07: vendor-repository caveats fire on both distributions, "for example when Docker is present or installed from a vendor repository"). On Debian, the other facts (Pro, Livepatch, snaps, needrestart's mode, the kernel metapackage) are `not_applicable`; snap caveats stay Ubuntu-only.

| Fact | Type | Source (confirmed by UB-SPIKE) |
|---|---|---|
| `pro.attached` | boolean | The Pro client's public status file only, read without a network call. The reader opens only the paths UB-SPIKE names; it never opens anything under the client's `private/` directory (which holds the machine token) |
| `pro.services` | list of strings | The same file: the enabled services' names only (`esm-infra`, `esm-apps`, `livepatch`) |
| `pro.contract_expires` | date (UTC), or `not_present` | The same public status file, **if it carries the contract's expiry date** (owner, 2026-12-08, on #418): the date only. Never anything under `private/`. A file without the field reports `not_present`; a field that cannot be parsed is unreadable with the reason. The detached file has a top-level `expires`, null (UB-SPIKE's VM half, 2026-12-22); whether it holds the date when attached and after expiry waits for the owner's Pro captures (#379) |
| `livepatch.state` | string (`absent`, `disabled`, `enabled`, `applied`) | The Livepatch client's local state |
| `snaps.count` | integer | snapd's state on disk; 0 when snapd is absent |
| `apt.sources` | list of strings (`<host> <suite> <components>`) | `/etc/apt/sources.list` and `/etc/apt/sources.list.d/` (one-line and deb822 `.sources`), enabled entries only; at most 64 |
| `needrestart.mode` | string (`a`, `i`, `l`, `ubuntu_auto`, `absent`) | The **effective** mode: the explicit `$nrconf{restart}` from `/etc/needrestart/needrestart.conf`, then `conf.d/*.conf` in needrestart's reading order, the last set winning; otherwise `ubuntu_auto` when `/etc/apt/apt.conf.d/99needrestart` passes `-m u`; otherwise upstream's `i`. A file that cannot be parsed is unreadable, never a guess |
| `apt.vendor_packages` | list of strings (`<name> <arch> <version> <repository>`), at most 512, with a count | Installed packages whose exact version is offered by a repository the host's distribution's baseline file allow-lists: Docker (`download.docker.com`) and PostgreSQL's PGDG (`apt.postgresql.org`), and nothing else (owner, 2026-12-07) (Debian's in `debian-13.yml`, Ubuntu's in `ubuntu-26.04.yml`, UB-DEVIATIONS; Docker and PGDG publish separate repositories per distribution). The lists come from the manifest's parameters, keyed by distribution, never a free path from the server, read from that repository's own index files under `/var/lib/apt/lists/`, streamed. Only allow-listed repositories' files are read |
| `kernel.metapackage` | list of strings | The installed flavour metapackages (`linux-generic`, `linux-generic-hwe-26.04`), from the package listing the agent already has |

- **Pro is allowed on op-works VMs since 2026-12-08, ESM only** (ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08)): op-works attaches it at provision time, and the token never enters the image or Fleet Security (U4). The facts and the reader do not change: `pro.services` is what UB-DEVIATIONS reads for `pro_services_incomplete` (both `esm-infra` and `esm-apps` expected), and `livepatch.state` stays the evidence for `livepatch_active`, still a deviation.
- **No token, account, contract id or machine id** is read or reported from the Pro client: of the contract, only its expiry date (owner, 2026-12-08). If its status file carries the others, the reader extracts only the fields above and drops the rest before anything leaves the parser (threat model U4).
- Hosts and suites in `apt.sources` are the VM's own configuration. They are stored and shown like other config facts, escaped (NFR-1).

### As built

- **`not_applicable` is not a state on the wire.** The agent reports a fact for another distribution as `unsupported` ("not applicable to this host's operating system"), reading nothing for it, and the dashboard shows it as "Not applicable". A new state would have made an older server refuse the whole report. The manifest says which distributions a fact is for (`applies_to`), so an older agent's `unsupported` on a Debian host reads the same.
- **The allow-list** is `apt.vendor_repositories` in `server/config/baselines/debian-13.yml` and `ubuntu-26.04.yml`, which this issue adds with only that; UB-DEVIATIONS adds the rest. The manifest publishes it with `apt.vendor_packages` (`repositories`, by `os-release` ID).
- **`apt.sources`**: a source not fetched over HTTP(S) or FTP is named by its method (`file:`, `mirror+file:`), and a port stays with its host. Credentials in a URI are dropped.
- **`apt.vendor_packages`** is unreadable, not empty, when an allowed repository is enabled but was never fetched, or its index is compressed.
- **`livepatch.state`**: `applied` comes from the kernel's own list (`/sys/kernel/livepatch`), the rest from the client's unit. A running client counts as `enabled` whether or not it has a token, which is the cautious reading.
- **`snaps.count`** counts the snap files' names: snapd's `state.json` holds credentials.
- **`needrestart.mode`**: only plain assignments are understood; anything else about the setting is unreadable.
- **`kernel.metapackage`**: `linux-image-<flavour>` is named only where `linux-<flavour>` is not installed.
- **Read from the stock image** (UB-SPIKE): `status.json` exists before anybody runs `pro`.
- **Not proven yet:** every attached Pro state. The tests build them from the captured detached file; the owner's captures (#379) replace them.

## UB-A04a: The existing facts on the Ubuntu VM leg

Proving the existing fact readers over 26.04 fixtures is [UB-FACTS](ub-facts.md) (split out by the review of #394, so UB-CIS can depend on it alone). This issue adds the live check: the Ubuntu VM leg (UB-AGENT-INSTALL) sends a config report and checks that every manifest fact, the new ones included, is read or `not_applicable`; a fact left `unreadable` on 26.04 is listed in the PR with its reason, never hidden. Built as scenario 313 of `agent/scripts/vm-test.sh`, on both systems: the VM reboots and nobody logs in until the report is in; then, on Ubuntu, with `ssh.service` stopped and `ssh.socket` waiting, where `sshd -T` cannot answer. The scenario pins the facts that are not read: `login_defs.umask` and the eight `pwquality.*`, which neither stock image states.

## UB-A04c: Package sources on Debian (owner decision 10, 2026-12-07)

- The same readers run on Debian 13: `apt.sources` reads trixie's deb822 `debian.sources` and any one-line or deb822 files, and `apt.vendor_packages` reads only the index files of the repositories Debian's allow-list names.
- **Fixtures:** this issue commits Debian 13 ones beside the existing ones in `agent/tests/fixtures/facts/debian13/`: the stock `debian.sources`, a Docker repository for Debian in deb822 form, a disabled entry, and a trimmed copy of that repository's index file. No real hostnames: `deb.example.lan`, `vendor.example.lan`.
- **Both VM legs** (Debian's and Ubuntu's, `agent-vm.yml`) serve a small local "vendor" repository from the runner, allow-listed through the test server's manifest parameters, install one package from it, and check that the config report lists the repository in `apt.sources` and the package in `apt.vendor_packages`, and that a second local repository not on the list appears in `apt.sources` only.
- The facts' `applies_to` in the manifest names both distributions for these two facts, and Ubuntu only for the rest.

## UB-A04b: Bounds, display and growth (plan once-over, 2026-12-07)

- **The vendor index reader** opens only the index files of allow-listed repositories, by a name built from the manifest's parameters (host, suite, component, architecture), never a path or glob from the server; it streams each file, stops at a size cap per file (sized from UB-SPIKE, with headroom), skips lines over 64 KiB, and reports `unreadable` with the reason when a cap is reached (threat model U10). The cap is 64 MiB: PGDG's index was 1.3 MB compressed and Docker's 37 KB on 2026-12-22, and no index of Ubuntu's own archive but universe's is over 8 MB uncompressed.
- **What an index can make the agent hold** (review of #497). An index is read as a stream, at most 64 MiB, and nothing held grows with it: one line of at most 64 KiB, the three fields of the paragraph being read (at most 1 KiB each), and of the packages it offers only those this host has installed. Scenario 313 reads one of just under 64 MiB with over a million packages under the unit's `MemoryMax=128M`.
- **A source's credentials** (review of #497). A URI can hold a password with any character in it (`s3://KEY:[abc/DEF]@host/`), so a host is reported only when the whole URI has one reading: `user:password@` in RFC 3986's characters, no `@` after the first `/`, plain or encoded, and a host that is a host name or an address, with a port in digits. Suites and components have only the characters archives use. Any other source makes `apt.sources` unreadable, with the file and line and nothing of what it says; for the two forms apt itself reads (an `@` in a comment after a source, several URIs with an `@` in one stanza) the reason says what to change. Methods that name no server, or whose URIs are not taken apart (`file`, `cdrom`, `s3`, `gs`, `ar+https`, `ssh`), are named by the method alone, and an unknown method is unreadable, since it could be part of a password. The server checks the same (`AptPlaces`): a fact with an entry it cannot accept is stored as unreadable, without the value.
- **Facts for other systems are hidden by default** (owner, 2026-12-08, on #418, question 2; it amends P2-D02's default fact view). A fact the manifest applies only to other distributions than the host's (on a Debian host, the six "Ubuntu baseline" facts, `not_applicable`) is left out of the default view, as #412 leaves out rules for other systems, with "N facts for other systems are not listed here: they do not apply to this host's operating system. Show the N facts for other systems" (`?other_facts=1`) and "Hide the facts for other systems". Unreadable, unsupported and missing facts are never hidden. Approved mockup `app-config.html#debian_excerpt`.
- **The Configuration tab** groups the new facts under an area of their own instead of "Other" (`ConfigArea`): "Package sources" for `apt.*` on both distributions, and "Ubuntu baseline" for the rest, following the approved mockups (UB-MOCKUP).
- **Growth.** `apt.vendor_packages` changes when a vendor package is upgraded, and each change is a config snapshot (DEC-07). The PR gives the snapshot's size with 512 entries and the expected changes a month for a host with Docker's repository, and `docs/operations/agent-config-facts.md` documents the new facts.

## Test notes

- Agent tests over UB-SPIKE's fixtures for each fact, attached and detached, present and absent, unreadable, and a deb822 file with a disabled entry. For `pro.services`: both ESM services, one of them, and none (Amendment 1).
- `pro.contract_expires`: a fixture with the date, one without the field (`not_present`), and one with a malformed date (unreadable).
- A test that the Pro reader's output holds no field other than the three Pro fields above, for a fixture that has a token-like field, **and** a test that it never opens anything under `private/` (a fixture tree where opening it fails the test).
- One needrestart fixture per effective mode (UB-SPIKE).
- Manifest specs on the server.

## Open questions

None open. Expired contracts were decided by the owner on 2026-12-08 (on #418): `pro.contract_expires` above, confirmed by UB-SPIKE's VM capture (#407).

Otherwise none. The allow-list is decided (owner, 2026-12-07, second round on #394): Docker (`download.docker.com`) and PostgreSQL PGDG (`apt.postgresql.org`) only, on both distributions.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 3 (Livepatch is reported, never credited) and 5 (`kernel.metapackage` is what `kernel_track_hwe` reads).
