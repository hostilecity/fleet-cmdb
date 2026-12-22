# UB-SPIKE: Measure Ubuntu's data feeds and record 26.04 packaging fixtures

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

The build environment that wrote ADR 0036 could not reach `storage.googleapis.com` or `security-metadata.canonical.com`. This issue measures what the ADR could only cite, on a machine that can, and commits small fixtures. It writes no application code. Its PR changes the ADR and the later specs wherever the data says otherwise.

## UB-S01: Measurements

Filled in by the UB-SPIKE PR (2026-12-08); methods, fixtures, the VM half (measured on Ubuntu's stock cloud image, 2026-12-22) and what is still open are in [ub-spike-results.md](../../operations/ub-spike-results.md).

| What | Why it matters | Result |
|---|---|---|
| Canonical's `osv-all.tar.xz` (owner decision 8): compressed and decompressed size, layout (directories, one file per record?), record count, JSON bytes, largest record (id and size) | P2-S10's limits: 512 MiB an archive, 2 MiB a record, a million records, 8 GiB of JSON. A refused kernel record hides kernel findings (ADR 0036 section 4). UB-OSV's tar.xz caps | 66.8 MiB compressed, 13.5 GiB decompressed; `osv/{cve,usn,lsn}/`, one file per record named by its id; 78,885 records, 13.5 GiB of JSON; largest `USN-8961-1` 13.1 MiB; 36 records over 2 MiB, 12 of them for 26.04 (largest for 26.04 `USN-9020-1` 10.1 MiB; kernel `USN-8959-1` 7.8 MiB). Full streaming pass, 2026-12-08 |
| Records per ecosystem in it: `Ubuntu:26.04:LTS`, `Ubuntu:Pro:26.04:LTS`, and the share of `UBUNTU-CVE`, `USN` and `LSN` records | Import time; whether Pro data exists yet | `Ubuntu:26.04:LTS` 22,057 (`UBUNTU-CVE` 21,503, `USN` 554); `Ubuntu:Pro:26.04:LTS` 2,487 (`UBUNTU-CVE` 2,322, `USN` 162, `LSN` 3; 697 with a fixed Pro entry and no fixed standard entry). Archive: `UBUNTU-CVE` 88.7%, `USN` 11.3%, `LSN` 0.07% |
| Each Pro fix's pocket: whether a `Ubuntu:Pro:26.04:LTS` entry's purl carries `distro=esm-infra/resolute` or `esm-apps/resolute` (USN-8477-1 does for older releases) | `pro_pocket`, and which Pro service a Pro host needs for the fix (UB-PRO) | Readable: `esm-apps/resolute` on 2,526 entries, `resolute` on the 12 Livepatch entries of `LSN-0121-1`, `LSN-0122-1` and `LSN-0123-1`, which are skipped on import; no `esm-infra/resolute` yet |
| `vex-all.tar.xz`: compressed size, decompressed size, entry count, largest entry | UB-TRIAGE-SOURCE's caps | 81.8 MiB compressed, 31.0 GiB decompressed; 87,673 documents (78,809 CVE, 8,864 USN); largest `CVE-2023-4039` 16.6 MiB |
| A VEX document's shape. **The deciding questions:** Ubuntu's VEX page shows products as binary purls (`pkg:deb/ubuntu/unbound@1.13.1-1ubuntu5.11?arch=amd64`) with no `distro` qualifier. (1) Can the release be read from the document without inferring it from the version string (`ubuntu0.26.04.1`), which would be fragile? (2) Can each binary be mapped back to its source package from the document itself, or only through the OSV record's `ecosystem_specific.binaries`? Also: where `status_notes`, the Pro note and the priority are, and whether `ignored` carries a reason | Whether VEX reduces to (release, source package, CVE) with a status. If either answer needs a fragile inference, decision 2 falls back to OSV alone, and the owner is told | (1) **Yes**: every purl but 4,260 of 245 M has `distro` (`resolute`, `esm-apps/resolute`). (2) **Yes**: each statement lists `arch=source` purls for its source packages; 13,999 statements for 26.04 name single binaries only and are skipped. 322,036 (pocket, source, CVE) rows for 26.04, no duplicates or conflicts. Priority is in `status_notes` on needed and needs-triage only; the Pro note on no `vex/cve/` statement (only on the 162 `esm-apps/resolute` statements of `vex/usn/` documents); `ignored` carries free-text reasons (276 of 298), no code. Option B not needed |
| VEX `LICENSE` file | Attribution on Data sources | Not in the archives; CC BY-SA 4.0 (canonical/ubuntu-security-notices `LICENSE`) |
| Import of the real OSV archive on the current `main` importer with the Ubuntu ecosystems kept (a throwaway branch): time, peak memory | UB-OSV's sizing | `main`'s limits refuse it at 8 GiB after 53 s; with 40 MiB a record and 40 GiB in all, 126.5 s and 513 MiB peak for 24,251 advisories and 141,917 package rows (about 104 MiB of tables); re-import 101.6 s |

## UB-S02: Fixtures

Commit under `server/spec/fixtures/ubuntu/` and `agent/tests/fixtures/ubuntu/`. Trim each to what the specs need, and keep no hostnames or addresses (use `vm-01.example.lan` and 192.0.2.0/24):

- **OSV.** Five to ten records:
  - a USN with a `Ubuntu:26.04:LTS` fix (USN-8477-1, tar, is one);
  - a `UBUNTU-CVE` with no fix;
  - a record with a `Ubuntu:Pro:26.04:LTS` fix and none in the standard ecosystem, if one exists;
  - a kernel CVE record naming `linux`;
  - a withdrawn record;
  - an `LSN`.
- **VEX.** The documents for the same CVEs, covering `needed`, `deferred`, `ignored`, `needs-triage`, `released` and `not-affected`.
- **Packages and kernel.** A 26.04 server VM's `dpkg-query` listing (the agent's format), with every package of sources `linux`, `linux-signed` and `linux-meta`, and `uname -r`.
- **Evidence sources** for UB-AGENT-EVIDENCE:
  - os-release;
  - the Pro client's public status file with Pro detached and attached (from a test machine, never a real token), and the path of its `private/` directory, which the reader must never open;
  - Livepatch state;
  - the snap list, empty and not;
  - apt sources in deb822 and one-line form, with a vendor repository (Docker or PGDG) and a trimmed copy of that repository's index file under `/var/lib/apt/lists/`;
  - needrestart, one fixture per effective mode: stock 26.04 (restart key commented out, `99needrestart` with `-m u`, so `ubuntu_auto`), `$nrconf{restart}='l'` in `conf.d`, `a` in `needrestart.conf` overridden by `l` in `conf.d`, the hook without `-m u` (upstream `i`), and needrestart absent.
- **The existing config facts' sources** on a stock 26.04 server, so UB-AGENT-EVIDENCE can prove the readers that already exist (plan once-over, 2026-12-07): `sshd -T` (stock, with SSH started by `ssh.socket` if 26.04 does that), `/etc/login.defs`, `/etc/pam.d/common-password` and `pwquality.conf`, `/etc/passwd` and `/etc/group`, `apt-config dump` with unattended-upgrades on and off, `systemctl show` and `is-enabled` output for `ssh.service` and `ssh.socket`, `ufw`'s state files and `nft list ruleset` with ufw on, and the permissions of `/etc/sudoers` under `sudo-rs`.
- **Version strings** for UB-PROFILE's dpkg corpus: a few dozen real 26.04 versions with `ubuntu` revisions, `~26.04.1`-style updates, `+esm` or `~esm` ESM builds (from the OSV data), and the signed kernel's, each pair's order as 26.04's `dpkg --compare-versions` gives it.
- **apt output** for UB-TASKS: a captured 26.04 `apt-get upgrade` with a phased package (the "deferred due to phasing" block, which has no `Inst` line), and the simulation's output for the same state.

## UB-S03: Confirmations to record

- The names of the kernel's companion packages (modules, modules-extra) and of every binary built from `linux` on 26.04, for UB-KERNEL's classification.
- Which kernel metapackage op-works' Packer build installs (`linux-generic` or `linux-virtual`), for B2.
- Whether 26.04 starts SSH from a socket unit, for UB-TASKS.
- Whether Ubuntu's VM image writes `/var/run/reboot-required` after a kernel, libc and dbus upgrade. This only informs decided-here 7 of ADR 0036; nothing changes now.
- The Pro client's public status source that needs no network call, and the private paths the reader must never open, for UB-AGENT-EVIDENCE.
- Whether `curl` and `minisign`, which the agent's install commands use, are in main or universe on 26.04, for UB-AGENT-INSTALL and UB-HANDOFF (universe packages get security fixes only through Pro, ADR 0036 section 5) (plan once-over, 2026-12-07).

## Test notes

There is no code. `LANG=C.UTF-8 ruby import.rb check` passes, and the fixtures are referenced by the later specs.

## Open questions

The Pro-attached captures and op-works' own image, listed under "What is still open" in the [results](../../operations/ub-spike-results.md#what-is-still-open), wait for the owner. **Where it runs** is decided ([owner decision 12](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07), 2026-12-07): from the Fleet Security server or a homelab VM, once OPNsense allows `security-metadata.canonical.com` (decision 4). The build environment cannot reach that host.

ADR 0036 defaults this issue informs (decided by the owner 2026-12-07): decided here 1 (whether VEX gives a reason for `ignored`), 4 (the share of `LSN` records), 7 (whether 26.04 writes the reboot flag), and 10 (no gate: the spike starts at once).
