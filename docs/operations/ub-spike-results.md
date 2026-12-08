# UB-SPIKE results: Ubuntu 26.04 LTS feeds and fixtures (2026-12-08)

Results for [UB-SPIKE](../backlog/specs/ub-spike.md) (#379, [ADR 0036](../decisions/0036-ubuntu-2604-lts.md)).

**How it was gathered.** The owner ran `script/ub-spike/collect.sh` (default run, without `--with-test-packages`) on 2026-12-08, in an `ubuntu:26.04` Docker container on a Debian 13 VM. Both of Canonical's archives were downloaded from `security-metadata.canonical.com` (HTTP 200, no redirects, `Last-Modified: Tue, 08 Dec 2026 06:58:36 GMT` on both). The build environment then made full streaming passes over the two archives (Python's `tarfile` reading from `xz -dc`, nothing unpacked to disk), and the import timing below. The SHA-256 of each archive matched the collector's.

**What a container can and cannot show.** The container's kernel is the Debian host's, and it has no systemd. Every item below is marked:

- **measured**: valid as is;
- **container only**: measured, but on a minimal container image, so confirm it on a server VM;
- **needs a VM**: not measured.

## Licence (measured)

Canonical's OSV and VEX data are **CC BY-SA 4.0**. That is the `LICENSE` file of [canonical/ubuntu-security-notices](https://github.com/canonical/ubuntu-security-notices). Canonical's [OSV](https://documentation.ubuntu.com/security/security-updates/osv/) and [VEX](https://documentation.ubuntu.com/security/security-updates/vex/) pages name that repository and the `security-metadata.canonical.com` tarballs as the two ways to get the same data, every VEX document's `@id` points into it, and [osv.dev's source list](https://google.github.io/osv.dev/data) gives the same licence. Neither tarball has a `LICENSE` file inside, and Canonical's pages give no other terms. So the fixtures in `cmdb/spec/fixtures/ubuntu/osv/` and `vex/` are Canonical's records, trimmed, with the attribution, licence and changes in [their README](../../cmdb/spec/fixtures/ubuntu/README.md) (owner item 1 in the PR). Data sources' attribution (UB-OSV, UB-TRIAGE-SOURCE): "Ubuntu Security Notices data © Canonical Ltd., CC BY-SA 4.0".

## UB-S01: Measurements

| What | Result | Status, method |
|---|---|---|
| `osv-all.tar.xz` | 66.8 MiB (70,023,440 B) compressed, 13.5 GiB (14,444,509,775 B) decompressed. Layout `osv/{cve,usn,lsn}/…/<id>.json`: 78,885 JSON records, one file per record named after its id, 29 directories, nothing else. All JSON parses. 36 records are over 2 MiB, 10 over 4 MiB and 5 over 8 MiB. The largest is `USN-8961-1` at 13.1 MiB (22.04 and Pro 20.04 kernels). Newest `modified` 2026-12-07T06:47:37Z | measured, full pass |
| Records naming 26.04 | 24,251 records (6.4 GiB of the 13.5 GiB) name `Ubuntu:26.04:LTS` or `Ubuntu:Pro:26.04:LTS`. **12 of them are over 2 MiB**: `USN-9020-1` 10.1 MiB, `USN-8959-1` 7.8 MiB (kernel), `USN-8887-1` 3.5 MiB (kernel), six `UBUNTU-CVE-2026-…` kernel CVEs at 2.9 to 3.0 MiB, `USN-9021-1` 2.4 MiB, `UBUNTU-CVE-2026-95619` 2.3 MiB, and `USN-8726-1` 2.2 MiB (kernel). The 26.04 entries of `USN-8959-1` alone are 2.8 MiB of JSON, so trimming a record to 26.04 does not bring it under 2 MiB | measured |
| Per ecosystem | `Ubuntu:26.04:LTS`: 22,057 records (`UBUNTU-CVE` 21,503, `USN` 554), 139,379 affected entries, 83,645 with a fix. `Ubuntu:Pro:26.04:LTS`: 2,487 records (`UBUNTU-CVE` 2,322, `USN` 162, `LSN` 3), 2,538 entries, 753 with a fix, 729 records with a Pro-only fix. Whole archive: `UBUNTU-CVE` 69,935 (88.7%), `USN` 8,893 (11.3%), `LSN` 57 (0.07%). 189 of the 26.04 records are withdrawn. Six withdrawn records use `Ubuntu:26.04` without `:LTS`; none is live | measured |
| Ecosystem names | `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS`, exactly as ADR 0036's profile table has them | measured |
| Pro pockets | **Readable from the purl's `distro` qualifier.** Under `Ubuntu:Pro:26.04:LTS`: `esm-apps/resolute` on 2,526 entries, and `resolute` on 12 (the three LSN records' Livepatch entries, `availability` "Livepatch subscription required"). No `esm-infra/resolute` yet, since main is still in standard support. `availability` is "Available with Ubuntu Pro" on 741 entries and absent on the unfixed ones | measured |
| Record shape | Ranges are `ECOSYSTEM` only, and `introduced` is always `"0"` (141,917 of 141,917). `ecosystem_specific.binaries` is a list of `{binary_name, binary_version}`, and `ecosystem_specific.priority_reason` is free text. Ubuntu's priority is a record-level `severity` entry of type `Ubuntu` (on 23,535 CVE records; USN records carry none), beside `CVSS_V3` (20,386) and `CVSS_V4` (9,923). ESM fixes end in `~esm` (555) or `+esm` (186). Kernel CVEs name every kernel source of the release: 17 under `Ubuntu:26.04:LTS` (`linux`, `linux-aws`, `linux-azure`, `linux-azure-fde`, `linux-gcp`, `linux-gke`, `linux-ibm`, `linux-nvidia`, `linux-nvidia-bos`, `linux-oem-7.0`, `linux-oracle`, `linux-raspi`, `linux-realtime`, `linux-riscv`, `linux-vmware`, …), about 8,600 records each. **LSN entries name kernel sources** (`linux`, `linux-aws`, `linux-azure`, `linux-gcp`) with a `fixed` version plus `module_name_regex` and `module_version`, so imported as ordinary records they would look like Pro kernel fixes. Skipping them (decided here 4) is needed | measured |
| `vex-all.tar.xz` | 81.8 MiB (85,761,888 B) compressed, 31.0 GiB (33,264,380,545 B) decompressed. Layout `vex/{cve,usn}/…`: 87,673 OpenVEX documents (78,809 CVE, 8,864 USN), all parse. The largest is `vex/cve/2023/CVE-2023-4039.json` at 16.6 MiB, and seven 2026 kernel CVEs are 8.8 to 9.2 MiB each. 247,726 statements and 245,248,557 product purls | measured, full pass |
| VEX share for 26.04 | 11,214,514 purls (4.6%) carry `distro=resolute` (11,018,322) or `distro=esm-apps/resolute` (196,192). (The collector's count, 4.69 M, stopped at 2,000 products per list. The "244k" in `summary.md` counts versions containing "26.04", which most 26.04 versions do not.) 46,058 documents name 26.04, and they are **27.9 GiB of the 31.0 GiB**, so skipping documents by a byte search saves little: filtering has to happen per product, after parsing | measured |
| **Deciding question 1: the release** | **Yes, without inference.** Each purl has a `distro` qualifier (`resolute`, `esm-apps/resolute`, `noble`, `esm-infra/focal`, …). Only 4,260 of 245 M lack one, none of them 26.04's. The version string is never needed | measured |
| **Deciding question 2: binary to source** | **Yes, from the document itself.** Every statement lists `arch=source` purls naming the source packages it covers (`pkg:deb/ubuntu/klibc@2.0.14-1ubuntu2?arch=source&distro=resolute`), beside the binaries. So VEX reduces to (pocket, source package, CVE) from the source purls alone, with no binary mapping and no OSV `binaries` lookup. One kind of statement has no source purl: 13,999 26.04 statements say "This binary package … has been determined to not be affected" for single binaries (for example `linux-libc-dev` for a kernel CVE). They cannot be keyed by source, so they are skipped and counted, which is the cautious choice. **Option B is not needed.** From the CVE documents for 26.04: 322,036 (pocket, source, CVE) rows (318,685 `resolute`, 3,351 `esm-apps/resolute`), with no duplicate, no conflict, and no (source, CVE) in both pockets | measured |
| Ubuntu statuses for 26.04 (rows, both pockets) | not-affected 179,345 · released 84,518 · needed 25,125 · being worked on 17,791 · **needs-triage 12,817** · ignored 945 · DNE 860 · deferred 635. **`needs-triage` does occur for 26.04**: VEX writes it as `under_investigation` with no note other than the priority. The collector looked for the literal word, which VEX never writes. `esm-apps/resolute` rows: needs-triage 1,445, not-affected 997, released 574, needed 276, deferred 50, ignored 9 | measured |
| How each status reads | `not_affected` + `component_not_present` ("does not exist in the archive") is DNE. `not_affected` + `vulnerable_code_not_present` is not-affected. `fixed` is released, with the source purl at the fixed version. `affected` + "needs fixing" is needed. `affected` + "needs fixing, and it is being actively worked on" is pending (Canonical's mapping table does not list it). `affected` + "the problem is understood, but the Ubuntu Security Team decided to not fix it" is ignored. `under_investigation` + "currently deferred" is deferred. `under_investigation` with no other note is needs-triage. Canonical's documented notes ("Vulnerability assessment is pending", "A fix has been published") do **not** appear in the data, so the mapping must follow the data and the fixtures | measured |
| Priority, Pro note, ignored reason | **Priority** is a sentence in `status_notes` ("Ubuntu Security Team classified this CVE as of Medium priority."), present only on needed and needs-triage statements (14,056 for 26.04: medium 12,074, low 1,442, high 399, negligible 110, critical 31). For other statuses it comes from the OSV record's `Ubuntu` severity. **The Pro note** ("Available with Ubuntu Pro") is in `status_notes` on only 162 of the 3,440 `esm-apps/resolute` statements, so the reliable Pro signal is the purl's pocket. **Ignored reasons:** 276 of the 298 26.04 ignored statements carry free text after "CVE Notes / justification:" in `action_statement` (for example "some binary drivers are no longer support by NVidia"). There is no reason code | measured |
| VEX USN documents | 713 26.04 statements, all `fixed`, named after the USN. They repeat what the CVE documents say per CVE | measured |
| VEX `LICENSE` | Not in the archive; CC BY-SA 4.0 (above) | measured |
| Import of the real OSV archive on `main`'s importer | Below: refused at 8 GiB after 53 s; with the limits raised, 127 s and 513 MiB | measured, throwaway branch |

### Import timing on `main`'s importer

**Setup.** A throwaway local branch from `main` at `1e10da35`. `Ecosystems` keeps `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS`, and the archive is streamed through `xz -dc` into `Advisories::Import`, `main`'s importer, unchanged, with a pipe reader that applies `Advisories::Reader`'s limits as its zip reader does: `main`'s reader cannot open `tar.xz`. `FULL=1`, `RAILS_ENV=test`, on a private PostgreSQL 16 (fsync on, `max_locks_per_transaction` 256) on the same 2-CPU, 7 GiB machine, with Ruby 3.3.6. Peak memory is the Rails process's high-water mark, which includes about 115 MiB of boot. No archive byte was written to disk. The branch, database and instance were deleted afterwards.

| Run | Limits (record, JSON in all) | Result | Time | Peak memory |
|---|---|---|---|---|
| A | `main`'s: 2 MiB, 8 GiB | **Refused**: "holds more than 8 GiB of JSON" after 42,785 of 78,885 entries; nothing stored | 53.0 s | 481 MiB |
| B | 2 MiB, 40 GiB | Succeeded with **36 records refused as oversized**, 12 of them naming 26.04, which are then missing. Any malformed record skips the absent sweep, so withdrawn advisories would never be swept while one stays oversized | 90.0 s | 488 MiB |
| C | 40 MiB, 40 GiB (first import) | Succeeded: 24,251 advisories, 141,917 package rows (139,379 `Ubuntu:26.04:LTS`, 2,538 Pro), 189 withdrawn, 54,634 records of other releases skipped, 266 references refused | **126.5 s** | **513 MiB** |
| D | as C, imported again | 24,251 unchanged, nothing written | 101.6 s | 575 MiB |
| E | as C, skipping records without either ecosystem's name before parsing | as C | 84.7 s | 545 MiB |

- **Disk:** `advisories` 35.2 MiB and `advisory_packages` 68.9 MiB (tables, indexes and TOAST), so about 104 MiB, plus WAL within `max_wal_size`.
- **Decompression alone** takes 13.2 s for the 13.5 GiB.
- **A first import leaves the planner without statistics.** The first runs, made before autovacuum had analysed the tables, took 326 s, and a re-import spent more than 4 minutes in the full import's first count (`current_by_ecosystem`) until it was cancelled. With the tables analysed, the numbers above hold. UB-OSV should time a first import into a database that already holds Debian's data.
- **VEX, for UB-TRIAGE-SOURCE:** Ruby's `JSON.parse` over all 87,673 documents, streamed the same way, took 80.2 s with 104 MiB peak, without storing anything.

## UB-S02: Fixtures

| Fixture | Contents | Status |
|---|---|---|
| `cmdb/spec/fixtures/ubuntu/osv/` | `USN-8477-1` (tar, a `Ubuntu:26.04:LTS` fix); `UBUNTU-CVE-2016-9843` (fixed in klibc, unfixed in zsync); `UBUNTU-CVE-2011-2896` (no fix); `USN-9386-1` (node-postcss: a Pro fix in `esm-apps/resolute` and none in the standard ecosystem); `UBUNTU-CVE-2015-7837` (kernel, every 26.04 kernel source, trimmed); `UBUNTU-CVE-2022-50999` (withdrawn); `LSN-0122-1` (Livepatch, trimmed); `UBUNTU-CVE-2014-1686` (priority negligible) | measured |
| `cmdb/spec/fixtures/ubuntu/vex/` | The CVE documents for those records (`CVE-2016-9843`, `-2011-2896`, `-2015-7837`, `-2014-1686`, `-2022-50999`, `-2026-5704` for USN-8477-1, `-2023-44270` for USN-9386-1), the two USN documents, and one per status for 26.04: needed (`CVE-2011-3727`), deferred (`CVE-2011-3699`), needs-triage (`CVE-2014-125087`), DNE (`CVE-2014-4722`), ignored with a reason (`CVE-2015-1283`), binary-only not-affected (`CVE-2015-1350`), and being worked on (`CVE-2026-90174`). Trimmed to 26.04 plus `noble`, and to `source` and `amd64` | measured |
| `cmdb/spec/fixtures/ubuntu/kernel/archive-binaries.tsv` | All 884 amd64 binaries of `linux`, `linux-signed` and `linux-meta` in 26.04's `resolute`, `-updates` and `-security` indexes | measured (archive indexes) |
| `cmdb/spec/fixtures/ubuntu/dpkg/compare-versions.tsv` | 95 pairs ordered by 26.04's dpkg 1.23.7ubuntu1: `ubuntu` revisions, `ubuntu0.26.04.N`, `~26.04.1`, epochs, and 15 `~esm` and `+esm` pairs (standard fix against ESM fix). The signed kernel's versions are in the kernel listing, not ordered here | measured |
| `agent/tests/fixtures/ubuntu/` | `os-release`, a `dpkg-query` listing, the stock apt sources (deb822 and one-line), `login.defs`, `common-password` ([README](../../agent/tests/fixtures/ubuntu/README.md)) | container only |

## UB-S03: Confirmations

| Confirmation | Result | Status |
|---|---|---|
| Binaries built from `linux`, `linux-signed`, `linux-meta` | Signed images `linux-image-<abi>-generic` **and `linux-image-uc-<abi>-generic`** come from `linux-signed`, at the kernel's own version (`7.0.0-48.48` from both: version rule `binary` holds). From `linux`: `linux-image-unsigned-<abi>-generic`, `linux-modules-<abi>-generic`, `linux-lib-rust-<abi>-generic`, `linux-headers-<abi>[-generic]`, `linux-tools-<abi>[-generic]`, `linux-cloud-tools-<abi>[-generic]`, `linux-buildinfo-<abi>-generic`, `linux-tools-common`, `linux-tools-host`, `linux-cloud-tools-common`, `linux-libc-dev`, `linux-doc`, `linux-source-7.0.0`, `linux-perf`, `linux-bpf-dev`, and `bpftool`, whose version `7.7.0+7.0.0-48.48` is not the source's. **There is no `linux-modules-extra-*`** for 26.04 amd64 in any component. `linux-meta` holds the `generic`, `virtual`, `lowlatency`, `oem-24.04*`, `-hwe-24.04`, `-hwe-26.04` and `-edge` metapackages. 14 kernel ABIs are in the archive (7.0.0-14 to 7.0.0-48) | measured |
| Kernel metapackage op-works installs | Not gathered: it is in op-works' Packer build | needs op-works |
| Companions of the running kernel; installed kernel listing; `uname -r` | The container ran the Debian host's kernel, so it has no installed kernel package | needs a VM |
| SSH from a socket unit | No systemd and no openssh in the image | needs a VM |
| `/run/reboot-required` after kernel, libc and dbus upgrades | Static check only: the `libc6` and `libpam0g` maintainer scripts name `reboot-required`, there is no update-notifier hook, and the flag is absent | container only (static); behaviour needs a VM |
| Pro client's public status and private paths | `ubuntu-pro-client` is **not installed** on the minimal image: no `/var/lib/ubuntu-advantage/status.json` and no `private/` directory | container only; the server image needs a VM |
| `curl` and `minisign` | `curl` in **main** (8.18.0-1ubuntu2.8). `minisign` only in **universe** (0.12-1build1) | measured (archive indexes) |
| needrestart, Livepatch, snapd, unattended-upgrades, sudo-rs, ufw, sshd | None installed on the minimal image (needrestart's effective mode `absent`) | container only; the server image's modes need a VM |
| apt sources | The stock image enables `resolute-backports` and `multiverse` (deb822 `ubuntu.sources`; the one-line `sources.list` holds only comments). Under B3 that is `apt_sources_outside_baseline` until op-works rewrites them | container only |
| Phased updates | The index has `Phased-Update-Percentage` on 10 packages (`gst-plugins-base1.0` at 20%). apt does not apply phasing in a container | index measured; apt's behaviour needs a VM |

## What still needs a real VM

On a stock Ubuntu 26.04 server VM (amd64, systemd), captured with the same collector, `--with-test-packages` where it needs a change:

- [ ] `dpkg-query` listing of a server install, with every package of `linux`, `linux-signed` and `linux-meta` installed, and `uname -r`
- [ ] the running kernel's companions as installed (`linux-modules-<abi>-generic`; whether anything else carries modules)
- [ ] the kernel metapackage op-works' Packer build installs (`linux-generic` or `linux-virtual`), from op-works
- [ ] whether SSH starts from `ssh.socket`; `sshd -T`; `systemctl show` and `is-enabled` for `ssh.service` and `ssh.socket`
- [ ] `ufw` state files and `nft list ruleset` with ufw on
- [ ] `/etc/sudoers` permissions under `sudo-rs`
- [ ] `apt-config dump` with unattended-upgrades on and off
- [ ] `/etc/passwd`, `/etc/group` and `pwquality.conf` of a server install
- [ ] needrestart's stock files and the effective mode (`ubuntu_auto` expected), with the other mode fixtures built from them
- [ ] the Pro client's public status file detached (and attached on a test machine, never a real token), and its `private/` path
- [ ] Livepatch state; the snap list, empty and not
- [ ] a captured `apt-get upgrade` with a phased package, and the simulation for the same state
- [ ] whether a kernel, libc or dbus upgrade writes `/run/reboot-required`
- [ ] the server image's stock apt sources (whether they also enable `-backports` and `multiverse`), and a vendor repository's index file (Docker or PGDG)
