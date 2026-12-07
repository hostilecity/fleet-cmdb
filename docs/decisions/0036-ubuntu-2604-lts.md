# ADR 0036: Ubuntu 26.04 LTS on x86_64 joins the fleet profile, with full feature parity on an op-works baseline

- Status: Proposed. The owner decided on 2026-12-07 to support Ubuntu 26.04 LTS. The four blocking decisions below are open; everything else is decided conservatively and listed under "Decided here".
- Decision issue: DEC-36
- Requirements: `FR-S.7` (new), `FR-S.5`, `FR-S.6`, `FR-1.3`, `FR-1.5`, `FR-2.1` to `FR-2.6`, `FR-3.1`, `FR-3.3`, `NFR-1`, `NFR-3`, `AC-4.1` to `AC-4.6` (new)
- Amends: [ADR 0001](0001-fleet-profile.md) (DEC-01). The fleet profile becomes two distributions on x86_64. Nothing else in ADR 0001 changes: x86_64 only, systemd, dpkg and apt, one static musl binary.
- Extends, without reversing anything: [0011](0011-vulnerability-data.md) (OSV per ecosystem, dpkg order), [0016](0016-package-update-policy.md) (the update task), [0018](0018-signed-agent-updates.md) (signed updates), [0022](0022-distribution-triage.md) (the distribution's own triage beside each finding), [0028](0028-content-addressed-package-sets.md) and [0034](0034-rematch-only-changed-verdicts.md) (chunk verdicts and import runs), [0032](0032-vulnerability-triage-buckets.md) (triage buckets) and [0010](0010-cis-rules.md) (CIS-aligned wording).
- Backlog: milestone "Ubuntu 26.04 LTS", issues `UB-SPIKE` to `UB-ACCEPT` ([specs](../backlog/specs/ub-spike.md)).

## Context

**The owner's decision (2026-12-07):** "Full feature support for 26, vulns and cis, x86_64 and LTS. We can be opinionated as we will be building the hardened images in opworks. Start by updating the scope and designing your solution."

So Ubuntu 26.04 LTS on x86_64 gets everything Debian 13 has:

- enrollment, install and self-update;
- inventory and liveness;
- package reports;
- vulnerability findings and the triage buckets;
- CIS-aligned checks;
- the update task;
- the operator API.

Interim releases are not supported. op-works builds the images, so the design may assume a known baseline, provided that every assumption is stated and a host that deviates says so.

The code was written with this in mind: the owner asked from the start for no Debian 13-only assumptions, since other distributions would follow the MVP. Most distribution facts are already tables:

- `Ecosystems::TABLE` and `MANAGERS`;
- `config/triage_releases.yml`, `config/triage_applicability.yml` and `config/signed_sources.yml`;
- the CIS rules' `applies_to`;
- the agent's `Manager` trait for the update task.

What is Debian-specific in code is listed in "What changes" below.

### Facts about Ubuntu 26.04 LTS (checked 2026-12-07)

| Fact | Value | Source |
|---|---|---|
| Release and codename | Released 2026-04-23 as "Resolute Raccoon". The OSV and package archives call it `resolute` | [announcement](https://lists.ubuntu.com/archives/ubuntu-announce/2026-April/000323.html), [USN-8477-1 in OSV](https://api.osv.dev/v1/vulns/USN-8477-1) |
| Support | Standard security maintenance to May 2031; Expanded Security Maintenance (Ubuntu Pro) to May 2036; Legacy add-on to May 2041. Interim releases get 9 months | [release cycle](https://ubuntu.com/about/release-cycle) |
| What standard maintenance covers | Main only. Universe gets security maintenance only through Ubuntu Pro's ESM | [packages](https://ubuntu.com/about/packages) |
| Pro's price | Free for personal use on up to 5 machines (50 for active community members) | [About CVEs](https://www.ubuntu.com/security/cves/about) |
| Kernel | GA kernel 7.0. The server installer defaults to the GA kernel; HWE kernels roll to the next one at each new series until the next LTS. `linux-image-generic-hwe-26.04` exists in `resolute-updates` (source `linux-meta`) and currently depends on `linux-image-7.0.0-43-generic`, so it still tracks 7.0 | [kernel lifecycle](https://ubuntu.com/kernel/lifecycle), [HWE kernels](https://ubuntu.com/kernel/docs/reference/hwe-kernels/), [package page](https://packages.ubuntu.com/en/resolute-updates/linux-image-generic-hwe-26.04) |
| Kernel packages | Signed images such as `linux-image-7.0.0-22-generic` are built by source `linux-signed` at the kernel's own version (`7.0.0-22.22`). The ABI is part of each name, so a kernel update is a new package, as in trixie. Unsigned images (`linux-image-unsigned-7.0.0-28-generic`) exist too; which source builds each binary is confirmed by UB-SPIKE's listing | [linux-image-7.0.0-22-generic](https://ubuntuupdates.org/package/core/resolute/main/updates/linux-image-7.0.0-22-generic), [linux-signed](https://ubuntuupdates.org/package/core/resolute/main/base/linux-signed), [linux-image-unsigned](https://ubuntuupdates.org/package/core/resolute/main/security/linux-image-unsigned-7.0.0-28-generic) (name only) |
| Livepatch | Covers 26.04's 7.0 kernel on amd64 (generic and cloud flavours) for 9 to 13 months per kernel. It comes with Ubuntu Pro and does not replace installing kernel updates | [supported kernels](https://ubuntu.com/security/livepatch/docs/client/reference/platform/supported-kernels/), [updates best practices](https://ubuntu.com/blog/ubuntu-updates-best-practices-for-updating-your-instance) |
| Automatic updates | `unattended-upgrades` is installed and enabled by default. It takes the release and `-security` pockets, plus ESM when it is available, and does not reboot automatically | [automatic updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) |
| needrestart | "Starting with Ubuntu 24.04 LTS, `needrestart` restarts the affected services automatically by default" | [automatic updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) |
| Phased updates | apt keeps back phased updates ("kept back"). "Security updates are *never* phased" | [phased updates](https://ubuntu.com/server/docs/explanation/software/about-apt-upgrade-and-phased-updates/) |
| Reboot flag | Ubuntu signals a recommended reboot with `/var/run/reboot-required`, set by packages such as the kernel, libc or dbus | [updates best practices](https://ubuntu.com/blog/ubuntu-updates-best-practices-for-updating-your-instance) |
| Version strings | An update for several releases puts the release in the revision (`2.0-2ubuntu0.24.04.1`). Backports end in `~YY.MM.1` (`3.1-1ubuntu2~22.04.1`), and so do some other updates, so a version alone cannot identify a backport | [version strings](https://ubuntu.com/project/docs/how-ubuntu-is-made/concepts/version-strings/) |
| Other defaults | `sudo-rs` is the default `sudo`. TPM-backed full-disk encryption is generally available | [security in 26.04](https://ubuntu.com/blog/ubuntu-26-04-lts-security-updates) |
| CIS | "CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0" is published | [CIS October 2026 update](https://www.cisecurity.org/insights/blog/cis-benchmarks-october-2026-update), [CIS Ubuntu Linux](https://www.cisecurity.org/benchmark/ubuntu_linux/) |

### Ubuntu's security data

| Feed | Format and content | Size and cadence | Licence | Fit |
|---|---|---|---|---|
| **OSV** | One record per Ubuntu CVE (`UBUNTU-CVE-…`, with `upstream` naming the `CVE-…`), per USN (`USN-…`, whose `upstream` names `UBUNTU-CVE-…` ids), and per Livepatch notice (`LSN-…`, which names a kernel module pattern, not a package). Ecosystems are `Ubuntu:YY.MM[:LTS]`, and a fix delivered only through ESM is under a `:Pro:` ecosystem, such as `Ubuntu:Pro:20.04:LTS`, with `ecosystem_specific.availability` saying so. `package.name` is the **source** package, and the binaries are in `ecosystem_specific.binaries`. Ranges are `ECOSYSTEM`, `introduced` is always `"0"`, and a fix is a `fixed` event. Severity is the CVSS vectors and Ubuntu's priority (`critical` to `negligible`), on CVE records only. Status mapping: `needed`, `needs-triage`, `ignored`, `pending`, `deferred` and `in-progress` are affected with no fix; `released` is affected with a fix; `DNE` and `not-affected` are left out. **So OSV alone cannot tell `needed` from `deferred` or `ignored`**: a CVE record carries no status field ([UBUNTU-CVE-2026-26199](https://osv.dev/vulnerability/UBUNTU-CVE-2026-26199)) | Canonical's `osv-all.tar.xz` was 66.78 MB on 2026-12-07, every release included, and is updated "whenever changes to the vulnerability are made available". osv.dev exports a zip per ecosystem to `storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip` "continuously" | CC-BY-SA 4.0 (osv.dev's source list) | Same format and importer as Debian's, so the matching model is unchanged. `Ubuntu:26.04:LTS` is confirmed by USN-8477-1 (tar, `1.35+dfsg-4ubuntu0.1`, "No subscription required") |
| **VEX** | OpenVEX, one document per CVE and per USN. Mapping: `not-affected` becomes `not_affected` (`vulnerable_code_not_present`); `DNE` becomes `not_affected` (`component_not_present`); `needs-triage` and `deferred` become `under_investigation`, told apart by `status_notes`; `needed` becomes `affected` ("needs fixing"); `ignored` becomes `affected` ("chose not to fix"); `released` becomes `fixed`. Notes say when a fix needs Ubuntu Pro. Priority is in `status_notes` | `vex-all.tar.xz` was 81.68 MB on 2026-12-04 | A `LICENSE` file is published beside it; UB-SPIKE records it | **The only bulk feed that keeps `deferred` and `ignored`**, so it is the triage source that ADR 0022's role needs |
| **OVAL** | XML per release. The documented file is the USN OVAL (`com.ubuntu.<codename>.usn.oval.xml.bz2`); Canonical says it builds a CVE OVAL from the triage, but the page names no file | Not stated | Not stated | A second format, with binary-level tests; it does not reuse the OSV pipeline |
| **Security API** | `GET /security/cves.json`, `notices.json` and `releases.json` on ubuntu.com | Paged | Not stated | Built for lookups. A refresh would be many requests, against ADR 0022's "one file per refresh" |

Sources: [Ubuntu OSV data](https://documentation.ubuntu.com/security/security-updates/osv/), [OSV feed](https://ubuntu.com/security/osv), [OSV tarball](https://security-metadata.canonical.com/osv), [VEX data](https://documentation.ubuntu.com/security/security-updates/vex/), [VEX tarball](https://security-metadata.canonical.com/vex), [OVAL](https://documentation.ubuntu.com/security/security-updates/oval/), [Security API](https://github.com/canonical/ubuntu-com-security-api), [osv.dev data](https://google.github.io/osv.dev/data), [status meanings](https://www.ubuntu.com/security/cves/about).

**Not verified from here.** The build environment's proxy refused `storage.googleapis.com` and `security-metadata.canonical.com`. So the size and record count of OSV's Ubuntu `all.zip`, its largest record, whether `Ubuntu:Pro:26.04:LTS` occurs yet, the inside of a VEX document (whether its products are source or binary purls), and the VEX licence are **measured in UB-SPIKE before any importer is built**. Its acceptance criteria say what changes if a guess here is wrong.

## Decision

### 1. The fleet profile (amends DEC-01)

The fleet is **Debian 13 or Ubuntu 26.04 LTS, on x86_64, with systemd and dpkg/apt**. The agent still builds for `x86_64-unknown-linux-musl` only.

- Ubuntu means **26.04 LTS only**. No interim release (26.10 and later) and no other LTS (24.04, or 28.04 when it comes) is in the profile until the owner adds one.
- A host on a release outside the profile is enrolled and inventoried as today, but the installer refuses to install there (section 8), and the server shows it as "not in the fleet profile", never as having no findings (HostContext's `unmapped_distribution`, unchanged).
- Adding a release is a data change to the tables in section 3 plus a new decision, as DEC-01 already required.

### 2. How a host's distribution is identified and stored

- **The source is `os-release`**, already reported: `ID`, `VERSION_ID` and `PRETTY_NAME` (`agent/src/collect/mod.rs`). Ubuntu 26.04 reports `ID=ubuntu`, `VERSION_ID="26.04"`. Nothing new is reported for identification; `VERSION_ID` is matched exactly against the table, never parsed as a number, so "26.04.1" never occurs and "26.10" never matches.
- **It is stored where it is today**, in the inventory's stable fields, with a snapshot on change (DEC-07). ADR 0026's summary row already copies the operating system for the fleet list; UB-DASH adds an index on that copy so a distribution filter costs the same at any fleet size.
- **A distribution is a self-reported fact.** A compromised VM can claim another distribution, as it can claim any package (threat model U6). It can only mislead about itself.

### 3. Keying per distribution and release

Everything that depends on the distribution is keyed by an **ecosystem** string, as it is today for `Debian:13`. The ecosystem is the OSV name, so imports, chunk verdicts, chunk locks and runs need no new key.

| Table (today) | Debian 13 | Ubuntu 26.04 LTS |
|---|---|---|
| `Ecosystems::TABLE` (`[id, version_id]` to ecosystem) | `["debian", "13"]` to `Debian:13` | `["ubuntu", "26.04"]` to `Ubuntu:26.04:LTS` |
| `Ecosystems::MANAGERS` | `dpkg` | `dpkg` (the existing comparator; Ubuntu versions are Debian versions) |
| `Ecosystems::BACKPORTS` | `Debian:14`, `Debian:15` | none (section 5, backports) |
| `Ecosystems::PRO` (new) | none | `Ubuntu:26.04:LTS` to `Ubuntu:Pro:26.04:LTS` |
| `config/triage_releases.yml` | `trixie` | `resolute`, under a new `ubuntu:` tracker |
| `config/triage_applicability.yml` | `Debian` family | `Ubuntu` family (section 6) |
| `config/signed_sources.yml` | `linux-signed-amd64`, `shim-signed` | `linux-signed` to `linux`, version rule `binary` (from the package facts above); others after UB-SPIKE's listing |
| CIS rule files | `config/rules/debian-13.yml` | `config/rules/ubuntu-26.04.yml` (section 7) |

**Matching profiles and Ubuntu Pro.** A host is matched against one **matching profile**, the string stored as its ecosystem in `host_vulnerability_evaluations` and `chunk_evaluations`:

- `Ubuntu:26.04:LTS`, the standard profile, for every Ubuntu host without Pro evidence. It is matched against that ecosystem's advisories. Where the same advisory also names the source under `Ubuntu:Pro:26.04:LTS` with a fix, the verdict keeps that version in a new column, `chunk_matches.pro_fixed_version`, which is shown, never treated as the host's fix.
- `Ubuntu:Pro:26.04:LTS`, the Pro profile, only for a host whose agent reports Pro attached with the matching ESM service enabled (section 8). It is matched against the standard data with the Pro data layered on top: for each advisory and source, the Pro entry decides where there is one, and the standard entry otherwise. This profile exists only if blocking decision 1 allows Pro hosts; until UB-PRO it is not used, and no Ubuntu host is matched as Pro.

A profile is a pure function of advisory data and the package, so ADR 0028's rule holds: a chunk's verdicts for a profile are exact for every host on that profile. A host whose Pro evidence changes changes profile. That is the same path as a host that changes ecosystem: decision 7 of ADR 0028 matches any chunk of its set that has no evaluation for the new profile, and the host's transitions run.

**Chunks** are unchanged: a chunk's hash covers its entries, not the distribution. Debian and Ubuntu packages share almost no versions (Ubuntu's carry `ubuntu` revisions), so they share few chunks, and a shared chunk simply has one verdict set per ecosystem. **Chunk locks** are keyed `"<ecosystem>:<chunk id>"` (`VulnerabilityMatcher::Chunks::LOCK_NAMESPACE`), so a Ubuntu match never waits on a Debian one. **ADR 0034's bound** comes from one sequence for all imports, so a Ubuntu import's run re-matches only the hosts on sets with Ubuntu verdicts that changed after its bound; a Debian host is never in it.

### 4. Data sources and importers

**Advisories: OSV's Ubuntu archive** (blocking decision 2 recommends this).

- A second advisory feed: `FLEET_UBUNTU_ADVISORY_FEED_URL`, default `https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip`. That host is already allowed for Debian's archive, so it needs no new egress. `FLEET_ADVISORY_FEED_URL` stays Debian's.
- **Imports are per feed.** `advisory_imports` gains `feed` (`debian`, `ubuntu`), and the conditional request, freshness, failure counts, the manual refresh's cooldown and Data sources' rows are kept per feed. Both run under the existing import lock (`advisories.import`), so they never overlap; the Ubuntu refresh is scheduled 10 minutes after Debian's.
- **The importer keeps only the profile's ecosystems**: `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` (`Ecosystems.imported`). The withdrawal sweep and its guard already work per ecosystem, so a Ubuntu archive never withdraws a Debian advisory, and a full Ubuntu import with few records for `Ubuntu:26.04:LTS` is refused as for Debian.
- **Records:** `UBUNTU-CVE-…` and `USN-…` records are imported, as `DEBIAN-CVE-…`, `DSA-…` and `DLA-…` are today, so both distributions count findings the same way. `LSN-…` records name kernel modules, not packages: they are skipped and counted on their own, never as malformed (decided here 4).
- **CVE ids** come from the id and every alias with a distribution prefix removed (`DEBIAN-`, `UBUNTU-`), so a USN, whose `upstream` names `UBUNTU-CVE-…` ids, joins KEV, EPSS and the triage source like any record. Today's code removes only `DEBIAN-` from the id (`Advisories::Import#cves`, `VulnerabilityTriage::Base.cve_ids`).
- **Severity** follows ADR 0011: the CVSS v3 vector first; otherwise Ubuntu's priority (`critical`, `high`, `medium`, `low`; `negligible` normalised to `low`), with the raw value kept.
- **Limits.** Today's are 512 MiB an archive, 2 MiB a record, a million records and 8 GiB of JSON. Ubuntu's kernel CVE records name every kernel source of every release with their binaries, so a record may be larger than Debian's largest (34.1 KiB). UB-SPIKE measures the archive and its largest record. A record over the limit is refused and counted per ecosystem, and **Data sources shows it as an error, not a warning**: a refused kernel record would hide the kernel's findings.

**The distribution's triage: Ubuntu's VEX data** (blocking decisions 2 and 4).

- Ubuntu's VEX is imported as the second triage source beside Debian's tracker, in ADR 0022's role. The model is generalised from `DebianTriage` to a `tracker` column (`debian`, `ubuntu`), with Debian's rows unchanged.
- It keeps, per release, source package and CVE: Ubuntu's status (`needed`, `needs-triage`, `deferred`, `ignored`, `released` with its version, `not-affected`, `DNE`), whether the fix needs Pro, and the priority.
- Like Debian's tracker, it **annotates and decides buckets, never a finding's state, severity or counts** (ADR 0022 item 3, ADR 0032 point 1). No backports exception exists for Ubuntu.
- `FLEET_UBUNTU_TRIAGE_URL`, default `https://security-metadata.canonical.com/vex/vex-all.tar.xz`. It follows no redirect to another host, as KEV does.
- It is one document per refresh, every 6 hours, with a conditional request, the per-release truncation guard, freshness, an offline import task and audit, as P2-S16.
- **Decompression is bounded.** The archive is `tar.xz`, and Ruby's standard library reads neither. The importer streams it through a liblzma binding chosen in UB-TRIAGE-SOURCE (reviewed with `bundler-audit`), with caps on compressed bytes, decompressed bytes, entries and bytes per entry, and it never writes an entry to a path taken from the archive.
- **If UB-SPIKE finds that VEX cannot be reduced to (release, source package, CVE) with its status**, the Ubuntu triage source is not built. Ubuntu hosts then run with "no tracker entry" everywhere, which already disables every rule that needs one (VT-M1, "Missing and stale data"), and Data sources says "Ubuntu's triage: not available". That is option B of decision 2, the more cautious outcome, and the owner is told.

**Exploitation signals** (KEV, EPSS) are per CVE and need no change. Ubuntu records reach them through their CVE ids, as above.

### 5. Triage rules for Ubuntu

The rule table of [VT-M1](../backlog/specs/vt-epic.md#vt-m1-the-triage-model) is kept in its order and with its ids, so a bucket means the same on both distributions (blocking decision 3). What changes is which distribution fact each tracker rule reads. Rules that read only the advisory, the host, KEV, EPSS or listeners are unchanged.

| Rule | Debian 13 reads | Ubuntu 26.04 reads |
|---|---|---|
| I1, I2, K1, K2 | `Debian` applicability family | `Ubuntu` family, with kernel companions (section 6) |
| F1 | the advisory's fix for `Debian:13` | the advisory's fix for the host's profile. On the standard profile a fix under `Ubuntu:Pro:26.04:LTS` only is **not** F1 (below) |
| F2 | tracker resolved, newer than installed, with no fix in the advisory | VEX `released` (or `fixed`) at a version newer than installed, with no fix in the advisory and none that needs Pro on a standard-profile host |
| I3 | tracker resolved with no version, or `0` | VEX `not-affected` or `DNE` while the advisory still lists the source |
| I4 | tracker resolved at a version not newer than installed | VEX `released` at a version not newer than installed |
| I5 | tracker urgency `unimportant`, once KEV data exists | **none.** Ubuntu's `negligible` is "only theoretical in nature" (About CVEs), not "does not affect the binary packages", so it is never Ignorable. It reaches L4 (decided here 2) |
| N3 | tracker urgency `end-of-life`, or `<removed>` and still installed | VEX `ignored`: "won't be fixed" for the release. VEX does not say why, so the end-of-life cases cannot be told apart from the rest, and all of them are Needs attention (decided here 1) |
| N4, L2, L3 | CVSS vector, then the tracker's scope | CVSS vector, then nothing: VEX carries no scope, so with no vector the rules fall to L5, as with no tracker entry |
| L4 | no-DSA note (none, postponed, ignored) | VEX `deferred`, or priority `negligible` |
| no tracker rule | tracker undetermined or no entry | VEX `needs-triage`, `needed` or `pending`, or no entry |

**A fix only in Ubuntu Pro** (blocking decision 1). On the standard profile, a verdict whose only fix is under `Ubuntu:Pro:26.04:LTS` has no fix for the host. It falls through to the no-fix rules (N1 to L5) like any unfixed finding, and its reason adds: "A fix (X) is published for Ubuntu Pro subscribers; this host has no Ubuntu Pro." It is never Fix available, never counted as fixable or as a work item, and never hidden. The host tab shows a "Fix with Ubuntu Pro" count beside the buckets. On the Pro profile (UB-PRO), the Pro fix is the host's fix, so it is F1.

**Backports.** Ubuntu's version convention cannot tell a backport from other updates, and OSV publishes no data for "the release a backport is built from". So Ubuntu has no `BACKPORTS` row: a package from `resolute-backports` is matched as the release's own. That can be wrong in either direction, so the baseline keeps the backports suite off, and a host whose apt sources enable it shows the deviation `apt_sources_outside_baseline` (section 9).

### 6. Kernel

- **Applicability family `Ubuntu`.** The kernel source is `linux`; images are `linux-image-<release>` and `linux-image-unsigned-<release>`, where the release is what `uname -r` prints (`7.0.0-22-generic`), with the flavour as its last part. Images are compared in dpkg order. The flavour metapackages (`linux-generic`, `linux-image-generic`, `linux-image-generic-hwe-26.04`, source `linux-meta`) hold no kernel code. UB-SPIKE commits the real 26.04 list of binaries built by `linux` and `linux-signed`, and UB-KERNEL classifies each one, for the owner's OK as #270's Debian list was.
- **Companions (new column).** Ubuntu ships a kernel's modules in packages separate from its image (`linux-modules-<release>`, `linux-modules-extra-<release>`; the names are confirmed by UB-SPIKE). A companion is triaged as the image of its release: I1 when that release is not running; when it is running, K1 or K2 with **the image's work item**, not a second one. Without this, every kernel CVE would appear on two or three packages per kernel, each as separate work. Debian has no companions, so Debian's table gets none.
- **Headers and tools.** `linux-headers-*` and `linux-libc-dev` hold no runtime kernel code (I2), as on Debian. `linux-tools-*` and `linux-cloud-tools-*` hold userspace programs, so they are not on the list: their findings are triaged as ordinary packages, which is more cautious.
- **A kernel the table does not know** (an HWE series, a cloud flavour, a source not in `signed_sources.yml`) gets no kernel rule, as Debian's bullseye-backports names get none today. Its packages' findings are triaged as ordinary packages, never Ignorable, and the host gets the caveat `kernel_not_matched` (section 10), because the running kernel may have findings this server does not see.
- **Reboots.** K1 and K2 are unchanged: an installed fix counts only once booted. Livepatch is not credited (decided here 3).

### 7. CIS-aligned rules per distribution and release

- **One rule file per distribution and release**: `config/rules/ubuntu-26.04.yml` beside `debian-13.yml`. Each rule's `applies_to` is `[{ distribution: ubuntu, versions: ["26.04"] }]`, so on a Debian host it is `not_applicable`, and the reverse. The evaluator, conditions, versions and history are unchanged (DEC-12).
- **Keys stay global and are never reused** (`docs/operations/cis-rules.md`). Ubuntu keys carry a prefix, `ubuntu-2604-ssh-root-login-off`, and Debian's keys stay as they are, since results and history are kept by key. One rule cannot serve both distributions because a rule has one `reference`, and the two benchmarks number their sections differently.
- **References** point at "CIS Ubuntu Linux 26.04 LTS v1.0.0 <section>", a published benchmark, so decided here 6 needs no wait. The words are our own, and the product says "CIS-aligned" and "passes N of M checks", never "compliant" (DEC-10). Mapping the sections needs the benchmark itself, which CIS gives after registration; the builder of UB-CIS needs that copy (owner item).
- **`DISABLE_MISSING` is scoped.** A rule file gains a `platforms:` header. An import with `DISABLE_MISSING=1` disables only the missing rules whose `applies_to` lies within the file's platforms. Today, importing the Ubuntu file that way would disable all 71 Debian rules.
- **Facts.** The starter set reuses the fact manifest. Differences the spike checks: `sudo-rs` reads `/etc/sudoers` (its file-permission rules still apply); SSH may be started by a socket unit (the service rules read the units that exist); the host firewall is usually `ufw`, and `firewall.backend` already reports it.

### 8. Agent changes

| Area | Change | Debian behaviour |
|---|---|---|
| Install preflight (`agent/src/install/preflight.rs`) | Accepts exactly `debian 13` and `ubuntu 26.04` on x86_64. Anything else fails with "fleet-agent supports Debian 13 and Ubuntu 26.04 LTS on x86_64 (DEC-01, DEC-36)", naming what it found, and changes nothing | Unchanged |
| Certificate store | `/etc/ssl/certs/ca-certificates.crt` from `ca-certificates`, the same path on Ubuntu; checked by the VM test | Unchanged |
| Unit and sandbox | The same units. The VM test checks that the unit's `systemd-analyze security` exposure stays at most 1.9 and that the agent starts under Ubuntu's AppArmor defaults with no profile of its own | Unchanged |
| Inventory | Unchanged fields. `reboot_required` stays `true` or `null`, never `false` (decided here 7) | Unchanged |
| Packages | dpkg-query, unchanged. Snap packages are outside dpkg, so the agent reports how many snaps are installed (evidence below) | Unchanged |
| Evidence (new config facts, FR-2.1's manifest) | `pro.attached` and `pro.services` (from the Pro client's local status, no network call; UB-SPIKE confirms the source), `livepatch.state`, `snaps.count`, `apt.sources` (suites, components and hosts from `sources.list` and `sources.list.d`, deb822 included), `needrestart.mode`, and `kernel.metapackage` (which flavour metapackages are installed). All read-only, with no new privilege; unreadable is reported as unreadable with a reason (FR-2.1) | Facts that do not apply are `not_applicable` |
| `apply_package_updates` (`agent/src/tasks/apply_updates/apt.rs`) | The same apt vectors. Already in the fixed environment: `NEEDRESTART_MODE=l`, which must keep Ubuntu's needrestart hook from restarting services, since Ubuntu restarts them by default. The VM test proves that no service's main process changes during the task (DEC-16: never restart). Phased updates appear in the simulation as held back, and are reported in `packages_held_back` with the reason `phased` where apt says so. Ubuntu's origins (`Ubuntu:26.04/resolute-security`) are read like Debian's | Unchanged |
| `restart_service` | The always-refused set covers SSH however it is started: on Ubuntu, the socket unit as well as the service, if the image has one (the VM test lists them) | Unchanged |
| Self-update (ADR 0018) | Unchanged: the same signed binary, side-by-side versions, supervisor and rollback. The VM test runs an update and a forced rollback on Ubuntu 26.04 | Unchanged |
| Library scan, listeners | Unchanged: `/proc`, dpkg's file lists, and kernel 7.0 is above the scan's 5.14 floor | Unchanged |

CI: `agent-vm.yml` gains a Ubuntu 26.04 leg on the self-hosted runner, so it costs no GitHub-hosted minutes.

### 9. The op-works baseline

op-works builds the hardened Ubuntu image. These are the assumptions this design makes about it. Each has evidence and a deviation code, so a host built otherwise, or changed after first boot, says so. The baseline lives in a file, `config/baselines/ubuntu-26.04.yml`, which the server checks at boot, so changing it is a reviewed data change.

| # | Baseline | Why | Evidence | Deviation code |
|---|---|---|---|---|
| B1 | Ubuntu 26.04 LTS server, amd64, systemd | DEC-01, DEC-36 | inventory `os`, `architecture` | Install refused; an upgraded host is "not in the fleet profile" |
| B2 | GA kernel, flavour `generic` (`linux-generic`), no HWE metapackage | The applicability table knows it; HWE rolls to new series (decided here 5) | `kernel_version`, `kernel.metapackage` | `kernel_track_hwe`, or `kernel_not_matched` when the running kernel is unknown |
| B3 | apt suites `resolute`, `resolute-updates` and `resolute-security`, components `main`, `restricted` and `universe`, from the Ubuntu archive or its mirror only. No `-backports`, no `-proposed`, no PPA or third-party repository unless the baseline file lists it | Ubuntu's data covers Ubuntu's archive only; backports cannot be identified (section 5) | `apt.sources` | `apt_sources_outside_baseline`, naming the suites and hosts |
| B4 | **No Ubuntu Pro, no Livepatch** (blocking decision 1 recommends this) | Pro's free tier is 5 machines; a token would be a secret in the image pipeline; standard maintenance covers main until May 2031 | `pro.attached`, `livepatch.state` | `pro_attached`, `livepatch_active` (shown; neither changes a bucket until UB-PRO) |
| B5 | `unattended-upgrades` installed and enabled for `-security`, `Automatic-Reboot` false: Ubuntu's default | Security fixes land within a day without an operator | existing facts `auto_updates.installed`, `auto_updates.enabled` | `auto_updates_off` (and the CIS-aligned rule fails) |
| B6 | needrestart as Ubuntu ships it (automatic restarts after `unattended-upgrades`) | The image's choice. Our task never restarts, because it sets list mode (section 8) | `needrestart.mode` | Shown, not a deviation |
| B7 | No snaps (snapd purged) | Snap packages are invisible to dpkg, so their flaws would go unseen | `snaps.count` | `snaps_installed` with the count |
| B8 | AppArmor enabled (Ubuntu's default); no AppArmor profile for the agent | The systemd sandbox confines the agent, as on Debian | CIS-aligned rule | A CIS-aligned failure, not a baseline caveat |
| B9 | Phased updates left at Ubuntu's default | Security updates are never phased | none needed | none |
| B10 | The fleet agent installed through op-works' opt-in, as today | ADR 0033, op-works | enrollment | none |

**When evidence is missing** (an older agent, an unreadable fact), the deviation is reported as "not known", never as "matches the baseline" (section 10). The baseline is evaluated by fixed server code from the latest config snapshot. It is not a CIS-aligned check, so it changes no pass rate.

### 10. Honesty rules

1. **Not in the profile is not "no findings".** An interim or other-LTS Ubuntu host is "not evaluated" with the reason, as today.
2. **A fix only in Ubuntu Pro is not Fix available** on a host without Pro evidence, and is not hidden either: the reason and a count say a Pro fix exists.
3. **No Ubuntu triage data** (never imported, turned off, stale) disables the rules that need it (F2, I3, I4, N3, L4), which is more cautious; stale data is still used (ADR 0032 point 4). The tier says "not checked against Ubuntu's triage".
4. **An unknown kernel gets no kernel rule and a caveat.** `kernel_not_matched` (host scope) on the host tab, the tier and the operator API's compliance read.
5. **dpkg only.** A host with snaps or apt sources outside the baseline carries `snaps_installed` or `apt_sources_outside_baseline` beside its counts: "packages from these sources are not checked".
6. **Unreadable evidence is unknown.** A baseline fact that cannot be read gives `baseline_unknown`, never a clean result.
7. **Livepatch is never credited.** `livepatch_active` is shown; K1 and K2 still ask for the reboot.
8. **Per-distribution freshness.** Data sources, the Risk page and the operator API's fleet caveats (`advisory_data_stale`, `tracker_data_stale`) are computed from the sources the host's own ecosystem uses, so a stale Debian tracker never marks a Ubuntu host, and the reverse. Fleet totals that mix distributions say how many hosts of each, with each one's data date.
9. **A refused or oversized record is an error on Data sources**, counted per ecosystem; the host tier says "not fully checked" while the last full import of its ecosystem had any.
10. **The operator API** gains the host caveat codes above (`kernel_not_matched`, `snaps_installed`, `apt_sources_outside_baseline`, `pro_attached`, `livepatch_active`, `auto_updates_off`, `kernel_track_hwe`, `baseline_unknown`). ADR 0033 already makes a tool treat an unknown code as "not accepted", so adding codes is safe.

### 11. Threats

The rows are U1 to U8 in [the threat model, section 6.12](phase-3-threat-model.md#612-ubuntu-2604-lts-adr-0036). In short:

- A tampered Ubuntu feed is bounded as Debian's (U1), and VEX can move buckets, never states (U2).
- Decompression bombs are capped (U3).
- No Pro token is ever in an image or in fleet-cmdb (U4).
- A wrong kernel classification fails toward "no kernel rule" (U5).
- A spoofed distribution or Pro claim misleads only about that host (U6, U7).
- Ubuntu's needrestart must not restart services during the update task (U8).

### 12. Scale (a million hosts)

- **Matching** grows with distinct chunks, as ADR 0028 says. A mixed fleet adds Ubuntu's distinct chunks, and the Pro profile at most a second verdict set for chunks Pro hosts use. No per-host matching is added.
- **Imports** are two feeds under one lock. A Ubuntu import's run follows ADR 0034: only hosts on sets with Ubuntu verdicts that changed. Ubuntu's kernel advisories change often, as Debian's do, and the bound already keeps a text-only change from re-matching anyone.
- **The triage source** is one document a refresh, staged with `COPY` and replaced per release in one transaction (P2-S16). Its changes feed the daily coalesced re-triage (`TriageSignalChange`, kind `tracker`, now with the tracker name), so a churny day is still one pass.
- **Pages** keep a fixed number of statements:
  - the fleet list's distribution filter reads the summary's copy through an index (UB-DASH);
  - the host tab's Pro-fix count is a summary column recounted by ADR 0026's triggers;
  - baseline deviations are columns of the host statement, not a per-view scan.
- **Measured before acceptance:** UB-MATCH runs `bin/benchmark` with a seeded fleet of 100,000 hosts, half Debian and half Ubuntu, with about 4,000 findings per host (VT-M6). It records a full Ubuntu match, an import run for one changed kernel advisory, and the fleet list and Risk page statements and times, against the same numbers for a Debian-only fleet.

## Blocking decisions for the owner

1. **Ubuntu Pro on the images, and how fixes only in Pro are bucketed.**
   - A: no Pro on the images (baseline B4). A Pro-only fix is never Fix available on a host without Pro evidence: it falls through the no-fix rules, with the Pro fix shown in its reason and counted apart. A host that reports Pro attached is a deviation, matched on the Pro profile once UB-PRO is built.
   - B: Pro attached on every image, with the token supplied by op-works at first boot; the Pro profile everywhere, and Pro fixes are F1.
   - C: no Pro, and Pro data ignored entirely (`Ubuntu:Pro:*` not imported).
   - **Recommendation: A.** Pro's free tier covers 5 machines, and the homelab already runs more VMs than that. A token in the image pipeline is a secret to keep out of images and logs. Standard maintenance covers main until May 2031. A shows the operator what Pro would fix without calling it fixable. C hides that a fix exists; B makes every bucket depend on a subscription.
2. **Which feeds.**
   - A: OSV's Ubuntu archive for advisories, plus Ubuntu's VEX for the triage statuses.
   - B: OSV only, with no Ubuntu triage. F2, I3, I4, N3 and L4 never fire for Ubuntu, which is more cautious with less parity.
   - C: OVAL per release as the single source, with a new XML importer and binary-level matching.
   - D: the Security API, which is paged.
   - **Recommendation: A, with B as the automatic fallback** if UB-SPIKE shows that VEX cannot be reduced to (release, source, CVE) with its status. OSV reuses the importer, the matching model and an egress host already allowed. VEX is the only bulk feed that keeps `deferred` and `ignored`, the distinction the triage rules need. C and D duplicate work or break "one file per refresh".
3. **One fleet and one triage view for Debian and Ubuntu, or separate ones.**
   - A: one fleet list, one Risk page and one set of buckets and tiers, with the distribution shown and filterable and freshness per distribution.
   - B: separate views per distribution.
   - **Recommendation: A.** The rule table keeps its order and ids, so a bucket means the same on both (section 5), and an operator wants one list of the hosts with the worst exposure. B doubles every page and makes cross-fleet totals impossible. Choosing A obliges the parity table in section 5 to stay complete.
4. **Where Ubuntu's data is fetched from, given the server's egress rules.**
   - A: OSV from `storage.googleapis.com` (already allowed) and VEX from `security-metadata.canonical.com` (new), each refusing redirects to other hosts.
   - B: a mirror served on the LAN by op-works.
   - C: offline import only (URLs empty).
   - **Recommendation: A.** One new destination, added by the owner to the OPNsense alias for the server. B adds a moving part in op-works; C leaves Ubuntu's triage stale unless someone imports it by hand. Until the owner adds the destination, `FLEET_UBUNTU_TRIAGE_URL` ships empty and Data sources says "Ubuntu's triage: not imported".

## Decided here (conservative; needs the owner's OK, not blocking)

1. **Ubuntu `ignored` is N3 (Needs attention)**, not L4 as Debian's `<ignored>` is: VEX says "won't be fixed" without saying why, and Ubuntu uses it for end-of-life cases as well. If UB-SPIKE finds the reason in VEX, the explicit "minor issue" cases may move to L4 with the owner's OK.
2. **Ubuntu `negligible` is never Ignorable.** It is L4 (Low risk), reached only after N1, N2 and N4. Debian's I5 has no Ubuntu equivalent.
3. **Livepatch is not credited; reboots are required.** K1 and K2 are unchanged and `livepatch_active` is shown. Crediting it would need Pro (decision 1), an import of LSN records, which name kernel modules rather than packages, and agent evidence of the applied patch level. Canonical also says Livepatch does not replace kernel updates.
4. **`LSN-…` records are skipped and counted**, not imported, and not counted as malformed.
5. **HWE kernels are a deviation** (`kernel_track_hwe`), not refused. An HWE kernel the tables know is matched normally; one they do not know gets `kernel_not_matched`. A new HWE series is added to the tables as a data change.
6. **CIS-aligned rules do not wait:** CIS Ubuntu Linux 26.04 LTS v1.0.0 is published. The UB-CIS builder needs a copy of the benchmark for the section references (owner item).
7. **`reboot_required` stays `true` or `null`, never `false`**, on Ubuntu too, until the VM test shows that every kernel, libc and dbus upgrade on 26.04 writes the flag. A later issue may report `false` then.
8. **The update task keeps DEC-16 unchanged on Ubuntu**: no security-only scope, no `dist-upgrade`, and phased updates are not forced (`Always-Include-Phased-Updates` is not set).
9. **USN records are imported** beside `UBUNTU-CVE-…` records, as DSA and DLA records are for Debian, so both distributions count findings alike.
10. **The milestone has no gate and does not gate Phase 3**, like the Operator API milestone. Its issues build on the Phase 2 and 3 code already on `main`.
11. **The baseline is a file in fleet-cmdb** (`config/baselines/ubuntu-26.04.yml`), not read from op-works. op-works' image build should keep to it; a mismatch shows as deviations on its first host.

## Alternatives considered

- **Treating Ubuntu as Debian** (Debian's data for Ubuntu hosts): wrong, since Ubuntu patches and versions its own packages.
- **Every Ubuntu LTS now** (22.04, 24.04): not asked for. The tables make each one a data change plus a decision.
- **Interim releases**: 9 months of support, and the owner excluded them.
- **A distribution-neutral source (NVD or CPE)**: ADR 0011 rejected it for false positives.
- **OVAL, or the Security API, instead of OSV**: see blocking decision 2.
- **Telling ESM from versions (`+esm`, `~esm`) instead of agent evidence**: an ESM version can stay on a host whose Pro was detached, and a non-Pro host would then be credited with a supported fix.
- **One rule file with both distributions in `applies_to`**: a rule has one benchmark reference, and the benchmarks' sections differ.
- **Matching on the agent**: against "server evaluates, agent reports".
- **An AppArmor profile for the agent**: more surface to maintain, and Debian's agent has none. The systemd sandbox is the confinement on both.
- **Separate fleets per distribution**: see blocking decision 3.

## Consequences

- **What changes in code.** These Debian-specific places become tables or parameters:
  - `Ecosystems` gains rows and `PRO`.
  - `DebianTriage` becomes a tracker-keyed triage store, with Debian's import as one reader.
  - `VulnerabilityTriage::Base.release_for` and `cve_ids` take the distribution prefix from a table.
  - The applicability table gains companions.
  - The advisory refresh works per feed.
  - The installer's OS check takes a table.
  - The rules importer's `DISABLE_MISSING` is scoped to the file's platforms.
  - The config fact manifest gains the evidence facts.
- **New outbound destination:** `security-metadata.canonical.com`, if blocking decision 4 is A.
- **Attribution:** Ubuntu's OSV data is CC-BY-SA 4.0, so Data sources names Canonical as its source, as it does for EPSS.
- **op-works** keeps the baseline in section 9. Anything it changes there must change `config/baselines/ubuntu-26.04.yml` in the same release, or every new host shows a deviation.
- **Support ends:** standard maintenance in May 2031. A 26.04 host after that has no fixes for main without Pro, which a later decision covers.

## Sources

Checked on 2026-12-07 unless the page gives its own date:

- [Ubuntu 26.04 LTS released (announcement)](https://lists.ubuntu.com/archives/ubuntu-announce/2026-April/000323.html)
- [Ubuntu release cycle](https://ubuntu.com/about/release-cycle)
- [Ubuntu packages and maintenance](https://ubuntu.com/about/packages)
- [About CVEs: statuses, priorities, Pro](https://www.ubuntu.com/security/cves/about)
- [Ubuntu kernel lifecycle](https://ubuntu.com/kernel/lifecycle)
- [HWE kernels](https://ubuntu.com/kernel/docs/reference/hwe-kernels/)
- [linux-image-generic-hwe-26.04](https://packages.ubuntu.com/en/resolute-updates/linux-image-generic-hwe-26.04)
- [linux-image-7.0.0-22-generic (source linux-signed)](https://ubuntuupdates.org/package/core/resolute/main/updates/linux-image-7.0.0-22-generic)
- [linux-signed in resolute](https://ubuntuupdates.org/package/core/resolute/main/base/linux-signed)
- [linux-image-unsigned-7.0.0-28-generic](https://ubuntuupdates.org/package/core/resolute/main/security/linux-image-unsigned-7.0.0-28-generic) (seen in search results only; not fetched)
- [Kernels covered by Livepatch](https://ubuntu.com/security/livepatch/docs/client/reference/platform/supported-kernels/)
- [Ubuntu updates best practices](https://ubuntu.com/blog/ubuntu-updates-best-practices-for-updating-your-instance)
- [Automatic updates (unattended-upgrades, needrestart)](https://ubuntu.com/server/docs/how-to/software/automatic-updates/)
- [apt upgrade and phased updates](https://ubuntu.com/server/docs/explanation/software/about-apt-upgrade-and-phased-updates/)
- [Version string format](https://ubuntu.com/project/docs/how-ubuntu-is-made/concepts/version-strings/)
- [What's new in security for Ubuntu 26.04 LTS](https://ubuntu.com/blog/ubuntu-26-04-lts-security-updates)
- [Ubuntu OSV data](https://documentation.ubuntu.com/security/security-updates/osv/)
- [Ubuntu OSV feed](https://ubuntu.com/security/osv)
- [Canonical OSV tarball](https://security-metadata.canonical.com/osv)
- [Ubuntu VEX data](https://documentation.ubuntu.com/security/security-updates/vex/)
- [Canonical VEX tarball](https://security-metadata.canonical.com/vex)
- [Ubuntu OVAL data](https://documentation.ubuntu.com/security/security-updates/oval/)
- [Ubuntu security API](https://github.com/canonical/ubuntu-com-security-api)
- [osv.dev data sources and licences](https://google.github.io/osv.dev/data)
- [USN-8477-1 in OSV (the `Ubuntu:26.04:LTS` ecosystem)](https://api.osv.dev/v1/vulns/USN-8477-1)
- [UBUNTU-CVE-2026-26199 in OSV (no status field)](https://osv.dev/vulnerability/UBUNTU-CVE-2026-26199)
- [CIS Benchmarks October 2026 update](https://www.cisecurity.org/insights/blog/cis-benchmarks-october-2026-update)
- [CIS Ubuntu Linux benchmarks](https://www.cisecurity.org/benchmark/ubuntu_linux/)
- Not official, and conflicting, on whether 26.04.1's server installer moved to HWE: [Ubuntu Discourse thread](https://discourse.ubuntu.com/t/does-26-04-1-default-to-ga-kernel-or-switch-to-hwe/83816). Baseline B2 does not depend on it.
