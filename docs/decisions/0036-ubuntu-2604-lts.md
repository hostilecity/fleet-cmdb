# ADR 0036: Ubuntu 26.04 LTS on x86_64 joins the fleet profile, with full feature parity on an op-works baseline

- Status: Accepted by the owner on 2026-12-07. The owner decided that day to support Ubuntu 26.04 LTS, took decisions 1 to 16 below ("Decided by the owner"), approved the 11 defaults under "Decided here" and the plan once-over's, and accepted this ADR. **Amended by the owner on 2026-12-08** ([Amendment 1](#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08)): Ubuntu Pro is allowed, ESM only, which replaces decision 1 and baseline B4. **Amended by the owner in December 2026, with #436** ([Amendment 2](#amendment-2-phased-updates-held-until-fully-released-owner-december-2026)): the update task holds a phased update until it is fully released. **Amended by the owner on 2026-12-14** ([Amendment 3](#amendment-3-pro-only-entries-open-findings-on-the-standard-profile-owner-2026-12-14)): a Pro entry for a source the advisory does not name under `Ubuntu:26.04:LTS` opens a finding on a standard host. **Amended by the owner on 2026-12-22** ([Amendment 4](#amendment-4-when-an-esm-fix-clears-a-version-and-what-counts-as-current-pro-evidence-owner-2026-12-22)): when an ESM fix clears a version, and what counts as current Pro evidence.
- Decision issue: DEC-36
- Requirements: `FR-S.7` (new), `FR-S.5`, `FR-S.6` (the host and compliance reads gain `distribution`, decision 9), `FR-1.3`, `FR-1.5`, `FR-2.1` to `FR-2.6`, `FR-3.1`, `FR-3.3`, `NFR-1`, `NFR-3`, `AC-4.1` to `AC-4.6` (new)
- Amends: [ADR 0001](0001-fleet-profile.md) (DEC-01). The fleet profile becomes two distributions on x86_64. Nothing else in ADR 0001 changes: x86_64 only, systemd, dpkg and apt, one static musl binary.
- Extends, without reversing anything: [0011](0011-vulnerability-data.md) (OSV per ecosystem, dpkg order), [0016](0016-package-update-policy.md) (the update task), [0018](0018-signed-agent-updates.md) (signed updates), [0022](0022-distribution-triage.md) (the distribution's own triage beside each finding), [0028](0028-content-addressed-package-sets.md) and [0034](0034-rematch-only-changed-verdicts.md) (chunk verdicts and import runs), [0032](0032-vulnerability-triage-buckets.md) (triage buckets) and [0010](0010-cis-rules.md) (CIS-aligned wording).
- Backlog: milestone "Ubuntu 26.04 LTS", 24 issues `UB-SPIKE` to `UB-ACCEPT` ([specs](../backlog/specs/ub-spike.md)). The plan once-over (2026-12-07) added `UB-CVE-IDS`, `UB-SEED`, `UB-NEUTRAL` and `UB-HANDOFF`; the owner's decision 9 added `UB-API`; the review of #394 split out `UB-MOCKUP`, `UB-FACTS` and `UB-TRACKERS`; the review of #395 added `UB-CIS-SKIP`. Every issue lists its decisions and open questions.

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
| **OSV** | One record per Ubuntu CVE (`UBUNTU-CVE-…`, with `upstream` naming the `CVE-…`), per USN (`USN-…`, whose `upstream` names `UBUNTU-CVE-…` ids), and per Livepatch notice (`LSN-…`, which names kernel sources with a `fixed` version and a kernel module pattern; UB-SPIKE). Ecosystems are `Ubuntu:YY.MM[:LTS]`, and a fix delivered only through ESM is under a `:Pro:` ecosystem, such as `Ubuntu:Pro:20.04:LTS`, with `ecosystem_specific.availability` saying so. `package.name` is the **source** package, and the binaries are in `ecosystem_specific.binaries`. Ranges are `ECOSYSTEM`, `introduced` is always `"0"`, and a fix is a `fixed` event. Severity is the CVSS vectors and Ubuntu's priority (`critical` to `negligible`), on CVE records only. Status mapping: `needed`, `needs-triage`, `ignored`, `pending`, `deferred` and `in-progress` are affected with no fix; `released` is affected with a fix; `DNE` and `not-affected` are left out. **So OSV alone cannot tell `needed` from `deferred` or `ignored`**: a CVE record carries no status field ([UBUNTU-CVE-2026-26199](https://osv.dev/vulnerability/UBUNTU-CVE-2026-26199)) | Canonical's `osv-all.tar.xz` was 66.78 MB on 2026-12-07, every release included, and is updated "whenever changes to the vulnerability are made available". osv.dev exports a zip per ecosystem to `storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip` "continuously" | CC-BY-SA 4.0 (osv.dev's source list); Canonical's tarball has a `LICENSE` file, which UB-SPIKE records | Same record format as Debian's, so the matching model is unchanged; only the archive format (`tar.xz`) is new. `Ubuntu:26.04:LTS` is confirmed by USN-8477-1 (tar, `1.35+dfsg-4ubuntu0.1`, "No subscription required") |
| **VEX** | OpenVEX, one document per CVE and per USN. Mapping: `not-affected` becomes `not_affected` (`vulnerable_code_not_present`); `DNE` becomes `not_affected` (`component_not_present`); `needs-triage` and `deferred` become `under_investigation`, told apart by `status_notes`; `needed` becomes `affected` ("needs fixing"); `ignored` becomes `affected` ("chose not to fix"); `released` becomes `fixed`. Notes say when a fix needs Ubuntu Pro. Priority is in `status_notes` | `vex-all.tar.xz` was 81.68 MB on 2026-12-04 | A `LICENSE` file is published beside it; UB-SPIKE records it | **The only bulk feed that keeps `deferred` and `ignored`**, so it is the triage source that ADR 0022's role needs |
| **OVAL** | XML per release. The documented file is the USN OVAL (`com.ubuntu.<codename>.usn.oval.xml.bz2`); Canonical says it builds a CVE OVAL from the triage, but the page names no file | Not stated | Not stated | A second format, with binary-level tests; it does not reuse the OSV pipeline |
| **Security API** | `GET /security/cves.json`, `notices.json` and `releases.json` on ubuntu.com | Paged | Not stated | Built for lookups. A refresh would be many requests, against ADR 0022's "one file per refresh" |

Sources: [Ubuntu OSV data](https://documentation.ubuntu.com/security/security-updates/osv/), [OSV feed](https://ubuntu.com/security/osv), [OSV tarball](https://security-metadata.canonical.com/osv), [VEX data](https://documentation.ubuntu.com/security/security-updates/vex/), [VEX tarball](https://security-metadata.canonical.com/vex), [OVAL](https://documentation.ubuntu.com/security/security-updates/oval/), [Security API](https://github.com/canonical/ubuntu-com-security-api), [osv.dev data](https://google.github.io/osv.dev/data), [status meanings](https://www.ubuntu.com/security/cves/about).

**Not verified from here.** The build environment's proxy refused `storage.googleapis.com` and `security-metadata.canonical.com`. So these are **measured in UB-SPIKE before any importer is built**:

- the layout, record count and largest record of Canonical's `osv-all.tar.xz`;
- whether `Ubuntu:Pro:26.04:LTS` occurs yet, and whether each Pro fix's pocket (`esm-infra` or `esm-apps`) can be read from its purl's `distro` qualifier, as it can in USN-8477-1 for older releases;
- the inside of a VEX document. Ubuntu's VEX page shows products as binary purls with an `arch` qualifier and no `distro` qualifier, so reducing a document to (release, source package, CVE) may mean inferring the release from the version and mapping binaries back to their source. Both are named as the deciding questions;
- the VEX licence.

Its acceptance criteria say what changes if a guess here is wrong.

**Measured by UB-SPIKE (2026-12-08; [results](../operations/ub-spike-results.md)).** Both archives are CC BY-SA 4.0 (the `LICENSE` of canonical/ubuntu-security-notices; the tarballs carry none). OSV: 13.5 GiB of JSON in 78,885 records, 24,251 of them for 26.04, the largest 13.1 MiB, and 12 records for 26.04 over 2 MiB. Pro fixes' pockets can be read from the purl's `distro` qualifier (all `esm-apps/resolute` so far). VEX: products **do** carry a `distro` qualifier (`resolute`, `esm-apps/resolute`), and each statement lists the `arch=source` purls of the source packages it covers. So VEX reduces to (pocket, source package, CVE) without reading a version string or mapping binaries (decision 2's VEX half stands; option B is not needed). *Checked in the same archives on 2026-12-22:* the text `linux-main-` is in none of the 78,885 OSV records or 87,673 VEX documents, so no advisory reaches the `linux-main-modules-*` packages (zfs's and v4l2loopback's kernel modules, section 6), and a flaw in them opens no finding ([#494](https://github.com/hostilecity/fleet-cmdb/issues/494)).

## Decision

### 1. The fleet profile (amends DEC-01)

The fleet is **Debian 13 or Ubuntu 26.04 LTS, on x86_64, with systemd and dpkg/apt**. The agent still builds for `x86_64-unknown-linux-musl` only.

- Ubuntu means **26.04 LTS only**. No interim release (26.10 and later) and no other LTS (24.04, or 28.04 when it comes) is in the profile until the owner adds one.
- A host on a release outside the profile is enrolled and inventoried as today, but the installer refuses to install there (section 8), and the server shows it as "not in the fleet profile", never as having no findings (HostContext's `unmapped_distribution`, unchanged). **A host upgraded in place to such a release** keeps reporting inventory, packages and config, and keeps its findings with that caveat, but **its agent refuses the update and restart tasks** (`not_in_fleet_profile`, decision 16; UB-TASKS).
- Adding a release is a data change to the tables in section 3 plus a new decision, as DEC-01 already required.

### 2. How a host's distribution is identified and stored

- **The source is `os-release`**, already reported: `ID`, `VERSION_ID` and `PRETTY_NAME` (`agent/src/collect/mod.rs`). Ubuntu 26.04 reports `ID=ubuntu`, `VERSION_ID="26.04"`. Nothing new is reported for identification; `VERSION_ID` is matched exactly against the table, never parsed as a number, so "26.04.1" never occurs and "26.10" never matches.
- **It is stored where it is today**, in the inventory's stable fields, with a snapshot on change (DEC-07). ADR 0026's summary row already copies the operating system for the fleet list; UB-DASH adds an index on that copy so a distribution filter costs the same at any fleet size.
- **A distribution is a self-reported fact.** A compromised VM can claim another distribution, as it can claim any package (threat model U6). It can only mislead about itself.

### 3. Keying per distribution and release

Everything that depends on the distribution is keyed by an **ecosystem** string, as it is today for `Debian:13`. Advisories keep their OSV ecosystem names. Hosts, chunk evaluations, verdicts and locks are keyed by a **matching profile**, and one table says which OSV ecosystems each profile reads (below).

| Table (today) | Debian 13 | Ubuntu 26.04 LTS |
|---|---|---|
| `Ecosystems::TABLE` (`[id, version_id]` to ecosystem) | `["debian", "13"]` to `Debian:13` | `["ubuntu", "26.04"]` to `Ubuntu:26.04:LTS` |
| `Ecosystems::MANAGERS` | `dpkg` | `dpkg` (the existing comparator; Ubuntu versions are Debian versions) |
| `Ecosystems::BACKPORTS` | `Debian:14`, `Debian:15` | none (section 5, backports) |
| `Ecosystems::PROFILES` (new; replaces `backports_into` for `touches`) | `Debian:13` reads `Debian:13`, plus `Debian:14` and `Debian:15` for backports | `Ubuntu:26.04:LTS`, and `Ubuntu:26.04:LTS+pro`, `+pro-infra` and `+pro-apps` (below; Amendment 1) |
| `config/triage_releases.yml` | `trixie` | `resolute`, under a new `ubuntu:` tracker |
| `config/triage_applicability.yml` | `Debian` family | `Ubuntu` family (section 6) |
| `config/signed_sources.yml` | `linux-signed-amd64`, `shim-signed` | `linux-signed` to `linux`, version rule `binary` (from the package facts above); others after UB-SPIKE's listing (UB-MATCH, #383, checked it: `linux-signed` is its only signed source) |
| CIS rule files | `config/rules/debian-13.yml` | `config/rules/ubuntu-26.04.yml` (section 7) |

**Matching profiles and Ubuntu Pro.** A host is matched against one **matching profile**. Its key is stored as the host's ecosystem in `host_vulnerability_evaluations`, and as the ecosystem of `chunk_evaluations` and `chunk_matches`. A profile key is its verdicts ecosystem or `<verdicts ecosystem>+<suffix>`: the standard profiles (`Debian:13`, `Ubuntu:26.04:LTS`) coincide with their OSV name on purpose, so code that reads ecosystems literally stays correct for them, and a `+` key is never an OSV ecosystem name and no profile reads one, so it cannot be mistaken for one. The server refuses to boot otherwise (UB-PROFILE, review of #420; approved by the owner with #420, merged 2026-12-12).

| Profile key | Reads these OSV ecosystems | For |
|---|---|---|
| `Debian:13` | `Debian:13`; `Debian:14` and `Debian:15` for backports only (ADR 0011) | Every Debian host. Today's behaviour, now written in the table |
| `Ubuntu:26.04:LTS` | `Ubuntu:26.04:LTS` for verdicts and fixes; `Ubuntu:Pro:26.04:LTS` for `chunk_matches.pro_fixed_version` and `pro_pocket`, and, where the advisory does not name the source under `Ubuntu:26.04:LTS`, for a verdict with no fix (Amendment 3) | Every Ubuntu host without Pro evidence, and a Pro-attached host with no ESM service enabled or whose services cannot be read |
| `Ubuntu:26.04:LTS+pro` | Both. For each advisory and source, the Pro entry decides where there is one and its pocket is `esm-infra` or `esm-apps` (a fix marked as an ESM build clears only an ESM build: Amendment 4); otherwise the standard entry decides | A host whose evidence shows Pro attached with both `esm-infra` and `esm-apps` enabled (UB-PRO). Since Amendment 1 (owner, 2026-12-08) this is the baseline's Pro setup, not a deviation |
| `Ubuntu:26.04:LTS+pro-infra`, `Ubuntu:26.04:LTS+pro-apps` | Both, as `+pro`, but the Pro entry decides only where its pocket is the one enabled service | A Pro-attached host with only `esm-infra` or only `esm-apps` enabled. It carries `pro_services_incomplete` (Amendment 1), and the missing pocket's fixes stay N3, named |

**One table, `Ecosystems::PROFILES`, used everywhere a profile meets an ecosystem:**

- **matching**, for which advisory packages to read;
- **`VulnerabilityMatcher::Chunks.touches` and `restamp!`**: a change in an ecosystem touches the evaluations of every profile that reads it. A change to `Ubuntu:Pro:26.04:LTS` re-matches `Ubuntu:26.04:LTS` chunks, so `pro_fixed_version` never goes stale behind a new stamp. A change to `Ubuntu:26.04:LTS` re-matches the `+pro` chunks too, so a Pro host never keeps verdicts from before a new standard advisory. This generalises `backports_into`;
- **the stamp**: a profile's `advisory_import_id` is the newest succeeded import of any ecosystem it reads. Both Ubuntu ecosystems come from one feed, so this is one import;
- **`AdvisoryImport.covering` and HostContext's "no advisory data"**: a profile is covered once its first ecosystem has a succeeded import. A secondary ecosystem with no records yet means only that no Pro fix is known, and Data sources shows its record count;
- **`Advisories::Freshness` and the `advisory_data_stale` caveat**, per profile;
- **`SignedSources.reported`**, by the profile's family.

A profile is a pure function of advisory data and the package (and, for `+pro`, the pockets the host has enabled, which split it into three keys: `+pro`, `+pro-infra`, `+pro-apps`. UB-SPIKE found the pockets readable from the purl's `distro` qualifier on 2026-12-08; see Amendment 1). So ADR 0028's rule holds: a chunk's verdicts for a profile are exact for every host on it. A host whose Pro evidence changes changes profile. That is the same path as a host that changes ecosystem: decision 7 of ADR 0028 matches any chunk of its set that has no evaluation for the new profile, and the host's transitions run.

**Chunks** are unchanged: a chunk's hash covers its entries, not the distribution. Debian and Ubuntu packages share almost no versions (Ubuntu's carry `ubuntu` revisions), so they share few chunks, and a shared chunk simply has one verdict set per profile. **Chunk locks** are keyed `"<profile>:<chunk id>"` (`VulnerabilityMatcher::Chunks::LOCK_NAMESPACE`), so a Ubuntu match never waits on a Debian one.

**ADR 0034's bound** comes from one sequence for all imports. Its item 3 selects the hosts on sets holding any chunk numbered above the bound, whatever the chunk's profile. So a Debian host is in a Ubuntu import's run only when its own chunks were re-matched after the bound, for example by its own report in that window. That is harmless extra work. **No Debian chunk is re-matched because of a Ubuntu import**, and UB-MATCH tests exactly that.

### 4. Data sources and importers

**Advisories: Ubuntu's OSV archive, from Canonical** (decisions 2 and 8).

- A second advisory feed: `FLEET_UBUNTU_ADVISORY_FEED_URL`, default `https://security-metadata.canonical.com/osv/osv-all.tar.xz` (decision 8). `FLEET_ADVISORY_FEED_URL` stays Debian's, from `storage.googleapis.com` as today.
- **One publisher for OSV and VEX.** Both Ubuntu feeds come from `security-metadata.canonical.com`, so I3 and I4 compare Canonical's OSV and VEX data rather than two exporters' copies. They are still two files, published separately: on 2026-12-04 and 2026-12-07 their dates differed. So each import records its file's `Last-Modified`, and Data sources warns when the Ubuntu OSV and VEX files are more than 24 hours apart.
- **Both are `tar.xz`**, which Ruby's standard library cannot read. UB-OSV adds one bounded reader for both Ubuntu feeds: a liblzma binding (reviewed with `bundler-audit`), with caps on compressed bytes, decompressed bytes, entries and bytes per entry. It streams entries into the parser and never writes an entry to a path taken from the archive.
- **Imports are per feed.** `advisory_imports` gains `feed` (`debian`, `ubuntu`). These are kept per feed: the conditional request, freshness, failure counts, the manual refresh's cooldown, Data sources' rows, and `Advisories::Freshness.held_refresh` with its confirmation flow. Today that notice clears once *any* feed refresh succeeds, so a Debian success 10 minutes later would hide a refused, possibly truncated, Ubuntu archive. Both run under the existing import lock (`advisories.import`), so they never overlap; the Ubuntu refresh is scheduled 10 minutes after Debian's.
- **The importer keeps only the profile's ecosystems**: `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` (`Ecosystems.imported`). The withdrawal sweep and its guard already work per ecosystem, so a Ubuntu archive never withdraws a Debian advisory, and a full Ubuntu import with few records for `Ubuntu:26.04:LTS` is refused as for Debian.
- **Records:** `UBUNTU-CVE-…` and `USN-…` records are imported, as `DEBIAN-CVE-…`, `DSA-…` and `DLA-…` are today, so both distributions count findings the same way. `LSN-…` records name kernel sources (`linux`, `linux-aws`, …) under `Ubuntu:Pro:26.04:LTS` with a `fixed` version and a kernel module pattern (UB-SPIKE), so imported as records they would read as Pro kernel fixes: they are skipped and counted on their own, never as malformed (decided here 4).
- **CVE ids** come from the id and every alias with a distribution prefix removed (`DEBIAN-`, `UBUNTU-`), so a USN, whose `upstream` names `UBUNTU-CVE-…` ids, joins KEV, EPSS and the triage source like any record. Today's code removes only `DEBIAN-`, and only from the id, in eight places in Ruby and SQL (`Advisories::Import#cves`, `VulnerabilityTriage::Base.cve_ids`, `FindingTriage`, `Signals`' KEV and EPSS joins, the host tab's triage join, `EvaluationRun::Triage`, and the triage helper); [UB-CVE-IDS](../backlog/specs/ub-cve-ids.md) moves every one to one rule before any Ubuntu record is imported.
- **Severity** follows ADR 0011: the CVSS v3 vector first; otherwise Ubuntu's priority (`critical`, `high`, `medium`, `low`; `negligible` normalised to `low`), with the raw value kept.
- **Limits.** Today's are 512 MiB an archive, 2 MiB a record, a million records and 8 GiB of JSON. Ubuntu's kernel CVE records name every kernel source of every release with their binaries, so a record may be larger than Debian's largest (34.1 KiB). UB-SPIKE measured 13.5 GiB of JSON (refused by the 8 GiB cap) and a largest record of 13.1 MiB, with 12 records for 26.04 over 2 MiB (kernel USNs up to 7.8 MiB, whose 26.04 entries alone are 2.8 MiB). So the Ubuntu feed has caps of its own (UB-OSV), and Debian's stay as they are. A record over the limit is refused and counted per ecosystem, and **Data sources shows it as an error, not a warning**: a refused kernel record would hide the kernel's findings.

**The distribution's triage: Ubuntu's VEX data** (decisions 2, 4 and 8).

- Ubuntu's VEX is imported as the second triage source beside Debian's tracker, in ADR 0022's role. `triage_entries` and `triage_imports` already have `tracker` (the unique index is `(tracker, release, package, cve_id)`). What changes, with **no Debian row rewritten**:
  - `triage_entries_status_valid` and `triage_entries_urgency_valid` become per-tracker checks. Debian keeps its values; Ubuntu adds its statuses, and its priorities `critical` and `negligible`. Each is added `NOT VALID`, then validated, and the old one dropped;
  - new nullable columns with no default, which are catalog-only: `priority`, `reason`. Whether a fix needs Pro, and its pocket, are derived from the row's `release`, which is the pocket (an `esm-…/` prefix), never from notes (UB-SPIKE);
  - `triage_signal_changes` gains a nullable `tracker`, set for kind `tracker` only (a check, added `NOT VALID`, after the few queued rows are backfilled as `debian`). Its unique index `(kind, cve_id)` is replaced, built concurrently, by `(kind, tracker, cve_id)` with `NULLS NOT DISTINCT`.
- It keeps, per **pocket** (the purl's `distro`: `resolute`, or `esm-apps/resolute` for a Pro fix), source package and CVE, read from the statements' `arch=source` purls of `vex/cve/` documents (UB-SPIKE; statements naming single binaries, and `vex/usn/` documents, are skipped and counted): Ubuntu's status (`needed`, `needs-triage`, `deferred`, `ignored`, `released` with its version, `not-affected`, `DNE`), whether the fix needs Pro, and the priority.
- Like Debian's tracker, it **annotates and decides buckets, never a finding's state, severity or counts** (ADR 0022 item 3, ADR 0032 point 1). No backports exception exists for Ubuntu.
- `FLEET_UBUNTU_TRIAGE_URL`, default `https://security-metadata.canonical.com/vex/vex-all.tar.xz`. Like the Ubuntu OSV feed, it follows no redirect to another host, as KEV does.
- It is one document per refresh, every 6 hours, with a conditional request, the per-release truncation guard, freshness, an offline import task and audit, as P2-S16.
- **Decompression** uses UB-OSV's bounded `tar.xz` reader, with caps of its own sized from UB-SPIKE (31.0 GiB of JSON, largest document 16.6 MiB).
- **If UB-SPIKE finds that VEX cannot be reduced to (release, source package, CVE) with its status**, the Ubuntu triage importer is not built: UB-TRIAGE-SOURCE is closed as not planned, and UB-TRACKERS, which every page needs anyway, shows the "not available" state. Ubuntu hosts then run with "no tracker entry" everywhere, which already disables every rule that needs one (VT-M1, "Missing and stale data"), and Data sources says "Ubuntu's triage: not available". That is option B of decision 2, the more cautious outcome, and the owner is told.

**Exploitation signals** (KEV, EPSS) are per CVE and need no change. Ubuntu records reach them through their CVE ids, as above.

### 5. Triage rules for Ubuntu

The rule table of [VT-M1](../backlog/specs/vt-epic.md#vt-m1-the-triage-model) is kept in its order and with its ids, so a bucket means the same on both distributions (decision 3). What changes is which distribution fact each tracker rule reads. Rules that read only the advisory, the host, KEV, EPSS or listeners are unchanged.

| Rule | Debian 13 reads | Ubuntu 26.04 reads |
|---|---|---|
| I1, I2, K1, K2 | `Debian` applicability family | `Ubuntu` family, with kernel companions (section 6) |
| F1 | the advisory's fix for `Debian:13` | the advisory's fix for the host's profile. On the standard profile a fix under `Ubuntu:Pro:26.04:LTS` only is **not** F1: it is N3 (below) |
| F2 | tracker resolved, newer than installed, with no fix in the advisory | VEX `released` (or `fixed`) at a version newer than installed, with no fix in the advisory and none that needs Pro, unless the host's profile took the Pro entry for that advisory (an enabled `esm-infra` or `esm-apps` pocket). So a fix that needs Pro is never F2 on the standard profile, on a host without the service whose pocket carries it, or from a non-ESM pocket on any profile (Amendment 1, review of #416) |
| I3 | tracker resolved with no version, or `0` | VEX `not-affected` or `DNE` while the advisory still lists the source |
| I4 | tracker resolved at a version not newer than installed | VEX `released` at a version not newer than installed |
| I5 | tracker urgency `unimportant`, once KEV data exists | **none.** Ubuntu's `negligible` is "only theoretical in nature" (About CVEs), not "does not affect the binary packages", so it is never Ignorable. It reaches L4 (decided here 2) |
| N3 | tracker urgency `end-of-life`, or `<removed>` and still installed | VEX `ignored`: "won't be fixed" for the release. VEX does not say why, so the end-of-life cases cannot be told apart from the rest, and all of them are Needs attention (decided here 1). **And** a Pro fix the host cannot install: a fix only in Ubuntu Pro on a host without Pro (decision 6), on a host without the ESM service whose pocket carries it, or from a non-ESM pocket on any host (Amendment 1, A1) |
| N4, L2, L3 | CVSS vector, then the tracker's scope | CVSS vector, then nothing: VEX carries no scope, so with no vector the rules fall to L5, as with no tracker entry |
| L4 | no-DSA note (none, postponed, ignored) | VEX `deferred`, or priority `negligible` |
| no tracker rule | tracker undetermined or no entry | VEX `needs-triage`, `needed` or `pending`, or no entry |

**Which VEX rows a host reads** (UB-SPIKE, 2026-12-08). VEX rows are kept per pocket (the purl's `distro`), and the tracker rules read only the rows of the pockets the host's profile installs from: `Ubuntu:26.04:LTS` reads `resolute`; `+pro` reads `resolute`, `esm-infra/resolute` and `esm-apps/resolute`; `+pro-infra` reads `resolute` and `esm-infra/resolute`; `+pro-apps` reads `resolute` and `esm-apps/resolute` (Amendment 1). A row of another pocket describes another build (for `CVE-2023-44270`, VEX says `node-postcss` is not affected only at its `~esm1` version in `esm-apps/resolute`, and says nothing for `resolute`), so it never makes I3, I4 or F2 apply to a host that does not install from that pocket; F2's "none that needs Pro" is this filter, not a separate check. **When two pockets the host reads have rows for the same source and CVE** (none on 2026-12-08; `esm-infra/resolute` rows will come once main leaves standard maintenance), the row of the pocket the installed version comes from decides (a version with `~esm` or `+esm` comes from an ESM pocket), otherwise the `resolute` row; if that still leaves two rows, the one that is less Ignorable decides.

**A fix only in Ubuntu Pro** (decisions 1 and 6). On the standard profile, a verdict whose only fix is under `Ubuntu:Pro:26.04:LTS` has no fix through the archive this host uses, and none will come there. That is what Debian's end of life means (VT-M1: "no fix will ever come, which is a reason to act"), so it is **N3, Needs attention**, named: "No security fix for this host without Ubuntu Pro (fixed in X for Ubuntu Pro)." Since Amendment 1 the same holds on a Pro profile for a fix whose pocket's service is not enabled ("No security fix for this host without esm-apps (fixed in X in esm-apps)"), and on every profile for a fix from a non-ESM pocket ("Fixed only outside the ESM services this fleet allows (X)", A1); UB-TRIAGE-RULES words each reason.

- It keeps N3's place in the order: I3 and I4 (Ubuntu says the release is not affected, or the installed version is fixed), O1 (a recorded control), and N1 and N2 (KEV, EPSS) come first.
- It is never Fix available, never counted as fixable, as a work item or as a quick win, and never hidden. Since [Amendment 3](#amendment-3-pro-only-entries-open-findings-on-the-standard-profile-owner-2026-12-14) that holds also where the advisory names the source only under Pro, which is how Canonical publishes nearly every such fix.
- The host tab shows a "Pro-only fix" count beside the buckets.
- On a Pro profile (UB-PRO), the Pro fix is the host's fix when its pocket's service is enabled and that pocket is `esm-infra` or `esm-apps` (Amendment 1, A1), so it is F1.

**Universe, honestly.** Standard maintenance covers main only; universe gets security maintenance only through ESM. On a host without Pro, Canonical's fixes for universe packages are Pro-only, so their findings land in N3 as above. Universe CVEs with no fix anywhere follow the ordinary rules. The server cannot tell which installed packages came from universe: dpkg does not record the component. So it says so only finding by finding, when Pro has a fix. Data sources and the Baseline panel say plainly: "Universe packages get security fixes only through Ubuntu Pro. On this host, their unfixed flaws appear when Canonical publishes a Pro fix." The baseline (B3) asks op-works to install from main where it can.

**Backports.** Ubuntu's version convention cannot tell a backport from other updates, and OSV publishes no data for "the release a backport is built from". So Ubuntu has no `BACKPORTS` row: a package from `resolute-backports` is matched as the release's own. That can be wrong in either direction, so the baseline keeps the backports suite off, and a host whose apt sources enable it shows the deviation `apt_sources_outside_baseline` (section 9).

**Vendor repositories** (decisions 7 and 10). Packages from an allow-listed vendor repository (B3) are matched as usual, since a mapping only adds findings, but are marked **"vendor, not tracked"**: the distribution's data does not describe these builds, so a finding can be missing, or resolve on a vendor version number that means nothing to the distribution. The host carries `vendor_packages_untracked` with their count. **This holds on Debian hosts too** (decision 10): Docker's or PGDG's packages on a Debian 13 host are no better described by Debian's data. So the allow-list is per distribution, Debian's in `config/baselines/debian-13.yml`, which holds only its package sources (the Debian archive's suites and components, and the allow-listed vendor repositories); a Debian host with any other repository carries `apt_sources_outside_baseline`, as a Ubuntu host does. Snaps stay a Ubuntu-only caveat. Section 9's other baseline items stay Ubuntu-only: Debian hosts have no image baseline beyond their package sources.

### 6. Kernel

- **Applicability family `Ubuntu`.** The kernel source is `linux`; images are `linux-image-<release>`, `linux-image-unsigned-<release>` and the second signed image `linux-image-uc-<release>` (UB-SPIKE; UB-KERNEL classifies it), where the release is what `uname -r` prints (`7.0.0-22-generic`) and starts with a digit, with the flavour as its last part. A pattern whose release could start with a letter would read `linux-image-uc-7.0.0-48-generic` as release `uc-7.0.0-48-generic`, which never equals `uname -r`, and I1 would then make its findings Ignorable. Images are compared in dpkg order. The flavour metapackages (`linux-generic`, `linux-virtual`, their `linux-image-*` twins, and the `-hwe-26.04` variants, source `linux-meta`) hold no kernel code. Cloud and minimal images may carry `linux-virtual` (flavour still `generic`) rather than `linux-generic`; UB-SPIKE records which one op-works' build installs. UB-SPIKE commits the real 26.04 list of binaries built by `linux` and `linux-signed`, and UB-KERNEL classifies each one, for the owner's OK as #270's Debian list was.
- **Companions (new column).** Ubuntu ships a kernel's modules in packages separate from its image (`linux-modules-<release>`; UB-SPIKE found no `linux-modules-extra-*` for 26.04 amd64; three modules, zfs's and v4l2loopback's, are in `linux-main-modules-*-<release>` packages of source `linux-main-signed`, which `signed_sources.yml` does not map to `linux`). A companion is triaged as the image of its release: I1 when that release is not running; when it is running, K1 or K2 with **the image's work item**, not a second one. Without this, every kernel CVE would appear on two or three packages per kernel, each as separate work. Debian has no companions, so Debian's table gets none.
- **Headers and tools.** `linux-headers-*` and `linux-libc-dev` hold no runtime kernel code (I2), as on Debian. `linux-tools-*` and `linux-cloud-tools-*` hold userspace programs, so they are not on the list: their findings are triaged as ordinary packages, which is more cautious.
- **A kernel the table does not know** (an HWE series, a cloud flavour, a source not in `signed_sources.yml`) gets no kernel rule, as Debian's bullseye-backports names get none today. Its packages' findings are triaged as ordinary packages, never Ignorable, and the host gets the caveat `kernel_not_matched` (section 10), because the running kernel may have findings this server does not see.
- **Reboots.** K1 and K2 are unchanged: an installed fix counts only once booted. Livepatch is not credited (decided here 3).

### 7. CIS-aligned rules per distribution and release

- **One rule file per distribution and release**: `config/rules/ubuntu-26.04.yml` beside `debian-13.yml`. Each rule's `applies_to` is `[{ distribution: ubuntu, versions: ["26.04"] }]`, so on a Debian host it is `not_applicable`, and the reverse. The evaluator, conditions, versions and history are unchanged (DEC-12).
- **Keys stay global and are never reused** (`docs/operations/cis-rules.md`). Ubuntu keys carry a prefix, `ubuntu-2604-ssh-root-login-off`, and Debian's keys stay as they are, since results and history are kept by key. One rule cannot serve both distributions because a rule has one `reference`, and the two benchmarks number their sections differently.
- **References** point at "CIS Ubuntu Linux 26.04 LTS v1.0.0 <section>", a published benchmark, so decided here 6 needs no wait. The words are our own, and the product says "CIS-aligned" and "passes N of M checks", never "compliant" (DEC-10). Mapping the sections needs the benchmark itself, which CIS gives after registration; the builder of UB-CIS needs that copy (owner item).
- **`DISABLE_MISSING` is scoped.** A rule file gains a `platforms:` header. An import with `DISABLE_MISSING=1` disables only the missing rules whose `applies_to` lies within the file's platforms. Today, importing the Ubuntu file that way would disable all 71 Debian rules. Once rules for more than one distribution exist, `DISABLE_MISSING` is **refused** for a file without `platforms`, with the reason in the preview. A rule entry with no `versions` ("every release") is never within a single-release platform, so it is never disabled by such an import.
- **Results for rules that cannot apply** (review of #395, 2026-12-07; built in #406, [UB-CIS-SKIP](../backlog/specs/ub-cis-skip.md)). The evaluator used to store a `not_applicable` result, and a history row, for every host and every rule of the other distribution. **It now stores no result and no history row where a rule's `applies_to` cannot match the host's os** (os known, no entry naming its id with its version or with no versions). This amends P2-S06's "one result per host and rule": there is one per host and rule that can apply, and a host whose os is unknown still gets one for every rule.
  - **Readers derive the rest** from the host's os and whether it has sent a config report, as the evaluator would have stored it (`CisEvaluation.derived`): not applicable, or not evaluated when the rule is disabled or the host has sent no report. So `CisCompliance`'s five counts still add up to the number of rules, and every pass rate is unchanged (they never counted not applicable). Not applicable comes only from a host's platform not matching `applies_to`: a host the rule can apply to that has no row has not been evaluated for it yet (a new rule, a widened `applies_to`, a run not finished or failed) and reads as not evaluated, never not applicable. So the rules list and a version page count the fleet's hosts per platform (`CisPlatformCounts`, review of #412; since #415 from per-rule fleet counts the database keeps, [ADR 0037](0037-per-rule-fleet-counts.md)), the list says "Not evaluated yet on N hosts" rather than "passes on all" while any are left, and the operator API decides `evaluated` from stored rows (a host that reported but was never evaluated stays `evaluated: false`, with nulls). In the steady state every reader reads as before: a spec reproduces the old evaluator's rows and compares every page and read with and without them. A stored row, where one is left, always wins over the derived result.
  - **When a rule stops applying** (the host's os changed, or `applies_to` was edited), its row is deleted, and the history keeps a change to the derived result only where the row held a real result (pass, fail, not readable).
  - **Chunks** are sized by the rules one platform can have (73 with both starter files: 13 hosts a chunk), not by every rule (144: 6 hosts).
  - **Existing rows** are deleted by migration `20261208406001`, in batches of 50 hosts that lock their hosts `FOR UPDATE SKIP LOCKED`, for at most 5 s at container start (it is downtime); `CisStaleResultsPruneJob` deletes the rest in the background, and `bin/rails rules:prune_stale_results` does the same by hand. A row left behind reads exactly as the derived one.
  - **Measured** at 100,000 hosts with `script/benchmark/ub_cis_skip.rb` (#412): `bin/benchmark seed --hosts 100000 --package-hosts 100`, every even host given Ubuntu 26.04's os-release (until UB-SEED, #401), both starter files (144 rules); a 2-CPU container shared with other work (load 1 to 4), PostgreSQL 16 with 512 MB of shared buffers. Before is the code without this change, on the same database. The ratios are the result; absolute times are rough, and a million hosts' worth would not fit in memory the way 100,000 do, so linear extrapolation is an estimate only. A million-host run waits for UB-SEED and UB-ACCEPT.

    | | Before | After | After / before |
    |---|---|---|---|
    | `cis_results` | 14,400,144 rows, 3.26 GB | 7,200,071 rows, 1.57 GB | 0.50 rows, 0.48 size |
    | History rows written by a first evaluation of every host | 14,400,144 | 7,200,071 | 0.50 |
    | Hosts a chunk (`chunk_cap`) | 6 | 13 | 2.2 |
    | First evaluation of every host | 3,372 s (33.7 ms a host) | 1,468 s (14.7 ms) | 0.44 |
    | Re-evaluation with nothing changed, 5,000 hosts | 21.5 ms a host | 9.4 ms | 0.44 |
    | Rules list counts (`RuleList#all_rows`, median of 5) | 1,567 ms | 2,845 ms | 1.8 |
    | A version page's "results use it" count | 527 ms | 622 ms | 1.2 |
    | Deleting the old rows (`CisEvaluation::StaleRows`) | | 7,200,073 rows in 351 s; a 50-host batch holds its hosts 198 ms (median), 443 ms at most | |

    The rules list is slower because it now reads each host's platform (a non-parallel CTE over the fleet's inventories) and groups the stored rows by it, so that only a platform the rule cannot match counts as not applicable; it was already a full scan of `cis_results` per view. [UB-CIS-COUNTS](../backlog/specs/ub-cis-counts.md) (#415, [ADR 0037](0037-per-rule-fleet-counts.md)) keeps per-rule fleet counts in the database, written by triggers as appended deltas and folded every minute, so neither view scans results any more: the rules list in milliseconds at 100,000 hosts, flat in fleet size (measured in that spec). They count from `cis_results` as above only while the upgrade's backfill or a rebuild runs.

    Importing a release file now costs the hosts of other releases nothing but reading their os, so the cost no longer grows with the number of supported releases.
- **Facts.** The starter set reuses the fact manifest. Differences the spike checks: `sudo-rs` reads `/etc/sudoers` (its file-permission rules still apply); SSH may be started by a socket unit, in which case `ssh.service` reads as `disabled` or `indirect` while `ssh.socket` is enabled (the SSH service rules read the units that exist); the host firewall is usually `ufw`, and `firewall.backend` already reports it.

### 8. Agent changes

| Area | Change | Debian behaviour |
|---|---|---|
| Install preflight (`agent/src/install/preflight.rs`) | Accepts exactly `debian 13` and `ubuntu 26.04` on x86_64. Anything else fails with "fleet-agent supports Debian 13 and Ubuntu 26.04 LTS on x86_64 (DEC-01, DEC-36)", naming what it found, and changes nothing | Unchanged |
| Certificate store | `/etc/ssl/certs/ca-certificates.crt` from `ca-certificates`, the same path on Ubuntu; checked by the VM test | Unchanged |
| Unit and sandbox | The same units. The VM test checks that the unit's `systemd-analyze security` exposure stays at most 1.9 and that the agent starts under Ubuntu's AppArmor defaults with no profile of its own | Unchanged |
| Inventory | Unchanged fields. `reboot_required` stays `true` or `null`, never `false` (decided here 7) | Unchanged |
| Packages | dpkg-query, unchanged. Snap packages are outside dpkg, so the agent reports how many snaps are installed (evidence below) | Unchanged |
| Evidence (new config facts, FR-2.1's manifest) | `pro.attached` and `pro.services` (from the Pro client's public status file only, no network call; the reader never opens the client's `private/` directory, which holds the machine token; UB-SPIKE confirms the paths), `livepatch.state`, `snaps.count`, `apt.sources` (suites, components and hosts from `sources.list` and `sources.list.d`, deb822 included), `apt.vendor_packages` (installed packages whose exact version is offered by an allow-listed vendor repository, read from that repository's own index files under `/var/lib/apt/lists/`), `needrestart.mode` (the **effective** mode, below), and `kernel.metapackage`. All read-only, with no new privilege; unreadable is reported as unreadable with a reason (FR-2.1) | `apt.sources` and `apt.vendor_packages` are reported on Debian too (decision 10); the other facts are `not_applicable` |
| `apply_package_updates` (`agent/src/tasks/apply_updates/apt.rs`) | The same apt vectors. **Two controls against needrestart's restarts** (decision 5): `NEEDRESTART_SUSPEND=1` on the upgrade step's unit, so the apt hook does not run needrestart at all (the man page: "the apt-get(8) hook will not run needrestart"), and `$nrconf{restart} = 'l'` on the image (B6). `NEEDRESTART_MODE=l` stays in the fixed environment, but it is not relied on: Ubuntu mode is the hook's `-m u`, and a report on LP #2068543 says the variable had no effect there. The agent's own `needrestart -b -r l` step is a direct call, not the hook, so it still runs and still lists the services on old code. **The VM test:** a service whose own package is not upgraded, but which maps a library that is, keeps its PID with needrestart in Ubuntu's default mode, and needrestart's list names it. Packages' maintainer scripts may still restart their own daemons, as on Debian (threat model Q6). **Phased updates** never appear as `Inst` lines, so the held-back reader, which reads only those, misses them today; the agent parses apt's "deferred due to phasing" block from the upgrade's output, from a captured 26.04 fixture, and reports them in `packages_held_back` with the reason `phased`. Ubuntu's origins (`Ubuntu:26.04/resolute-security`) are read like Debian's | `NEEDRESTART_SUSPEND=1` on the upgrade step there too, where it changes nothing (Debian has no Ubuntu mode). Phased-update parsing finds none |
| `restart_service` | Nothing changes. Socket units are **already refused by the name check**: only names ending in `.service` are accepted (`agent/src/tasks/restart_service.rs`), and `ssh.socket` is refused as `invalid_params`. A test pins that reason on Ubuntu, so nobody adds `.socket` handling | Unchanged |
| Self-update (ADR 0018) | Unchanged: the same signed binary, side-by-side versions, supervisor and rollback. The VM test runs an update and a forced rollback on Ubuntu 26.04 | Unchanged |
| Library scan, listeners | Unchanged: `/proc`, dpkg's file lists, and kernel 7.0 is above the scan's 5.14 floor. 26.04 ships more AppArmor profiles than trixie, so the VM leg confirms that the scan still reads `/proc/<pid>/maps` of AppArmor-confined listeners. A process whose maps a profile hides is reported as unreadable, never as a listener that loads nothing, so N5 is not silently skipped | Unchanged |

**The effective needrestart mode.** On a stock 26.04 VM the restart key is commented out, and automatic restarts come from `-m u` in `/etc/apt/apt.conf.d/99needrestart`, so reading only the configuration files would give the wrong answer. The agent reports:

1. the explicit `$nrconf{restart}` from `needrestart.conf`, then `conf.d/*.conf` in needrestart's reading order, the last one set winning;
2. otherwise `ubuntu_auto` when the apt hook passes `-m u`;
3. otherwise upstream's default `i`;
4. `absent` without needrestart, and unreadable when a file cannot be parsed.

UB-SPIKE commits a fixture for each case.

**CI:** `agent-vm.yml` gains a Ubuntu 26.04 leg on a GitHub-hosted `ubuntu-24.04` runner, as Debian's leg runs. The repository is public, so standard hosted runners cost nothing and do not count against the account's minutes. The workflow runs on `pull_request`, and a self-hosted runner on the LAN must never run a public repository's pull request code.

### 9. The op-works baseline

op-works builds the hardened Ubuntu image. These are the assumptions this design makes about it. Each has evidence and a deviation code, so a host built otherwise, or changed after first boot, says so. What op-works sets for each, with the facts and codes as built, is in [ubuntu-image.md](../operations/ubuntu-image.md) (UB-HANDOFF, #404). The baseline lives in a file, `config/baselines/ubuntu-26.04.yml`, which the server checks at boot, so changing it is a reviewed data change.

| # | Baseline | Why | Evidence | Deviation code |
|---|---|---|---|---|
| B1 | Ubuntu 26.04 LTS server, amd64, systemd | DEC-01, DEC-36 | inventory `os`, `architecture` | Install refused; an upgraded host is "not in the fleet profile" |
| B2 | GA kernel, flavour `generic` (`linux-generic`, or `linux-virtual` if op-works' build uses it; UB-SPIKE records which), no `-hwe-` metapackage | The applicability table knows it; HWE rolls to new series (decided here 5) | `kernel_version`, `kernel.metapackage` | `kernel_track_hwe`, keyed only on a `-hwe-` metapackage; `kernel_not_matched` when the running kernel is unknown |
| B3 | apt suites `resolute`, `resolute-updates` and `resolute-security`, components `main`, `restricted` and `universe`, from the Ubuntu archive or its mirror. **Plus the named vendor repositories the baseline file allow-lists** for op-works' service roles (decision 7), for example Docker's and PostgreSQL's PGDG. No `-backports`, no `-proposed`, no PPA, and no other repository. op-works installs from main where it can | Ubuntu's data covers Ubuntu's archive only; backports cannot be identified (section 5); universe gets fixes only through Pro (section 5) | `apt.sources`, `apt.vendor_packages` | `apt_sources_outside_baseline` for any other repository, naming the suites and hosts. An allow-listed vendor repository is not a deviation; its packages are shown as "vendor, not tracked" and counted in `vendor_packages_untracked` |
| B4 | **Ubuntu Pro allowed, ESM only: esm-infra and esm-apps both enabled; no Livepatch** (Amendment 1, owner 2026-12-08; it replaces "No Ubuntu Pro, no Livepatch" of 2026-12-07). Pro is optional: op-works may attach it when it configures a VM, at provision time, never in the image | With both services every Pro fix in an ESM pocket is installable, so the host is matched on `+pro`; a fix from a non-ESM pocket is not, and stays N3 (Amendment 1, A1). Livepatch ships only as a snap, and B7 purges snapd. The token never enters an image or fleet-cmdb (U4) | `pro.attached`, `pro.services`, `livepatch.state` | `pro_services_incomplete` (Pro attached without `esm-infra` or `esm-apps`, naming each missing service); `livepatch_active` (shown, never credited, decided here 3). A host without Pro is not a deviation |
| B5 | `unattended-upgrades` installed and enabled for `-security`, `Automatic-Reboot` false: Ubuntu's default | Security fixes land within a day without an operator | existing facts `auto_updates.installed`, `auto_updates.enabled` | `auto_updates_off` (and the CIS-aligned rule fails) |
| B6 | needrestart in list mode: `$nrconf{restart} = 'l'` in `/etc/needrestart/conf.d/` (decision 5) | Otherwise Ubuntu mode restarts, after the next `unattended-upgrades` run (B5, daily), every service still mapping replaced libraries, including those the agent's task left listed, at a time no operator chose. The explicit setting is what LP #2068543's fix honours. It also keeps `services_needing_restart` meaningful, as on Debian | `needrestart.mode` (effective, section 8) | `needrestart_not_list` when the effective mode is anything but `l` (`ubuntu_auto` included) |
| B7 | No snaps (snapd purged) | Snap packages are invisible to dpkg, so their flaws would go unseen | `snaps.count` | `snaps_installed` with the count |
| B8 | AppArmor enabled (Ubuntu's default); no AppArmor profile for the agent | The systemd sandbox confines the agent, as on Debian | CIS-aligned rule | A CIS-aligned failure, not a baseline caveat |
| B9 | Phased updates left at Ubuntu's default (the update task holds every phased update until fully released: Amendment 2) | Security updates are never phased | none needed | none |
| B10 | The fleet agent installed through op-works' opt-in, as today | ADR 0033, op-works | enrollment | none |

**Debian hosts** (decision 10) have one baseline item only, their package sources: B3's rule with Debian's suites (`trixie`, `trixie-updates`, `trixie-security`, and `trixie-backports`, which Debian's matching supports), its components, and the vendor repositories allow-listed for Debian, in `config/baselines/debian-13.yml`. They carry `apt_sources_outside_baseline` and `vendor_packages_untracked` as Ubuntu hosts do, and none of the other codes.

**When evidence is missing** (an older agent, an unreadable fact), the deviation is reported as "not known", never as "matches the baseline" (section 10). The baseline is evaluated by fixed server code from the latest config snapshot. It is not a CIS-aligned check, so it changes no pass rate. As built (#388): the codes are worked out when they are shown, so an expired contract or an old report shows without a new snapshot; a host with no enabled source of security updates never matches, on both distributions (`security_source_missing`); only whether a host matches, deviates or is not known is stored, for the fleet list's filter. A config report over 3 days old is "not known" too (owner, 2026-12-22).

### 10. Honesty rules

1. **Not in the profile is not "no findings".** An interim or other-LTS Ubuntu host is "not evaluated" with the reason, as today.
2. **A fix only in Ubuntu Pro is Needs attention (N3), not Fix available**, on a host without Pro evidence or without the ESM service whose pocket carries it (Amendment 1), and is not hidden: the reason and a count say a Pro fix exists (decision 6).
3. **No Ubuntu triage data** (never imported, turned off, stale) disables the rules that need it (F2, I3, I4, N3, L4), which is more cautious; stale data is still used (ADR 0032 point 4). The tier says "not checked against Ubuntu's triage".
4. **An unknown kernel gets no kernel rule and a caveat.** `kernel_not_matched` (host scope) on the host tab, the tier and the operator API's compliance read.
5. **dpkg and the distribution's archive only.** A host with apt sources outside its distribution's allow-list, or with packages from an allow-listed vendor repository, carries `apt_sources_outside_baseline` or `vendor_packages_untracked` beside its counts, on Debian and Ubuntu alike (decision 10); a Ubuntu host with snaps carries `snaps_installed`: "packages from these sources are not checked" or "vendor, not tracked".
6. **Unreadable evidence is unknown.** A baseline fact that cannot be read gives `baseline_unknown`, never a clean result.
7. **Livepatch is never credited.** `livepatch_active` is shown; K1 and K2 still ask for the reboot.
8. **Per-distribution freshness.** Data sources, the Risk page and the operator API's fleet caveats (`advisory_data_stale`, `tracker_data_stale`) are computed from the sources the host's own ecosystem uses, so a stale Debian tracker never marks a Ubuntu host, and the reverse. Fleet totals that mix distributions say how many hosts of each, with each one's data date.
9. **A refused or oversized record is an error on Data sources**, counted per ecosystem; the host tier says "not fully checked" while the last full import of its ecosystem had any.
10. **The operator API** gains the host caveat codes above (`kernel_not_matched`, `snaps_installed`, `apt_sources_outside_baseline`, `vendor_packages_untracked`, `pro_services_incomplete` (Amendment 1; it replaced `pro_attached`, which was never served), `pro_contract_expired` (Amendment 1, owner 2026-12-08 on #418), `livepatch_active`, `auto_updates_off`, `needrestart_not_list`, `kernel_track_hwe`, `baseline_unknown`, and `distribution_not_in_profile` from the once-over), and the host and compliance reads gain `distribution` (decision 9, UB-API). ADR 0033 already makes a tool treat an unknown code as "not accepted", so adding codes is safe.

### 11. Threats

The rows are U1 to U11 in [the threat model, section 6.12](phase-3-threat-model.md#612-ubuntu-2604-lts-adr-0036). In short:

- A tampered Ubuntu feed is bounded as Debian's (U1), and VEX can move buckets, never states (U2).
- Decompression bombs are capped (U3).
- No Pro token is ever in an image or in fleet-cmdb (U4). Since Amendment 1, op-works attaches Pro at provision time.
- A wrong kernel classification fails toward "no kernel rule" (U5).
- A spoofed distribution or Pro claim misleads only about that host (U6, U7).
- Ubuntu's needrestart must not restart services during the update task: `NEEDRESTART_SUSPEND=1` on the upgrade step plus list mode on the image (U8). With the image off list mode, `unattended-upgrades` restarts services on its own schedule (U9).
- A hostile vendor repository's index file is read with caps, by names the manifest builds, never a server-given path, on Debian and Ubuntu hosts (U10; plan once-over, decision 10).
- A host outside the fleet profile never passes a compliance gate on empty CIS counts: it carries `distribution_not_in_profile` (U11; plan once-over, decided by the owner 2026-12-07).

### 12. Scale (a million hosts)

- **Matching** grows with distinct chunks, as ADR 0028 says. A mixed fleet adds Ubuntu's distinct chunks, and the Pro profiles a verdict set for each Pro key the fleet's hosts use, for the chunks those hosts use. Baseline Pro hosts all use `+pro`; `+pro-infra` and `+pro-apps` exist only for deviating hosts (Amendment 1). No per-host matching is added.
- **Imports** are two feeds under one lock. A Ubuntu import's run follows ADR 0034: only hosts on sets with Ubuntu verdicts that changed. Ubuntu's kernel advisories change often, as Debian's do, and the bound already keeps a text-only change from re-matching anyone.
- **The triage source** is one document a refresh, staged with `COPY` and replaced per release in one transaction (P2-S16). Its changes feed the daily coalesced re-triage (`TriageSignalChange`, kind `tracker`, now with the tracker name), so a churny day is still one pass.
- **Pages** keep a fixed number of statements:
  - the fleet list's distribution filter reads the summary's copy through an index (UB-DASH);
  - the host tab's Pro-fix count is a summary column recounted by ADR 0026's triggers;
  - baseline deviations are columns of the host statement, not a per-view scan.
- **Measured before acceptance:** UB-MATCH runs `bin/benchmark` with a fleet seeded by UB-SEED of 100,000 hosts, half Debian and half Ubuntu, with about 4,000 findings per host (VT-M6). It records a full Ubuntu match, an import run for one changed kernel advisory, and the fleet list and Risk page statements and times, against the same numbers for a Debian-only fleet.

## Decided by the owner (2026-12-07)

No blocking decision remains. Decisions 1 to 4 were the recommended options; 5 to 8 followed the review of PR #378.

1. *Replaced on 2026-12-08 by [Amendment 1](#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08) (Pro allowed, ESM only). The text accepted on 2026-12-07 follows.* **Ubuntu Pro:** no Pro on the images (B4). Pro-only fixes are named and counted apart, never Fix available. A host that reports Pro attached is a deviation, matched on a Pro profile once UB-PRO is built. Rejected: Pro on every image (a token in the image pipeline, and the free tier covers 5 machines), and ignoring Pro data (it would hide that a fix exists).
2. **Feeds:** OSV plus Ubuntu's VEX data, falling back automatically to OSV alone if UB-SPIKE finds VEX unusable. Rejected: OVAL (a second format and binary-level matching) and the paged Security API.
3. **Fleet view:** one fleet and one triage view for Debian and Ubuntu, with the distribution shown and filterable and freshness per distribution. The parity table in section 5 must stay complete.
4. **Egress:** fetch directly; the owner adds `security-metadata.canonical.com` to OPNsense. Its OSV half is superseded by decision 8.
5. **needrestart:** both controls. The image sets `$nrconf{restart}='l'` (B6); the agent sets `NEEDRESTART_SUSPEND=1` on the upgrade step, and its own `needrestart -b -r l` still runs. A host whose effective mode is not list-only is a deviation (`needrestart_not_list`).
6. **Pro-only fixes:** on a host without Pro, Needs attention (N3), named as a Pro-only fix. *Widened by Amendment 1 (2026-12-08): also on a host without the ESM service whose pocket carries the fix, and for a fix from a non-ESM pocket on any host.*
7. **Repositories (B3):** named vendor repositories (Docker and PostgreSQL PGDG, decision 13) are allow-listed, and their packages are shown as "vendor, not tracked". Any other repository is a deviation.
8. **OSV source:** both OSV and VEX come from `security-metadata.canonical.com`, so both come from one publisher's snapshot.

Decisions 9 to 12 were taken on PR #394 (the plan once-over), the same day:

9. **Operator API:** `distribution` is added to the v1 host and compliance reads, as a new issue, `UB-API`. It is additive: the field is optional in the v1 schemas until UB-API serves it. Rejected: leaving it out (op-works knows the image it built, but not a VM that drifted from it), and a v2.
10. **Vendor-repository caveats on both distributions:** a vendor repository's packages are "vendor, not tracked" and counted in `vendor_packages_untracked` on Debian hosts as on Ubuntu hosts, "for example when Docker is present or installed from a vendor repository", with a per-distribution allow-list. Snap caveats stay Ubuntu-only.
11. **Defaults:** the 11 defaults under "Decided here" and the four under "Added by the plan once-over" are approved as written.
12. **UB-SPIKE** runs from the fleet-cmdb server or a homelab VM once OPNsense allows `security-metadata.canonical.com`.

Decisions 13 to 16 were taken on PR #394 the same day (second round):

13. **Vendor allow-list:** Docker (`download.docker.com`) and PostgreSQL PGDG (`apt.postgresql.org`) only. On both Debian and Ubuntu, any other repository is flagged (`apt_sources_outside_baseline`).
14. **Baseline-file PRs:** whoever changes the op-works image opens the matching fleet-cmdb baseline PR, linked from the op-works PR (UB-HANDOFF).
15. **UB-CIS (#395) may go ahead of** its blockers #380 (UB-PROFILE) and #381 (UB-AGENT-INSTALL).
16. **Off-profile hosts:** for a host upgraded in place to an unsupported release, the agent refuses the update and restart tasks. Inventory and findings keep working, with the "not in the fleet profile" caveat (UB-TASKS).

## Decided here (conservative; approved by the owner 2026-12-07, decision 11)

1. **Ubuntu `ignored` is N3 (Needs attention)**, not L4 as Debian's `<ignored>` is: VEX says "won't be fixed" without saying why, and Ubuntu uses it for end-of-life cases as well. If UB-SPIKE finds the reason in VEX, the explicit "minor issue" cases may move to L4 with the owner's OK. *UB-SPIKE (2026-12-08) found the reason only as free text (276 of 298 `ignored` statements for 26.04), never as a code, and it includes end-of-life cases: `ignored` stays N3 (owner, 2026-12-08).*
2. **Ubuntu `negligible` is never Ignorable.** It is L4 (Low risk), reached only after N1, N2 and N4. Debian's I5 has no Ubuntu equivalent.
3. **Livepatch is not credited; reboots are required.** K1 and K2 are unchanged and `livepatch_active` is shown. Crediting it would need Pro (decision 1), an import of LSN records, whose entries name kernel sources with a module pattern rather than a fix any package installs, and agent evidence of the applied patch level. Canonical also says Livepatch does not replace kernel updates. *Unchanged by Amendment 1 (2026-12-08):* Pro is now allowed, but ESM only; Livepatch stays outside the baseline (it ships only as a snap, and B7 purges snapd), `livepatch_active` stays a deviation, and kernel findings and reboot-needed stay until the new kernel boots.
4. **`LSN-…` records are skipped and counted**, not imported, and not counted as malformed.
5. **HWE kernels are a deviation** (`kernel_track_hwe`), not refused. An HWE kernel the tables know is matched normally; one they do not know gets `kernel_not_matched`. A new HWE series is added to the tables as a data change.
6. **CIS-aligned rules do not wait:** CIS Ubuntu Linux 26.04 LTS v1.0.0 is published. The UB-CIS builder needs a copy of the benchmark for the section references (owner item, met on 2026-12-07).
7. **`reboot_required` stays `true` or `null`, never `false`**, on Ubuntu too, until the VM test shows that every kernel, libc and dbus upgrade on 26.04 writes the flag. A later issue may report `false` then. *Measured by UB-SPIKE's VM half (2026-12-22, Ubuntu's cloud image): from a root shell all three write it, but in the update task's unit `libc6` does not, since its script asks `ischroot`, which the unit's mount namespace answers with yes (as in Amendment 2). So the default stands; [#487](https://github.com/hostilecity/fleet-cmdb/issues/487) follows it up.* *Since #487 the agent finds a replaced libc6 itself, on both systems, and reports `true` for it whether or not the flag was written. No flag and no replaced libc6 is still `null`.*
8. **The update task keeps DEC-16 unchanged on Ubuntu**: no security-only scope, no `dist-upgrade`, and phased updates are not forced (`Always-Include-Phased-Updates` is not set). The only change is decision 5's `NEEDRESTART_SUSPEND=1` on the upgrade step.
9. **USN records are imported** beside `UBUNTU-CVE-…` records, as DSA and DLA records are for Debian, so both distributions count findings alike.
10. **The milestone has no gate and does not gate Phase 3**, like the Operator API milestone. Its issues build on the Phase 2 and 3 code already on `main`.
11. **The baseline is a file in fleet-cmdb** (`config/baselines/ubuntu-26.04.yml`, and since decision 10 `config/baselines/debian-13.yml` for Debian's package sources), not read from op-works. op-works' image build should keep to it; a mismatch shows as deviations on its first host.

### Which issues each default affects

All are decided (decision 11), so none is an open question. Each spec's "Open questions" section names the defaults it builds on.

| Default | Issues |
|---|---|
| 1. `ignored` is N3 | UB-TRIAGE-RULES (UB-SPIKE records whether VEX gives a reason) |
| 2. `negligible` is never Ignorable (L4) | UB-TRIAGE-RULES |
| 3. Livepatch not credited | UB-KERNEL, UB-AGENT-EVIDENCE, UB-DEVIATIONS, UB-PRO |
| 4. `LSN` records skipped and counted | UB-OSV (UB-SPIKE measures their share) |
| 5. HWE kernels are a deviation | UB-DEVIATIONS, UB-KERNEL, UB-AGENT-EVIDENCE, UB-AGENT-INSTALL, UB-HANDOFF |
| 6. CIS-aligned rules do not wait | UB-CIS (its owner item, the benchmark copy, was met on 2026-12-07) |
| 7. `reboot_required` never `false` | UB-AGENT-INSTALL, UB-TASKS (UB-SPIKE records the flag's behaviour) |
| 8. DEC-16 unchanged on Ubuntu | UB-TASKS |
| 9. USN records imported | UB-OSV, UB-MATCH, UB-CVE-IDS |
| 10. No gate | the whole milestone (UB-SPIKE starts at once; UB-ACCEPT's delivery note) |
| 11. The baseline is a file in fleet-cmdb (one per distribution since decision 10) | UB-DEVIATIONS, UB-AGENT-EVIDENCE, UB-HANDOFF |
| Once-over 1. `distribution_not_in_profile` | UB-DEVIATIONS, UB-TASKS (the refusal's caveat) |
| Once-over 2. The chip per tracker | UB-TRACKERS (Debian's only on Debian hosts), UB-TRIAGE-SOURCE (Ubuntu's), UB-MOCKUP |
| Once-over 3. (withdrawn by the split into UB-TRACKERS and UB-TRIAGE-SOURCE) | none |
| Once-over 4. No preselected distribution on the rule form | UB-NEUTRAL, UB-MOCKUP |

## Added by the plan once-over (2026-12-07; approved by the owner the same day, decision 11)

The once-over checked every page, API, job, tool and document for what Ubuntu needs (owner decision 3, and the owner's "I want a unified view regardless of the distro", 2026-12-07). These defaults follow from it:

1. **A host outside the fleet profile carries `distribution_not_in_profile`** on both parts of the operator API's compliance read (UB-DEVIATIONS). Without it, such a host's CIS part reads as evaluated with every rule `not_applicable` and `failed` 0, which a gate would pass (honesty rule 1). Adding a code is safe under ADR 0033.
2. **The Vulnerabilities tab's triage chip follows the host's tracker** (UB-TRACKERS, UB-TRIAGE-SOURCE): Debian hosts keep "Debian: no security update planned"; Ubuntu hosts get "Ubuntu: fix deferred or not planned" (`deferred`, `ignored`). Its words are approved with UB-MOCKUP.
3. *Withdrawn by the review of #394.* It kept UB-TRIAGE-SOURCE open under option B of decision 2 because that issue also held the per-tracker freshness. That part is now UB-TRACKERS, so under option B UB-TRIAGE-SOURCE is simply closed as not planned.
4. **The new rule form preselects no distribution** (UB-NEUTRAL); today it preselects Debian 13. The operator picks one, and the preview refuses a rule without one.

## Amendment 1: Ubuntu Pro allowed, ESM only (owner, 2026-12-08)

**The owner's decision (2026-12-08):** "i decided to allow enabling PRO, so we should support that in our agent". The same day the owner added that op-works' Pro VMs are **ESM only, with no Livepatch**: Livepatch ships only as a snap, and the Ubuntu image purges snapd (B7). This replaces decision 1 and baseline B4 as accepted on 2026-12-07. Their earlier text is kept, marked as replaced, so the history stays readable.

Decided by the owner (2026-12-08):

1. **Pro is allowed, ESM only.** op-works may attach Ubuntu Pro when it configures a VM. B4 is now "Ubuntu Pro allowed, ESM only: esm-infra and esm-apps both enabled; no Livepatch." A Pro-attached host with both services matches the baseline, so it is no longer a deviation.
2. **Both ESM services, or a deviation.** A Pro-attached host matches the baseline only with both `esm-infra` and `esm-apps` enabled. A host with only one of them carries **`pro_services_incomplete`**, and the host page names the missing service. Fixes from the missing service's pocket stay N3, named, as UB-PRO already said ("No security fix for this host without esm-apps", for example).
3. **Livepatch stays outside the baseline.** `livepatch_active` stays a deviation, as before. Kernel handling is unchanged (decided here 3): Livepatch is never credited, and kernel findings and reboot-needed stay until the new kernel boots. The reason: Livepatch ships only as a snap, and B7 purges snapd. A host with Livepatch therefore also carries `snaps_installed`.
4. **No token in an image or in fleet-cmdb (U4 holds).** op-works attaches Pro at provision time. The agent's evidence is unchanged: `pro.attached` and `pro.services` come from the Pro client's public status file only, with no network call, and the reader never opens the client's `private/` directory.

**UB-SPIKE's answer on pockets (2026-12-08).** The pockets can be read from the purl's `distro` qualifier. Under `Ubuntu:Pro:26.04:LTS` the archive had 2,487 records (697 with a fixed `Ubuntu:Pro:26.04:LTS` entry and no fixed `Ubuntu:26.04:LTS` entry; 749 per record and source package) and `distro` values `esm-apps/resolute` 2,526 and `resolute` 12. It had no `esm-infra/resolute` entry yet: main is in standard maintenance until May 2031. Availability read "Available with Ubuntu Pro" 741 times and "Livepatch subscription required" 12 times. Draft PR #407 records the spike's results; this amendment only uses them. So section 3's per-pocket profile keys apply: `+pro` (both services), `+pro-infra` and `+pro-apps` (one service, a deviation).

Decided here (conservative; approved by the owner on 2026-12-08):

- **A1. A Pro entry whose pocket is not an ESM pocket is never the host's fix.** The 12 `distro=resolute` entries are the 12 needing a Livepatch subscription: UB-SPIKE confirmed record by record that they are the entries of `LSN-0121-1`, `LSN-0122-1` and `LSN-0123-1` (four each), which UB-OSV skips (decided here 4). They name no ESM pocket; an entry with no `distro` qualifier is treated the same. On every profile they are kept as a Pro fix the host cannot install: N3, with their own reason ("Fixed only outside the ESM services this fleet allows (X)", UB-TRIAGE-RULES), never F1 and never F2. An ESM-only host cannot install them, and Livepatch is never credited. They are Livepatch-only kernel fixes, and K1 and K2 take kernel packages first, so this reason could appear only where no kernel rule applies; while LSN records are skipped it has no data to act on.
- **A2. `pro_attached` is dropped, not kept as an "informational" caveat.** Every code in the operator API's compliance read keeps meaning "a reason you must review". An informational code would invite tools to accept a class of codes, which weakens ADR 0033's rule that an unknown code is not accepted. `pro_attached` was never served (UB-DEVIATIONS, #388, is open), so no tool depends on it. The new `pro_services_incomplete` is a host code, and a tool that does not know it refuses the host. `livepatch_active` is unchanged. The Pro state itself (attached, services) is shown in the host page's Baseline panel only. It is not added to the operator API: that would be an additive v1 field, which is the owner's call. **The cost, stated (review of #416):** the operator API then carries no Pro signal at all. A host whose results rest on Pro data, a spoofed Pro claim included, looks to a tool exactly like a host without Pro. That is accepted: op-works knows which VMs it attached, and a false claim is equivalent to a VM lying about its packages (V2, U7).
- **A3. One code, not one per service.** `pro_services_incomplete` is one code, as `snaps_installed` is. The facts stored with the deviation name the missing service or services, and the host page shows them. The API gives the code only.
- **A4. Pro attached with no ESM service enabled** is `pro_services_incomplete`, naming both. The host stays on the standard profile, as UB-PRO already said.
- **A5. Pro attached but `pro.services` unreadable** gives `baseline_unknown`, and the host stays on the standard profile. No Pro fix is credited without evidence of its service (honesty rule 6).

**Expired contracts (decided by the owner on 2026-12-08, on #418; the open question of the review of #416, closed).** An expired Pro contract is treated as **no ESM service**:

- If the Pro client's public status file carries the contract's expiry date, the agent reports it as `pro.contract_expires` (a date, not a secret, so U4 holds; it never opens `private/`). A date in the past means the host has no ESM service: it is matched on the standard profile `Ubuntu:26.04:LTS`, so its Pro fixes return to N3 ("No security fix for this host without Ubuntu Pro"), whatever `pro.services` still lists.
- The host gets the host code **`pro_contract_expired`** (proposed on #418 as the better-named code the owner asked for, and built in #499; it says why, where `pro_services_incomplete` would say a service is missing that the file still lists as enabled). It follows A2 and A3: a reason a tool must review, one code, with the expiry date in its facts.
- The date is compared with the server's clock each time the host's baseline is evaluated, on every config report, not only on a changed snapshot, so a lapse is seen within one config report interval (6 hours by default) without a new fact.
- A status file with no expiry date changes nothing above: the services decide. *Changed by the owner on 2026-12-22 ([Amendment 4](#amendment-4-when-an-esm-fix-clears-a-version-and-what-counts-as-current-pro-evidence-owner-2026-12-22), point 4): this also said so of a date the reader cannot parse, and such a host now does not count as Pro.* The Pro state line says "Contract expiry is not checked" (`baseline_unknown` only when the date is present but unreadable, as A5).
- What the public status file shows for an expired contract, and whether it carries the date, is confirmed on UB-SPIKE's VM checklist (an expired-contract capture, asked on #407). Until then, every Pro state line says "Contract expiry is not checked yet".

## Amendment 2: phased updates held until fully released (owner, December 2026)

**Approved by the owner in December 2026, with [#436](https://github.com/hostilecity/fleet-security/pull/436) (merged 2026-12-14).** Written by UB-TASKS in that PR, after its Ubuntu VM leg.

1. **What was found.** In the update task's transient unit, apt does not phase. Any property that gives the unit its own mount namespace (`PrivateTmp=`, `InaccessiblePaths=`, `ProtectKernelLogs=`, which C11 and the privilege table need) makes apt treat itself as in a chroot and include every phased update. The task would then install phased updates early, against decided here 8.
2. **The change.** The task's upgrade and simulation set `APT::Get::Never-Include-Phased-Updates=true`. A phased update is held back and reported phased (`packages_phased`) on every VM until Ubuntu releases it to all machines. This replaces baseline B9's "left at Ubuntu's default", and section 8's row, for the task only. `unattended-upgrades` still phases per machine.
3. **Security is not held.** apt exempts a version from an archive whose name ends in `-security` before it reads `Never-Include` (`pkgDepCache::PhasingApplied`, `IsSecurityUpdate`). This covers `resolute-security` and ESM's `-security` pockets, and the VM leg pins it. Two cases remain:
   - (a) sources without the security pocket under its real suite name (B3's `apt_sources_outside_baseline`);
   - (b) a CVE fix shipped only as an update in `-updates`, which waits until phasing completes. If Ubuntu halts the phasing, it waits until a new upload.

   #453 makes the host page say so beside "fix available".
4. **Not chosen.** `-o Dir::Bin::ischroot=/bin/false` is a fixed argument that may restore per-machine phasing, since apt asks that program whether it runs in a chroot. It is unproven on apt 3.2. The other alternative was a weaker sandbox, which C11 rules out.

### Which issues the amendment affects

| Change | Issues |
|---|---|
| B4 replaced: Pro allowed, ESM only, no Livepatch | UB-DEVIATIONS (#388), UB-HANDOFF (#404), UB-ACCEPT (#393), FR-S.7 and AC-4.6 |
| `pro_services_incomplete` added; `pro_attached` dropped (A2, A3, A4); `livepatch_active` unchanged | UB-DEVIATIONS (#388), UB-MOCKUP (#398), UB-API (#405, which states that Pro is no part of `distribution`) |
| Expired contracts count as no ESM service; `pro_contract_expired`; `pro.contract_expires` read when present (owner, 2026-12-08, on #418) | UB-AGENT-EVIDENCE (#387), UB-DEVIATIONS (#388), UB-PRO (#389), UB-SPIKE's VM checklist (#407) |
| The evidence that feeds the new code (`pro.services`); no reader change | UB-AGENT-EVIDENCE (#387) |
| Per-pocket profile keys apply (UB-SPIKE); non-ESM pockets never the fix (A1); unreadable services (A5) | UB-PRO (#389), UB-PROFILE (#380), UB-MATCH (#383) |
| F2 and N3 for Pro fixes the host cannot install; the reasons for a missing service and a non-ESM pocket | UB-TRIAGE-RULES (#386), UB-PRO (#389) |
| Livepatch still not credited on Pro hosts | UB-KERNEL (#384) |
| `--pro-share` seeds hosts with both ESM services | UB-SEED (#401), UB-PRO (#389) |
| U4 and U7 reworded, with their residuals; no attach-token copy left on the VM | the threat model, section 6.12; UB-HANDOFF (#404) |

## Amendment 3: Pro-only entries open findings on the standard profile (owner, 2026-12-14)

**The owner's decision (2026-12-14, on PR #461, relayed by the lead):** "A Pro-only entry opens a finding on standard-profile hosts. If Pro has a fix, the finding is never fixable, never F1, and never a resolution. It shows the Pro fix beside it, and lands in N3 once #386's rules read it. Until #386, it must never be 'Fix available'. If Pro has no fix, it's an ordinary unfixed finding."

**Why.** Section 3's table read `Ubuntu:Pro:26.04:LTS` on the standard profile only for the Pro fix beside a standard verdict, on the assumption that a standard entry sits beside each Pro fix. The review of #461 measured UB-SPIKE's archive (2026-12-08, live records, LSN records left out), and that assumption almost never holds:

| Measure | Count |
|---|---|
| Live `Ubuntu:Pro:26.04:LTS` entries | 2,512 |
| …whose record also names the source under `Ubuntu:26.04:LTS` | 5 |
| **(record, source) pairs naming the source under `Ubuntu:Pro:26.04:LTS` and not under `Ubuntu:26.04:LTS`** | **2,507**, in 2,465 records, across **169 sources** |
| …with a Pro fix (`esm-apps/resolute`) | 737 |
| …with no fix | 1,770 |

The (record, source) count is the reproducible one: the verification of #461 imported the archive through the app and matched a host holding every 26.04 source, and this rule opened exactly 2,507 verdicts (737 with a Pro fix, 1,770 without), none with a fix, while no standard verdict changed. The first review's "2,353 (source, CVE) pairs, 583 with a Pro fix" counted per CVE instead, which depends on how a USN's CVEs are counted (2,343 and 573 counting `UBUNTU-CVE` ids only, 2,503 and 733 counting a USN's `upstream` ids too; 1,770 unfixed either way). The owner's decision quotes no count.

So every ESM-Apps (universe) package's flaws were hidden on a standard host: `ffmpeg` 240 pairs, `imagemagick` 203, `netty` 100, and so on. That broke section 5 ("never hidden"; "Universe, honestly") and honesty rule 2.

**The rule.** On a profile that reads a Pro ecosystem, a Pro entry for a source that the same advisory does not name under the profile's verdicts ecosystem is a verdict of its own:

1. Its ranges are read **without their fixed events**, so the version is affected whatever Pro has fixed: a Pro fix is never the host's fix, and installing it (an `~esm` version) never resolves the finding.
2. `fixed_version` is NULL, so the finding is never fixable, never F1, never a work item or quick win. With a Pro fix, `pro_fixed_version` and `pro_pocket` are kept beside it, as for a Pro fix beside a standard verdict; UB-TRIAGE-RULES (#386) makes it N3 with the Pro note. Until then it gets the base rules' bucket, never Fix available (no Ubuntu tracker data exists for F2 before UB-TRIAGE-SOURCE).
3. With no Pro fix, it is an ordinary unfixed finding, with no Pro note.
4. Where the advisory names the source under `Ubuntu:26.04:LTS`, the standard entry decides as before, and the Pro entry only adds its fix beside it.

**Cost.** One read of the Pro entries per slice of chunks, as before. A host gains a finding for each such pair its packages are in: about 200 for a host with `imagemagick`, none for one without ESM-Apps packages. On UB-SEED's mixed seed, where every Ubuntu package host holds 10 Pro-only sources, a Ubuntu package host has 4,480 open findings with this rule and 4,450 without it (UB-MATCH's PR).

**Issues it affects:** UB-MATCH (#383, built there), UB-TRIAGE-RULES (#386: N3 and `pro_fix_count` cover these verdicts), UB-PRO (#389: on a Pro profile such an entry is the host's fix when its pocket's service is enabled), UB-SEED (its simulated Pro-only records take the real shape).

## Amendment 4: when an ESM fix clears a version, and what counts as current Pro evidence (owner, 2026-12-22)

**Decided by the owner on 2026-12-22, on PR #498 (UB-PRO, #389), relayed by the lead.** Points 1 to 3 limit section 3's "the Pro entry decides", in the version the review of #498 proposed. Points 4 and 5 complete Amendment 1's "Expired contracts".

1. **What was found.** Followed to the letter, "the Pro entry decides" clears an affected package. `tomcat11` has four CVE records with both entries: fixed in `11.0.18-1ubuntu0.1~esm1` in `esm-apps`, and in `11.0.27~us1-0ubuntu1~26.04.1` in the standard archive. The standard archive's update `11.0.22-2ubuntu2~26.04.1` sorts above the ESM fix, and its standard entry says it is affected. `USN-8450-1` names `tomcat11` under Pro only, for the same CVEs.
2. **The rule.** On a Pro profile, when the Pro fix is marked as an ESM build (`~esmN` or `+esmN` anywhere in the version), the Pro entry clears only an installed version that is marked as one too. An unmarked version at or above such a fix is judged by the standard entry; with none, the finding stays open with no fix of its own, as on the standard profile (Amendment 3), and the triage rules decide its bucket. A Pro fix that is **not** marked is compared in normal version order. All 741 Pro fixes for 26.04 are marked today, and no standard version is. Older releases' ESM pockets also have unmarked fixes, mostly kernels and `openjdk` (the review counted 79,381 in `esm-infra` and 493 in `esm-apps`), and 26.04's may come to: a host that installed exactly such a fix must not stay open.
3. **The same for section 5's VEX rows.** On a Pro profile, for an installed version that is not marked, a `released` row of an ESM pocket at a marked version not above the installed one reads as no entry, so it never gives I4. A `not-affected` or `DNE` row of an ESM pocket carries no version, so it gives I3 to a marked version only. `released` at a newer version still gives F2.
4. **An expiry date that is there but cannot be read means the host does not count as Pro.** This changes Amendment 1's "the services decide" for that case only. It still holds when no date is given: the file has none, or the agent does not report the fact.
5. **When evidence and contracts lapse.** Pro evidence is old after 3 days without a config report, and the host is then matched on the standard profile. A contract counts as expired from 00:00 UTC on the day it names.

**Cost.** For a marked fix, points 2 and 3 can only leave a finding open, never clear one: a Pro host whose standard build has the fix keeps such a finding until Ubuntu's triage says so (I4). In the archives of 2026-12-08 that is one finding, `USN-8450-1` at `tomcat11` 11.0.27, which is I4.

An unmarked ESM fix, compared in normal order, can still clear a standard build that sorts above it although the standard entry says it is affected, which is the `tomcat11` problem again. No ESM fix for 26.04 is unmarked today.

## Alternatives considered

- **Treating Ubuntu as Debian** (Debian's data for Ubuntu hosts): wrong, since Ubuntu patches and versions its own packages.
- **Every Ubuntu LTS now** (22.04, 24.04): not asked for. The tables make each one a data change plus a decision.
- **Interim releases**: 9 months of support, and the owner excluded them.
- **A distribution-neutral source (NVD or CPE)**: ADR 0011 rejected it for false positives.
- **OVAL, or the Security API, instead of OSV**: see decision 2.
- **OSV from osv.dev's export** (`storage.googleapis.com`): no new egress, but a second exporter's copy of Canonical's data, possibly at another moment than the VEX file, so I3 and I4 disagreements would mean less (decision 8).
- **The Ubuntu VM leg on the self-hosted runner**: it would run fork pull requests' code on the LAN, beside production deployments.
- **`NEEDRESTART_MODE=l` alone**: not shown to stop Ubuntu mode (LP #2068543), so it is kept but not relied on.
- **Telling ESM from versions (`+esm`, `~esm`) instead of agent evidence**: an ESM version can stay on a host whose Pro was detached, and a non-Pro host would then be credited with a supported fix.
- **One rule file with both distributions in `applies_to`**: a rule has one benchmark reference, and the benchmarks' sections differ.
- **Matching on the agent**: against "server evaluates, agent reports".
- **An AppArmor profile for the agent**: more surface to maintain, and Debian's agent has none. The systemd sandbox is the confinement on both.
- **Separate fleets per distribution**: see decision 3.

## Consequences

- **What changes in code.** These Debian-specific places become tables or parameters:
  - `Ecosystems` gains rows and the `PROFILES` table, which `touches`, `restamp!`, `covering`, freshness and signed sources read.
  - `DebianTriage` becomes a tracker-keyed triage store, with Debian's import as one reader.
  - `VulnerabilityTriage::Base.release_for` and `cve_ids` take the distribution prefix from a table.
  - The applicability table gains companions.
  - The advisory refresh works per feed.
  - The installer's OS check takes a table.
  - The rules importer's `DISABLE_MISSING` is scoped to the file's platforms.
  - The config fact manifest gains the evidence facts.
- **New outbound destination:** `security-metadata.canonical.com`, for both Ubuntu feeds (decisions 4 and 8). Debian's feeds are unchanged.
- **One fleet view (decision 3)** is built across the milestone: the distribution filter and per-distribution totals on the fleet list, Compliance and Risk pages (UB-DASH), the mockups for every view (UB-MOCKUP), Data sources per feed and tracker (UB-OSV, UB-TRACKERS, UB-TRIAGE-SOURCE), freshness per tracker everywhere (UB-TRACKERS), reasons and notes that name the host's distribution (UB-TRIAGE-RULES), and no Debian-only words or defaults elsewhere, with a guard in `bin/ci` (UB-NEUTRAL). The operator API names each host's distribution (UB-API, decision 9), and vendor-repository caveats apply to both distributions (UB-AGENT-EVIDENCE, UB-DEVIATIONS, decision 10).
- **Attribution:** osv.dev lists Ubuntu's OSV data as CC-BY-SA 4.0, and Canonical publishes a `LICENSE` beside each tarball. Data sources names Canonical as the source, with the licence UB-SPIKE records, as it does for EPSS.
- **op-works** keeps the baseline in section 9. Anything it changes there must change `config/baselines/ubuntu-26.04.yml` in the same release, or every new host shows a deviation. The same holds for the package sources of its Debian image and `config/baselines/debian-13.yml` (decision 10).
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
- [needrestart(1), ENVIRONMENT: `NEEDRESTART_MODE`, `NEEDRESTART_SUSPEND`](https://dyn.manpages.debian.org/trixie/needrestart/needrestart.1.en.html)
- [LP #2068543: explicit restart mode ignored by Ubuntu mode; the fix](https://bugs.launchpad.net/ubuntu/+source/needrestart/+bug/2068543)
- [needrestart changes in Ubuntu 24.04 (the apt hook's `-m u`)](https://discourse.ubuntu.com/t/needrestart-changes-in-ubuntu-24-04-service-restarts/44671)
- [GitHub Actions billing: standard hosted runners in public repositories are free](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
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
