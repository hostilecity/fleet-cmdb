# UB-MATCH: Match Ubuntu hosts, with signed kernel sources and Pro fixes shown

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-S08: Matching on the standard profile

- A Ubuntu host's profile is `Ubuntu:26.04:LTS` (UB-PROFILE). Chunks are matched for it as for `Debian:13` (ADR 0028): verdicts and evaluations keyed by profile, and locks keyed `"Ubuntu:26.04:LTS:<chunk id>"`. The advisory packages read are those `Ecosystems::PROFILES` names for the profile.
- **Pro fixes.** `chunk_matches` gains `pro_fixed_version` and `pro_pocket` (the pocket from the purl's `distro` qualifier, which UB-SPIKE found readable on 2026-12-08: `esm-infra` or `esm-apps`; any other value, such as the 12 `resolute` entries, is stored as `other`, which no profile ever takes as the host's fix, ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08), A1; null only for an entry with no `distro` qualifier, which every profile treats like `other`: never the fix, N3). When the same advisory names the verdict's source under `Ubuntu:Pro:26.04:LTS` with a fix, they are stored there. A change to Pro data re-matches the standard profile's chunks through `touches` (UB-PROFILE), so a new stamp never leaves a stale `pro_fixed_version`. It is never `fixed_version`, never counts as fixable (VT-FIXABLE), and never resolves a finding. It is compared like any column by ADR 0034's change test, so a new Pro fix re-triages its hosts.
- **The host's fix** is the standard ecosystem's. A finding resolves only on the standard data, exactly as for Debian. An installed `~esm` or `+esm` version with no Pro evidence stays matched on the standard data (ADR 0036, alternatives).
- **Signed sources.** `config/signed_sources.yml` gains a `Ubuntu:` family with `linux-signed` mapped to `linux`, version rule `binary`, after checking UB-SPIKE's listing that the image's version is the kernel's (`7.0.0-22.22` from both). Any other signed source in the listing is either added with its reason or listed as left out with its reason, as the Debian rows are.
- **Not evaluated** cases are unchanged (`HostContext`).

**As built (#383).**

- **Where the pocket comes from.** The importer keeps it per entry, as `advisory_packages.pocket`, for every ecosystem a profile reads for Pro fixes (`Ecosystems.pocketed?`; today `Ubuntu:Pro:26.04:LTS`), and NULL elsewhere. When the entries naming one source disagree, or only some have a `distro` qualifier, it is `other`, never a fix (A1). A stored record whose Pro pockets differ from the incoming one (every Pro row stored before the column, which reads NULL) is written again once and its Pro sources count as changed, so their chunks are matched again with the pocket ([upgrades.md](../../operations/upgrades.md#ubuntu-verdicts-keep-their-pro-fix-and-signed-ubuntu-kernels-get-their-findings-383)).
- **Which Pro fix.** `pro_fixed_version` is the fix of the Pro range the compared version is in (a signed image's is its source's version), or, when it is in none (an installed `~esm` version at or above the fix) or cannot be compared, the Pro entry's own fix, so the Pro note stays on a finding the standard data keeps open. A Pro entry with no fix stores nothing. One read per slice of 200 chunks, and none for a profile that reads no Pro ecosystem, so Debian matching runs exactly the statements it ran before.
- **A profile reads its verdicts ecosystem.** Matching reads the advisories of `Ecosystems.primary(profile)`, so a `+pro` key reads `Ubuntu:26.04:LTS` as the table says; the standard keys are their own. Until UB-PRO makes the `pro` role decide, a `+pro` profile stores its Pro fix as `pro_fixed_version` too (no host has a `+pro` profile before UB-PRO).
- **A record naming the source only under Pro** (`USN-9386-1` as published: `node-postcss` under `Ubuntu:Pro:26.04:LTS`, no `Ubuntu:26.04:LTS` entry) opens no finding on the standard profile: ADR 0036's table reads Pro data only for `pro_fixed_version`. Whether such records exist without a standard entry in the CVE records for the same source is not measured (the build environment cannot reach Canonical's archive); raised for the owner's OK in #383's PR.
- **The upgrade** (`20261214383002`) queues one re-match of every chunk of the profiles reading `Ubuntu:26.04:LTS` (scope `all`), so chunks matched before it get the signed image's findings and their Pro fixes. No Debian chunk or host is touched.
- **Signed sources, checked:** the listing's only signed source is `linux-signed`, which builds `linux-image-<abi>-generic` and `linux-image-uc-<abi>-generic`, each at its kernel's own version (all 26 rows). `linux-meta`'s metapackages are not a signed template. Ubuntu's `shim-signed`, `grub-efi-amd64-signed` and `fwupd-signed` are outside the listing, so they get no row (`config/signed_sources.yml` says why).

**Re-match supersession (moved here from UB-KERNEL, review of #420).** Adding Ubuntu's `linux-signed` row is this issue's, so its must-fix is too. `EvaluationRun::Advisories.matching_scope` gives each supported profile the sources its own family's rows map (`SignedSources.sources(profile)`), plus every source no family's rows map (a row just removed, or an ordinary source: the family it mattered to is not known). `bin/rails vulnerabilities:rematch SOURCES=… PROFILE=…` takes one profile. So `SOURCES=shim` is Debian's only, and `SOURCES=linux` names both families. **A scope spanning both families is superseded only by a later re-match, never by an import** (imports are per feed); the run's code comment and the task's output say so. Specs: a Debian-only, a Ubuntu-only and a two-family re-match, each superseded as stated.

## UB-S09: Scale

- ADR 0034's runs need no change: the bound comes from one sequence for every import, and item 3 selects hosts on sets holding any chunk numbered above it, whatever its profile. So a Debian host is in a Ubuntu import's run only when its own chunks were re-matched after the bound (its own report in that window). The spec asserts that **no Debian chunk is re-matched because of the Ubuntu import**, and that a Debian host whose own report re-matched a chunk in the window is in the run, which is harmless.
- **Benchmark:** seed 100,000 hosts with UB-SEED's `--ubuntu-share 50`, half Debian 13 and half Ubuntu 26.04, with about 4,000 findings per host (VT-M6). Record:
  - a full Ubuntu match (distinct chunks, verdicts, time);
  - the run of one changed kernel advisory (hosts touched, time);
  - the statements and database time of the fleet list, the Risk page and a host's Vulnerabilities tab against a Debian-only seed of the same size.
  - Drop the benchmark databases afterwards.
- The number of statements per page is unchanged.
- **Quick wins** (plan once-over, 2026-12-07): `VulnerabilityQuickWins` groups by the finding's ecosystem, which for a Ubuntu host is its profile key, and reads the fixed version from `chunk_matches` of that profile, so a Ubuntu upgrade and a Debian upgrade of the same source are separate quick wins with their own versions (spec). UB-DASH shows the distribution's name on each.
- **Rake** (plan once-over, 2026-12-07): `bin/rails vulnerabilities:rematch SOURCES=…` takes an optional `PROFILE=` and otherwise re-matches the named sources in every profile; its usage text no longer says "the source names Debian's advisories use". As built, "every profile" is narrowed for a source a signed-source row maps, to the profiles whose family's rows map it (the supersession note above).
- **Measured** (#383): [benchmark.md](../../operations/benchmark.md#ubuntu-matching-at-100000-hosts-383) and the PR. `bin/benchmark jobs` prints each profile's chunks and verdicts, and times the run of one changed kernel advisory for a profile whose hosts hold a kernel.

## Test notes

- Specs over UB-SPIKE fixtures: open and resolve on a Ubuntu host; a Pro-only fix stored in `pro_fixed_version` and not fixable; the signed image matched as `linux`.
- A mixed fleet's Debian findings are identical to a Debian-only fleet's.
- The benchmark numbers are in the PR.

## Open questions

None. The build raised two points for the owner's OK in #383's PR: records naming a source only under Pro (above), and Ubuntu's signed sources outside UB-SPIKE's listing (`shim-signed`, `grub-efi-amd64-signed`, `fwupd-signed`).

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 9 (USN and `UBUNTU-CVE` records each open findings, as DSA and `DEBIAN-CVE` records do).
