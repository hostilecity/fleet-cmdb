# UB-PROFILE: Ubuntu 26.04 LTS in the fleet profile tables and host context

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-S04: Tables

- `Ecosystems` (`server/app/models/ecosystems.rb`):
  - `TABLE` gains `["ubuntu", "26.04"] => "Ubuntu:26.04:LTS"`.
  - `MANAGERS` gains `dpkg` for it and for `Ubuntu:Pro:26.04:LTS`.
  - `NAMES` gains "Ubuntu 26.04 LTS (resolute)".
  - A new `PROFILES` table (ADR 0036 section 3): profile key to the OSV ecosystems it reads, and the role of each.
    - `Debian:13` reads `Debian:13`, plus `Debian:14` and `Debian:15` for backports, so today's `BACKPORTS` rows are expressed in it.
    - `Ubuntu:26.04:LTS` reads itself, and `Ubuntu:Pro:26.04:LTS` for the Pro fix only.
    - `Ubuntu:26.04:LTS+pro`, `+pro-infra` and `+pro-apps` are listed but unused until UB-PRO (UB-SPIKE found the pockets readable on 2026-12-08, so all three apply; ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08)).
    - A profile key is its verdicts ecosystem (`Debian:13`, `Ubuntu:26.04:LTS`: the profiles a host's os maps to, which coincide with their OSV name on purpose, so code that reads ecosystems literally stays correct) or `<verdicts ecosystem>+<suffix>`; a `+` key is never an OSV ecosystem name, and no profile reads one. The server refuses to boot otherwise (`Ecosystems.check!`, `config/initializers/ecosystems.rb`; review of #420). The check also refuses an unknown role, a profile without exactly one verdicts ecosystem listed first, an ecosystem without a package manager, backports that `BACKPORTS` does not build, pockets on a profile without the `pro` role (or none on one with it), a `TABLE` row that maps to no profile, and a `family` or `feed` outside `Ecosystems::FAMILIES` and `Ecosystems::FEEDS` (of which `Advisories::Freshness::FEEDS` must be a subset), since a typo would drop a profile from freshness or from its signed sources without a word.
    - Roles: `verdicts`, `backports`, `pro_fix` (the standard profile's Pro fix only) and `pro` (UB-PRO's: the Pro entry decides in the row's `pockets`). Each row also names its `family` (SignedSources) and `feed`.
  - Everything that maps a profile to ecosystems reads that table: `VulnerabilityMatcher::Chunks.touches` and `restamp!` (a change in ecosystem E touches the evaluations of every profile that reads E, replacing `backports_into` there), `AdvisoryImport.covering`, `Advisories::Freshness`, `HostComplianceRead`'s `advisory_data_stale`, and `SignedSources.reported`.
    - As built, `touches` returns one entry per profile and kind, and an ecosystem no profile reads touches nothing (before, `Debian:14` also touched `Debian:14` chunks, which never exist).
    - `EvaluationRun::Advisories.matching_scope` (a re-match after a `signed_sources.yml` change) names the profiles of `supported` whose family has rows in that table: `Debian:13` only until Ubuntu's rows are added. So it stays as it was for Debian, including which later imports supersede a failed one.
    - `Advisories::Freshness` lists each profile of `supported` by its verdicts ecosystem, when its feed is one the server has a refresh for (`Advisories::Freshness::FEEDS`, a constant: `debian` until UB-OSV adds `ubuntu` unconditionally) or once any import has had data for it. So a Debian-only server's notices are unchanged; a Ubuntu host with no Ubuntu data is "not evaluated" (HostContext) and its compliance read carries `advisory_data_stale`; Ubuntu data uploaded by hand is listed and goes stale like any. `Freshness.for_profile`, `stale_for?` and `stale_by_profile` give a `+pro` key its verdicts ecosystem's status, and every per-host read uses them: the fleet list, the Risk page (its run badges and the hosts it withholds), the host tab and `HostComplianceRead`. A profile with no status listed reads as stale (review of #420).
    - `Advisories::Import`'s held rows (#304) stay those of the backports releases (`Ecosystems.backports_ecosystems`), not every ecosystem outside `supported`, so `Ubuntu:Pro:26.04:LTS` is never held.
  - `imported` is every ecosystem any profile reads.
  - `BACKPORTS` has no Ubuntu row (ADR 0036 section 5).
  - The comment above the table names DEC-36.
- `config/triage_releases.yml` gains a `ubuntu:` tracker with `{ id: ubuntu, version_id: "26.04", release: resolute }`.
  - `DebianTriage::Releases` becomes tracker-aware: `tracker_release(os)` returns the tracker and the release (`["ubuntu", "resolute"]`). As built, `for_os`, `table`, `names` and `in_use` stay Debian's tracker's, so Debian's import keeps only Debian releases and every page that reads Debian's triage finds no release for a Ubuntu host ("not available", as for any host outside the release table today); UB-TRACKERS moves those readers to `tracker_release`.
  - The release table is checked at boot as today, now per tracker: a tracker not in `DebianTriage::Releases::TRACKERS` (debian, ubuntu), Debian's missing, an empty tracker, a malformed row, or an os listed twice (under one tracker or two) stops the server.
  - Debian's behaviour and stored data are unchanged.
- `Ecosystems.host_counts` and every caller that assumed one supported ecosystem are checked. `grep -rn "Debian:13"` outside Debian-specific files must find only tests.

## UB-S04a: Names and the version order (plan once-over, 2026-12-07)

- `Ecosystems.display_name` gives a profile key its distribution's name: `Ubuntu:26.04:LTS` and every `Ubuntu:26.04:LTS+pro…` key read "Ubuntu 26.04 LTS" (UB-PRO adds "(Pro)" where a page needs to tell them apart). As built, they read "Ubuntu 26.04 LTS (resolute)", the `NAMES` row, as `Debian:13` reads "Debian 13 (trixie)": that is the Data sources and freshness label (`data-sources.html`, `words.html`). The fleet views' codename-free label ("Ubuntu 26.04 LTS", "Debian 13", as `fleet.html` shows) is a separate helper that UB-DASH adds (review of #420). Pages never show a raw profile key where they show a distribution today; the raw key stays in `mono` text only where an operator needs it to type a command.
- **The dpkg corpus.** `server/spec/fixtures/dpkg/compare-versions.tsv` gains UB-SPIKE's Ubuntu version strings (`ubuntu` revisions, `~26.04.1` updates, `+esm` and `~esm` builds, the signed kernel's). `server-ci.yml`'s "dpkg corpus on Debian 13" job gains a leg in an `ubuntu:26.04` container (as built, a two-row matrix: "dpkg corpus on Debian 13" and "dpkg corpus on Ubuntu 26.04 LTS"; the pairs moved there from `fixtures/ubuntu/dpkg/`, which is removed) that checks the whole corpus against that system's `dpkg --compare-versions`, so `PackageVersions::Dpkg` is proven against both systems' dpkg. The legs are standard hosted runners on a public repository, so they use none of the account's minutes.

## UB-S05: Host context

`HostContext` is unchanged in shape. A `ubuntu 26.04` host is evaluable once a Ubuntu import exists. Until UB-OSV lands it is "No advisory data has been imported for Ubuntu:26.04:LTS". `ubuntu 26.10`, `ubuntu 24.04` and an os-release without `VERSION_ID` give `unmapped_distribution` with the os name.

## Test notes

- Specs for each mapping above.
- A Debian-only fleet's results, counts and Data sources rows are identical before and after (snapshot spec). The backports specs (#274, #304) pass unchanged through the table.
- `touches` for a `Ubuntu:Pro:26.04:LTS` change returns `Ubuntu:26.04:LTS` evaluations, and for a `Ubuntu:26.04:LTS` change returns `+pro` evaluations too (spec).
- `bin/ci` is green at 100% line coverage.

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none.
