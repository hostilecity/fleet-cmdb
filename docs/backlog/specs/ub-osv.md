# UB-OSV: Import Ubuntu's OSV archive as a second advisory feed

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-S06: Feeds

- `advisory_imports` gains `feed` (`debian`, `ubuntu`; existing rows are `debian`). The last validators (`etag`, `last_modified`), freshness, failure counts and the manual refresh's cooldown are read per feed.
- Settings:
  - `FLEET_UBUNTU_ADVISORY_FEED_URL`, default `https://security-metadata.canonical.com/osv/osv-all.tar.xz` (owner decision 8; HTTPS only, no redirect to another host, empty to turn off). The default URL ships set; until the owner's OPNsense alias allows the host, the refresh fails visibly on the failed-jobs page and Data sources, never silently;
  - `FLEET_UBUNTU_ADVISORY_MAX_DOWNLOAD_MB`, sized from UB-SPIKE with at least 3x headroom: 256 (the archive was 66.8 MiB on 2026-12-08).
  - `FLEET_ADVISORY_FEED_URL` stays Debian's.
- `AdvisoryFeedRefreshJob` runs per feed, Ubuntu 10 minutes after Debian, under the existing import lock, so imports never overlap. `bin/rails advisories:import FEED=ubuntu FILE=...` imports offline.
- `docs/operations/configuration.md` gains the settings and the measured sizes. The outbound access paragraph names `security-metadata.canonical.com` for both Ubuntu feeds.
- **Held back, per feed.** `Advisories::Freshness.held_refresh` and its confirmation flow (`counts ? 'confirmed_at'`) are scoped by `feed`. Today a refused import is hidden once *any* feed refresh succeeds, so a Debian success would hide a refused, possibly truncated, Ubuntu archive.
- **One publisher, two files.** Each Ubuntu import records its file's `Last-Modified`. Data sources warns when the Ubuntu OSV and VEX files are more than 24 hours apart, since I3 and I4 compare them.

- **Retention of refresh attempts, per feed** (plan once-over, 2026-12-07). `Retention` keeps only the newest `AdvisoryRefreshAttempt` (`keep_newest: true`), since it holds the manual refresh's cooldown. With a cooldown per feed it keeps the newest **per feed**, so pruning never shortens Ubuntu's cooldown because Debian's attempt is newer.
- **Audit** (plan once-over, 2026-12-07). The advisory audit entries (`advisory.imported`, `import_failed`, `import_held_back`, `refresh_requested`, `refresh_refused`, `withdrawals_confirmed`) carry `feed` in their changes, and the audit log's words name it ("Ubuntu advisory data imported"). No new action name, so the audit guard's constraint is unchanged.
- **The manual refresh** (plan once-over, 2026-12-07; review of #394) is per feed. Debian's keeps chaining Debian's tracker refresh (owner decision T2 on #134); the Ubuntu feed's chains nothing but KEV and EPSS until UB-TRIAGE-SOURCE chains Ubuntu's triage the same way, and its confirmation and flash name only what it refreshes: Data sources has one refresh per feed, its confirmation page names the feed and its URL, and each has its own cooldown (above). The held-back confirmation acts on its own feed only.
- **Uploads** (plan once-over, 2026-12-07). The upload form stays as it is (OSV JSON, or a zip of it, for small files). An uploaded file's import is attributed to the feed of its records' ecosystems; a file with records of both feeds' ecosystems is refused with the reason, and a `tar.xz` file is refused with a pointer to the offline import (`advisories:import FEED=ubuntu FILE=…`). The hint under the form names both distributions.
- **`bin/rails advisories:status`** prints each feed's freshness and last import.
- **Freshness lists Ubuntu unconditionally** (review of #420). `Advisories::Freshness::FEEDS` gains `ubuntu` as a constant, not from `FLEET_UBUNTU_ADVISORY_FEED_URL`: an empty URL ("turned off") keeps `Ubuntu:26.04:LTS` listed, so its data is flagged as never refreshed or stale, as Debian's row stays listed with no feed ("Automatic advisory refresh is off"). UB-PROFILE listed a profile only for a feed in that constant or once data existed for it, so until this issue a fleet with Ubuntu hosts and no Ubuntu data had no fleet-wide notice about it (each host was "not evaluated"). `cmdb/spec/services/ubuntu_profile_spec.rb` ("once Ubuntu has a feed") already pins the banner and the Data sources row with a stub of `FEEDS`; this issue removes the stub and keeps the spec.
- **The privacy page** names Canonical's `security-metadata.canonical.com` among the outside sources (UB-NEUTRAL makes that list come from one place).
- **The views** on Data sources (per-feed rows, refresh, held-back notice, the error for refused records) follow the approved mockups (UB-MOCKUP, which blocks this issue) (plan once-over, 2026-12-07).

## UB-S06a: The bounded `tar.xz` reader

- Shared by both Ubuntu feeds (UB-TRIAGE-SOURCE reuses it): a liblzma binding chosen here, named in the PR with its maintenance state, and covered by `bundler-audit`.
- Caps on compressed bytes (the download limit), decompressed bytes, entries and bytes per entry, sized from UB-SPIKE with at least 3x headroom. Archives over a limit store nothing and fail with the limit's name. Measured on 2026-12-08 ([results](../../operations/ub-spike-results.md)): OSV 13.5 GiB decompressed, 78,914 members, largest record 13.1 MiB; VEX 31.0 GiB, 87,702 members, largest document 16.6 MiB. So the OSV feed's caps are **48 GiB decompressed, 300,000 entries and 48 MiB an entry**, and they replace P2-S10's 2 MiB a record and 8 GiB of JSON for this feed only (Debian's stay): under those, `main`'s importer refused the archive at 8 GiB, and at 2 MiB a record it lost 12 records for 26.04, kernel USNs among them, and skipped the absent sweep.
  - **What "decompressed" counts:** every byte of xz's output, tar headers, padding and skipped members (links, devices, absolute or `..` paths, other ecosystems' records) included, so a stream of skipped or empty members cannot get past the cap. P2-S10 counts refused entries for the same reason.
  - **Values per entry:** at most 1,000,000 JSON values in an entry, estimated before parsing by counting its `{`, `[` and `,` bytes; an entry over it is refused and counted like an oversized one. The real maxima are 338,266 (`USN-8961-1`) and 263,969 (VEX `CVE-2023-4039`). Without it, the bytes cap does not bound memory: in UB-SPIKE's measurement (Ruby 3.3.6, `JSON.parse` alone), a 48 MiB entry of empty objects peaked at 3.0 GiB and a 64 MiB one at 4.0 GiB, while a million empty objects peaked at 198 MiB and a million 46-character strings at 316 MiB.
  - **Time:** both Ubuntu feeds' imports run with `Advisories::Import#call(time_limit: 30.minutes)` (the triage import with the same limit), about 14x the measured 126.5 s, so the work under the import lock and its one transaction is bounded and the Debian refresh is never held behind it indefinitely. Past it, the import fails with the limit's name and stores nothing, as for the other caps.
- Entries are streamed into the parser and never written to a path taken from the archive; links, devices and absolute or `..` paths are skipped and counted.
- **Building it** (plan once-over, 2026-12-07). If the binding has a native extension, `cmdb/Dockerfile`'s build stage installs the library's headers (`liblzma-dev`) and the final stage keeps only the runtime library; `server-ci.yml` and `deploy-ci.yml` build and test with it, so the deployed image is proven to load it. The PR names the binding, its maintenance state and its licence.

## UB-S07: Records

- Kept ecosystems: `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` (`Ecosystems.imported`).
- `UBUNTU-CVE-…` and `USN-…` records are imported. `LSN-…` records are skipped and counted under `skipped_lsn`, never as malformed (ADR 0036, decided here 4).
- **CVE ids** come from UB-CVE-IDS's rule, which every site uses before this issue lands: a USN whose `upstream` is `UBUNTU-CVE-2026-5704` joins `CVE-2026-5704` in the import's CVE changes, KEV, EPSS, the triage store and decisions. This issue adds a spec over UB-SPIKE's real USN fixture.
- **Severity:** CVSS v3 first (ADR 0011), else the `Ubuntu` priority entry (`negligible` normalised to `low`), with the raw value kept. CVSS v4 is not parsed (VT-M2).
- **Withdrawal guard:** already per ecosystem. A full Ubuntu import never sweeps a Debian ecosystem (spec).
- **Oversized or malformed records** are counted per ecosystem. When the last full import of an ecosystem had any, Data sources shows an error ("N records could not be read; findings may be missing"), and the host tier qualifier says "not fully checked" (ADR 0036, honesty rule 9).
- **Attribution:** Data sources names Canonical's Ubuntu Security Notices as the source, with the licence UB-SPIKE recorded.

## Test notes

- Specs over UB-SPIKE's OSV fixtures, for each rule above.
- A held-back Ubuntu import stays shown after a later Debian success, and the reverse.
- A decompression bomb fixture (small compressed, over the decompressed cap) and a `../` entry are refused, with nothing stored.
- A Ubuntu archive with few records for `Ubuntu:26.04:LTS` is refused by the guard.
- A Debian import after a Ubuntu one leaves Ubuntu's advisories and stamps alone.
- Parse a synthetic worst-shape entry just under each cap (48 MiB and 1,000,000 values for OSV; 64 MiB for VEX) through the real reader and `Record.parse`, and record the peak RSS against the server container's memory limit.
- Import the real archive (from UB-SPIKE) once, and put its time and peak memory in the PR. UB-SPIKE's baseline on `main`'s importer: 126.5 s and 513 MiB for a first import into an empty, analysed database, 101.6 s for an unchanged re-import. Time a first import into a database that already holds Debian's data, before and after `ANALYZE`: without statistics, UB-SPIKE's first runs took 326 s, and a re-import's first count ran for minutes.

## Open questions

None. The feed's URL is settled by [owner decision 8](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07) and its egress by decision 4.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 4 (`LSN` records skipped and counted) and 9 (USN records imported).
