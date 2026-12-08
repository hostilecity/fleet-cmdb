# UB-OSV: Import Ubuntu's OSV archive as a second advisory feed

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 8 on 2026-12-07; its 11 conservative defaults still await the owner's OK, and a change to one changes this spec in the same PR as the code.

## UB-S06: Feeds

- `advisory_imports` gains `feed` (`debian`, `ubuntu`; existing rows are `debian`). The last validators (`etag`, `last_modified`), freshness, failure counts and the manual refresh's cooldown are read per feed.
- Settings:
  - `FLEET_UBUNTU_ADVISORY_FEED_URL`, default `https://security-metadata.canonical.com/osv/osv-all.tar.xz` (owner decision 8; HTTPS only, no redirect to another host, empty to turn off). The default URL ships set; until the owner's OPNsense alias allows the host, the refresh fails visibly on the failed-jobs page and Data sources, never silently;
  - `FLEET_UBUNTU_ADVISORY_MAX_DOWNLOAD_MB`, sized from UB-SPIKE with at least 3x headroom.
  - `FLEET_ADVISORY_FEED_URL` stays Debian's.
- `AdvisoryFeedRefreshJob` runs per feed, Ubuntu 10 minutes after Debian, under the existing import lock, so imports never overlap. `bin/rails advisories:import FEED=ubuntu FILE=...` imports offline.
- `docs/operations/configuration.md` gains the settings and the measured sizes. The outbound access paragraph names `security-metadata.canonical.com` for both Ubuntu feeds.
- **Held back, per feed.** `Advisories::Freshness.held_refresh` and its confirmation flow (`counts ? 'confirmed_at'`) are scoped by `feed`. Today a refused import is hidden once *any* feed refresh succeeds, so a Debian success would hide a refused, possibly truncated, Ubuntu archive.
- **One publisher, two files.** Each Ubuntu import records its file's `Last-Modified`. Data sources warns when the Ubuntu OSV and VEX files are more than 24 hours apart, since I3 and I4 compare them.

## UB-S06a: The bounded `tar.xz` reader

- Shared by both Ubuntu feeds (UB-TRIAGE-SOURCE reuses it): a liblzma binding chosen here, named in the PR with its maintenance state, and covered by `bundler-audit`.
- Caps on compressed bytes (the download limit), decompressed bytes, entries and bytes per entry, sized from UB-SPIKE with at least 3x headroom. Archives over a limit store nothing and fail with the limit's name.
- Entries are streamed into the parser and never written to a path taken from the archive; links, devices and absolute or `..` paths are skipped and counted.

## UB-S07: Records

- Kept ecosystems: `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` (`Ecosystems.imported`).
- `UBUNTU-CVE-…` and `USN-…` records are imported. `LSN-…` records are skipped and counted under `skipped_lsn`, never as malformed (ADR 0036, decided here 4).
- **CVE ids:** one helper, used by the import (`Advisories::Import#cves`), the triage (`VulnerabilityTriage::Base.cve_ids`) and decisions (`FindingDecisions.signals`), removes a distribution prefix from a table (`DEBIAN-`, `UBUNTU-`) from the id **and every alias**. A USN whose `upstream` is `UBUNTU-CVE-2026-5704` joins `CVE-2026-5704`.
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
- Import the real archive (from UB-SPIKE) once, and put its time and peak memory in the PR.
