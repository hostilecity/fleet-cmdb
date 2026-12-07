# UB-OSV: Import Ubuntu's OSV archive as a second advisory feed

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

## UB-S06: Feeds

- `advisory_imports` gains `feed` (`debian`, `ubuntu`; existing rows are `debian`). The last validators (`etag`, `last_modified`), freshness, failure counts and the manual refresh's cooldown are read per feed.
- Settings:
  - `FLEET_UBUNTU_ADVISORY_FEED_URL`, default `https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip` (HTTPS only, empty to turn off);
  - `FLEET_UBUNTU_ADVISORY_MAX_DOWNLOAD_MB`, sized from UB-SPIKE with at least 3x headroom.
  - `FLEET_ADVISORY_FEED_URL` stays Debian's.
- `AdvisoryFeedRefreshJob` runs per feed, Ubuntu 10 minutes after Debian, under the existing import lock, so imports never overlap. `bin/rails advisories:import FEED=ubuntu FILE=...` imports offline.
- `docs/operations/configuration.md` gains the settings and the measured sizes. The outbound access paragraph says the default host is the one Debian's feed already uses.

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
- A Ubuntu archive with few records for `Ubuntu:26.04:LTS` is refused by the guard.
- A Debian import after a Ubuntu one leaves Ubuntu's advisories and stamps alone.
- Import the real archive (from UB-SPIKE) once, and put its time and peak memory in the PR.
