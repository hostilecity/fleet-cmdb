# UB-TRIAGE-SOURCE: Import Ubuntu's triage from its VEX data beside each finding

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

Blocking decisions 2 and 4 of ADR 0036. If UB-SPIKE found that VEX does not reduce to (release, source package, CVE) with a status, this issue is closed as not needed, and Ubuntu runs with no tracker data (option B). The owner is told in UB-SPIKE's PR.

## UB-S12: A tracker-keyed triage store

- The triage tables gain `tracker` (`debian`, `ubuntu`; existing rows are `debian`). `DebianTriage` becomes `DistributionTriage` with one reader per tracker; Debian's reader and its import's behaviour are unchanged.
- Ubuntu's rows, per release (`resolute`), source package and CVE:
  - `status`: `needed`, `needs_triage`, `deferred`, `ignored`, `pending`, `released`, `not_affected`, `dne`;
  - `fixed_version` (for `released`);
  - `needs_pro` (the fix needs Ubuntu Pro, from VEX's notes);
  - `priority` (`critical` to `negligible`), raw text kept;
  - `reason` when VEX carries one.
- **The VEX-to-row mapping** is written from UB-SPIKE's fixtures. Statuses VEX cannot tell apart are stored as the more cautious one: an `under_investigation` with no readable note is `needs_triage`, not `deferred`.
- Only releases that active hosts report are kept (as for Debian, #135). The per-release truncation guard and `allowed_drops` work as for Debian.

## UB-S13: The refresh

- `FLEET_UBUNTU_TRIAGE_URL`, default `https://security-metadata.canonical.com/vex/vex-all.tar.xz`. It **ships empty until the owner adds the destination to the server's egress** (ADR 0036, decision 4), and Data sources then says "Ubuntu's triage: not imported".
  - `FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB` is sized from UB-SPIKE.
  - No redirect to another host is followed (`Advisories::Feed` with `redirect_hosts: []`).
- It runs every 6 hours, 15 minutes after the Ubuntu advisory refresh, with a conditional request, freshness on `FLEET_ADVISORY_MAX_AGE_HOURS`, audit, failures on the failed-jobs page, and `bin/rails advisories:triage_import TRACKER=ubuntu FILE=...` offline.
- **Decompression is capped:**
  - a liblzma binding chosen here, named in the PR with its maintenance state, and covered by `bundler-audit`;
  - limits on compressed bytes (the download limit), decompressed bytes, entries, and bytes per entry;
  - entries are streamed into the parser, never written to a path from the archive;
  - an archive over a limit stores nothing and fails with the limit's name.
- The document is staged with `COPY` and each release replaced in one transaction (P2-S16). The changes per import are counted (added, changed what the rules read) and handed to the daily coalesced re-triage as `TriageSignalChange` kind `tracker` with the tracker's name.

## UB-S14: Display

- Ubuntu's status, priority and Pro note are shown beside each Ubuntu finding, on the host tab and the package page, in words ("Ubuntu: deferred", "Ubuntu priority: low", "Fix needs Ubuntu Pro").
- With no data, they say "Ubuntu's triage is not available"; with stale data, "out of date since …".
- It never changes a finding's state, severity or counts (ADR 0022 item 3).
- Data sources gains the Ubuntu triage row, with its freshness and malformed counts.

## Test notes

- Specs over UB-SPIKE's VEX fixtures:
  - each status stored as mapped;
  - an unreadable note stored as `needs_triage`;
  - a truncated document held back by the guard;
  - a decompression bomb fixture (small compressed, over the decompressed cap) refused with nothing stored;
  - a redirect to another host refused;
  - Debian's tracker import is unchanged.
- The real archive's import time and peak memory are in the PR.
