# UB-TRIAGE-SOURCE: Import Ubuntu's triage from its VEX data beside each finding

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 12 and approved its 11 defaults and the plan once-over's 4 on 2026-12-07, so nothing in it awaits the owner's OK.

Owner decisions 2, 4 and 8 of ADR 0036 (2026-12-07). If UB-SPIKE found that VEX does not reduce to (release, source package, CVE) with a status, Ubuntu runs with no tracker data (option B of decision 2), and the owner is told in UB-SPIKE's PR. **This issue is then not closed** (plan once-over, 2026-12-07): it still delivers the tracker-keyed freshness and display (UB-S14 and UB-S14a) with no Ubuntu importer, so Data sources says "Ubuntu's triage: not available" and the tier says "not checked against Ubuntu's triage" (ADR 0036 section 4 and honesty rule 3), and UB-S12's store changes and UB-S13 are left out. Before, nothing would have shown that state (ADR 0036 once-over default 3, decided by the owner 2026-12-07).

## UB-S12: A tracker-keyed triage store

- `triage_entries` and `triage_imports` **already have `tracker`** (unique index `(tracker, release, package, cve_id)`). `DebianTriage` becomes `DistributionTriage` with one reader per tracker; Debian's reader and its import's behaviour are unchanged. The migration, with **no Debian row rewritten**:
  - `triage_entries_status_valid` (open, resolved, undetermined) and `triage_entries_urgency_valid` (no `negligible` or `critical`) are replaced by per-tracker checks. Debian's values stay as they are; Ubuntu gets the statuses below and its priorities. Each new check is added `NOT VALID` then validated (a scan, no rewrite), and the old one dropped;
  - new nullable columns with no default, which are catalog-only: `needs_pro`, `pro_pocket`, `priority`, `reason`;
  - `triage_signal_changes` gains a nullable `tracker`. The few queued `tracker` rows are backfilled as `debian`, then a check `(kind = 'tracker') = (tracker IS NOT NULL)` is added `NOT VALID` and validated. Its unique index `(kind, cve_id)` is replaced by `(kind, tracker, cve_id) NULLS NOT DISTINCT`, built concurrently before the old one is dropped.
- Ubuntu's rows, per release (`resolute`), source package and CVE:
  - `status`: `needed`, `needs_triage`, `deferred`, `ignored`, `pending`, `released`, `not_affected`, `dne`;
  - `fixed_version` (for `released`);
  - `needs_pro` (the fix needs Ubuntu Pro, from VEX's notes);
  - `priority` (`critical` to `negligible`), raw text kept;
  - `reason` when VEX carries one.
- **The VEX-to-row mapping** is written from UB-SPIKE's fixtures and its answers on the release and the binary-to-source mapping. A document whose release cannot be read without inferring it from a version string is skipped and counted, never guessed. Statuses VEX cannot tell apart are stored as the more cautious one: an `under_investigation` with no readable note is `needs_triage`, not `deferred`.
- Only releases that active hosts report are kept (as for Debian, #135). The per-release truncation guard and `allowed_drops` work as for Debian.

## UB-S13: The refresh

- `FLEET_UBUNTU_TRIAGE_URL`, default `https://security-metadata.canonical.com/vex/vex-all.tar.xz` (ADR 0036 section 4; owner decisions 4 and 8: fetch directly, from the same publisher as the OSV feed). It **ships set**, as the Ubuntu OSV feed does: until the owner's OPNsense alias allows the host, the refresh fails visibly on the failed-jobs page and Data sources, never silently. Empty turns it off, and Data sources then says "Ubuntu's triage: turned off on this server". (The first draft of this spec shipped it empty, which ADR 0036 section 4 and decision 4 do not say; corrected (plan once-over, 2026-12-07).)
  - `FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB` is sized from UB-SPIKE.
  - No redirect to another host is followed (`Advisories::Feed` with `redirect_hosts: []`).
- It runs every 6 hours, 15 minutes after the Ubuntu advisory refresh, from the same publisher (owner decision 8), with a conditional request, freshness on `FLEET_ADVISORY_MAX_AGE_HOURS`, audit, failures on the failed-jobs page, and `bin/rails advisories:triage_import TRACKER=ubuntu FILE=...` offline.
- **Decompression** uses UB-OSV's bounded `tar.xz` reader (UB-S06a), with caps of its own sized from UB-SPIKE.
- The document is staged with `COPY` and each release replaced in one transaction (P2-S16). The changes per import are counted (added, changed what the rules read) and handed to the daily coalesced re-triage as `TriageSignalChange` kind `tracker` with the tracker's name.

## UB-S14: Display

- Ubuntu's status, priority and Pro note are shown beside each Ubuntu finding, on the host tab and the package page, in words ("Ubuntu: deferred", "Ubuntu priority: low", "Fix needs Ubuntu Pro").
- With no data, they say "Ubuntu's triage is not available"; with stale data, "out of date since …".
- It never changes a finding's state, severity or counts (ADR 0022 item 3).
- Data sources gains the Ubuntu triage row, with its freshness and malformed counts.
- **The host tab** (plan once-over, 2026-12-07) (`DebianTriageHelper`, which becomes per tracker; `host_vulnerabilities/show.html.erb`, `package.html.erb`, `_groups.html.erb`):
  - the legend names the host's tracker and source ("Ubuntu: … lines are Ubuntu Security's own status for resolute, from Canonical's VEX data");
  - the "Debian: no security update planned" chip is shown only on Debian hosts. On a Ubuntu host the same place has "Ubuntu: fix deferred or not planned" (`deferred` and `ignored`), counted the same way (ADR 0036 once-over default 2, decided by the owner 2026-12-07; its words are approved with UB-D01);
  - the package page's "Debian triage for" line reads "<tracker> triage for <release>";
  - "not available" reasons (`FindingTriage::REASONS`) name the host's tracker and its setting (`FLEET_UBUNTU_TRIAGE_URL`);
  - the CVE link goes to the host's tracker's page (`https://ubuntu.com/security/<CVE>` for Ubuntu), built from a validated CVE id as today.
- **The views** follow mockup UB-D01 (UB-DASH) and are built after the owner approves it (plan once-over, 2026-12-07).

## UB-S14a: Freshness per tracker, everywhere (plan once-over, 2026-12-07)

Today every freshness reader asks Debian's tracker (`DebianTriage::Freshness`, keyed by release). Each reads the tracker of the host's profile instead (honesty rule 8: a stale Debian tracker never marks a Ubuntu host, and the reverse), in the same number of statements:

- `HostSummary` and `HostsController`'s scores (the fleet list's tier qualifier);
- `HostComplianceRead`'s `tracker_data_stale` (the operator API);
- `FleetRisk.stale_ecosystems` and `RiskController` (which hosts the Risk page withholds, and its tracker lines);
- `ExposureHelper`'s qualifier text ("Debian's tracker data is out of date or not imported" becomes "<tracker>'s triage data …") and `VulnerabilityExposure::SOURCE_NAMES`;
- `TriageDataSources` (one panel per tracker on Data sources);
- `Backports` keeps reading Debian's tracker only (Debian's backports).

**Words elsewhere:** the audit log's triage entries (`advisory.triage_imported`, `triage_import_failed`, `triage_import_held_back`) carry `tracker` and their words name it ("Ubuntu triage imported"); the evaluation run's label reads "… exploitation signals or a distribution's triage changed"; `bin/rails advisories:triage_import TRACKER=`, `advisories:triage_refresh TRACKER=` and `advisories:status` work per tracker.

**Docs:** `docs/operations/health-and-jobs.md` gains a "Ubuntu triage" section beside "Debian triage" (source, schedule, held back, offline import, and what option B looks like); `docs/operations/README.md`'s row names both; `configuration.md` gains the settings and the outbound host.

## Test notes

- Specs over UB-SPIKE's VEX fixtures:
  - each status stored as mapped;
  - an unreadable note stored as `needs_triage`;
  - a truncated document held back by the guard;
  - a decompression bomb fixture (small compressed, over the decompressed cap) refused with nothing stored;
  - a redirect to another host refused;
  - Debian's tracker import is unchanged;
  - freshness per tracker: a stale Debian tracker leaves a Ubuntu host's tier, the Risk page's withholding and its compliance read untouched, and the reverse;
  - option B: with no Ubuntu importer, Data sources and the tier say "not available".
- The real archive's import time and peak memory are in the PR.

## Open questions

None. The fallback is decided ([owner decision 2](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07): automatic, OSV alone), and so are the source and egress (decisions 4 and 8).

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none directly (decided here 1 and 2 are applied by UB-TRIAGE-RULES).
