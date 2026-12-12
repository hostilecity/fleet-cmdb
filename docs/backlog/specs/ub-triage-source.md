# UB-TRIAGE-SOURCE: Import Ubuntu's triage from its VEX data beside each finding

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Owner decisions 2, 4 and 8 of ADR 0036 (2026-12-07). This issue is the **importer** of Ubuntu's VEX data, and the display of what it imports. The per-tracker freshness and words that every page needs whatever the data are [UB-TRACKERS](ub-trackers.md) (split out by the review of #394), so if UB-SPIKE finds that VEX does not reduce to (release, source package, CVE) with a status (option B of decision 2), **this issue is closed as not planned**: Ubuntu then runs with no tracker data, and UB-TRACKERS already shows "Ubuntu's triage: not available". The owner is told in UB-SPIKE's PR.

## UB-S12: A tracker-keyed triage store

- `triage_entries` and `triage_imports` **already have `tracker`** (unique index `(tracker, release, package, cve_id)`). `DebianTriage` becomes `DistributionTriage` with one reader per tracker; Debian's reader and its import's behaviour are unchanged. The migration, with **no Debian row rewritten**:
  - `triage_entries_status_valid` (open, resolved, undetermined) and `triage_entries_urgency_valid` (no `negligible` or `critical`) are replaced by per-tracker checks. Debian's values stay as they are; Ubuntu gets the statuses below and its priorities. Each new check is added `NOT VALID` then validated (a scan, no rewrite), and the old one dropped;
  - new nullable columns with no default, which are catalog-only: `priority`, `reason`. There is no `needs_pro` or `pro_pocket` column: both are derived from `release`, which holds the pocket (below);
  - `triage_signal_changes` gains a nullable `tracker`. The few queued `tracker` rows are backfilled as `debian`, then a check `(kind = 'tracker') = (tracker IS NOT NULL)` is added `NOT VALID` and validated. Its unique index `(kind, cve_id)` is replaced by `(kind, tracker, cve_id) NULLS NOT DISTINCT`, built concurrently before the old one is dropped.
- Ubuntu's rows, per release (`resolute`), source package and CVE:
  - `status`: `needed`, `needs_triage`, `deferred`, `ignored`, `pending`, `released`, `not_affected`, `dne`;
  - `fixed_version` (for `released`);
  - whether the fix needs Pro and its pocket, derived from `release` (an `esm-…/` prefix: `esm-apps` or `esm-infra`), never from VEX's notes;
  - `priority` (`critical` to `negligible`), raw text kept;
  - `reason` when VEX carries one.
- **The VEX-to-row mapping** is written from UB-SPIKE's fixtures and its answers on the release and the binary-to-source mapping. A document whose release cannot be read without inferring it from a version string is skipped and counted, never guessed. Statuses VEX cannot tell apart are stored as the more cautious one: an `under_investigation` with no readable note is `needs_triage`, not `deferred`. What UB-SPIKE measured (2026-12-08, [results](../../operations/ub-spike-results.md)):
  - **Release:** the `release` column is the purl's `distro` qualifier verbatim, `resolute` or `esm-apps/resolute` (the pocket). A product without `distro` is skipped and counted. No (source, CVE) was in both pockets.
  - **Source:** rows come from each statement's `arch=source` purls. A statement with none (a "This binary package … not affected" statement for single binaries) is skipped and counted. `vex/usn/` documents repeat the CVE documents' `fixed` statements and are skipped and counted.
  - **Status:** `not_affected` + `component_not_present` is `dne`; `not_affected` otherwise is `not_affected`; `fixed` is `released` at the source purl's version; `affected` with "being actively worked on" is `pending`, with "decided to not fix" `ignored`, otherwise `needed`; `under_investigation` with "deferred" is `deferred`, otherwise `needs_triage`. Canonical's documented note texts do not appear in the data, so these come from the data.
  - **Needs Pro** comes from the pocket (`esm-apps/…` or `esm-infra/…`), never from the notes: no statement of a `vex/cve/` document carries "Available with Ubuntu Pro" (0 of the 3,278 `esm-apps/resolute` ones); the note appears only in the 162 `esm-apps/resolute` statements of `vex/usn/` documents, which are skipped.
  - **`priority`** is in `status_notes` on `needed` and `needs_triage` rows only; elsewhere it is left empty, never guessed (the advisory's own `Ubuntu` severity still shows).
  - **`reason`** is the free text after "CVE Notes / justification:", capped and sanitised (276 of 298 `ignored` statements for 26.04 have one). There is no reason code.
  - **The rules read only the host's pockets' rows** ([ADR 0036 section 5](../../decisions/0036-ubuntu-2604-lts.md#5-triage-rules-for-ubuntu), "Which VEX rows a host reads"): `Ubuntu:26.04:LTS` reads `resolute`; `+pro` reads `resolute`, `esm-infra/resolute` and `esm-apps/resolute`; `+pro-infra` reads `resolute` and `esm-infra/resolute`; `+pro-apps` reads `resolute` and `esm-apps/resolute` (Amendment 1). So an `esm-apps/resolute` `not_affected` at an `~esm` version never makes I3 or I4 apply to a standard host. Where two pockets a host reads have rows for the same source and CVE (none today), the pocket the installed version comes from decides (`~esm` or `+esm` means the ESM pocket), otherwise `resolute`, otherwise the less Ignorable row.
- Only releases that active hosts report are kept (as for Debian, #135). A pocket is kept when its release part, after the last `/` (`resolute` in `esm-apps/resolute`), is one an active host reports, so ESM rows are never dropped because no host reports a pocket. The truncation guard and `allowed_drops` work per pocket, each against its own previous count (318,685 `resolute` and 3,351 `esm-apps/resolute` rows on 2026-12-08).

## UB-S13: The refresh

- `FLEET_UBUNTU_TRIAGE_URL`, default `https://security-metadata.canonical.com/vex/vex-all.tar.xz` (ADR 0036 section 4; owner decisions 4 and 8: fetch directly, from the same publisher as the OSV feed). It **ships set**, as the Ubuntu OSV feed does: until the owner's OPNsense alias allows the host, the refresh fails visibly on the failed-jobs page and Data sources, never silently. Empty turns it off, and Data sources then says "Ubuntu's triage: turned off on this server". (The first draft of this spec shipped it empty, which ADR 0036 section 4 and decision 4 do not say; corrected (plan once-over, 2026-12-07).)
  - `FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB` is sized from UB-SPIKE.
  - No redirect to another host is followed (`Advisories::Feed` with `redirect_hosts: []`).
- It runs every 6 hours, 15 minutes after the Ubuntu advisory refresh, from the same publisher (owner decision 8), with a conditional request, freshness on `FLEET_ADVISORY_MAX_AGE_HOURS`, audit, failures on the failed-jobs page, and `bin/rails advisories:triage_import TRACKER=ubuntu FILE=...` offline.
- **Decompression** uses UB-OSV's bounded `tar.xz` reader (UB-S06a), with caps of its own sized from UB-SPIKE: `FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB` 256 (81.8 MiB on 2026-12-08), 96 GiB decompressed (31.0 GiB), 300,000 entries (87,702) and 64 MiB an entry (16.6 MiB), with UB-OSV's value cap and time limit (UB-S06a). 46,058 documents, 26.0 GiB (27.9 GB) of the 31.0 GiB, name 26.04, so filtering happens per product after parsing. Ruby's `JSON.parse` alone took 80 s over the whole archive (104 MiB peak); 26.04 gives about 322,000 rows.
- The document is staged with `COPY` and each release replaced in one transaction (P2-S16). The changes per import are counted (added, changed what the rules read) and handed to the daily coalesced re-triage as `TriageSignalChange` kind `tracker` with the tracker's name.
- **The manual refresh** (review of #394; mirrors owner decision T2 on #134, conservatively). Debian's "Refresh now" refreshes OSV and then Debian's tracker under one cooldown, and the tracker has no button of its own. The same holds per feed: once this issue is built, the Ubuntu feed's "Refresh now" (UB-OSV) enqueues the Ubuntu advisory refresh with the Ubuntu triage refresh chained after it, whatever its outcome, unless `FLEET_UBUNTU_TRIAGE_URL` is empty; one `advisory.refresh_requested` entry names both sources and the feed; the confirmation page and the flash say "Ubuntu's triage is refreshed right after it". Ubuntu's triage gets no button of its own. A Debian refresh never chains Ubuntu's triage, nor the reverse. KEV and EPSS are chained from either feed's refresh, as today (their conditional requests make a second run cheap). Before this issue, the Ubuntu refresh's confirmation names no triage.

## UB-S14: Display

- Ubuntu's status, priority and Pro note are shown beside each Ubuntu finding, on the host tab and the package page, in words ("Ubuntu: deferred", "Ubuntu priority: low", "Fix needs Ubuntu Pro"), through UB-TRACKERS' per-tracker helper.
- Stale data says "out of date since …" (UB-TRACKERS draws the qualifier).
- It never changes a finding's state, severity or counts (ADR 0022 item 3).
- Data sources' Ubuntu triage panel (UB-TRACKERS) gains the import's counts: entries per release, malformed, held back.
- **The Ubuntu chip.** On a Ubuntu host the place of Debian's "no security update planned" chip has "Ubuntu: fix deferred or not planned" (`deferred` and `ignored`), counted and filtering as Debian's does (ADR 0036 once-over default 2, decided by the owner 2026-12-07; words in UB-MOCKUP).
- The CVE link goes to `https://ubuntu.com/security/<CVE>` for Ubuntu, built from a validated CVE id as today.
- **The views** follow the approved mockups (UB-MOCKUP).
- **Docs:** `docs/operations/health-and-jobs.md`'s "Ubuntu triage" section (UB-TRACKERS writes it) gains the source, schedule, held back and offline import; `configuration.md` gains `FLEET_UBUNTU_TRIAGE_URL` and `FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB` and the outbound host.

**From UB-TRACKERS (2026-12-08).** Every reader already takes the host's own tracker (`DebianTriage::Freshness.for_profile`, `DebianTriage::Trackers`). This issue adds `ubuntu` to `DebianTriage::Trackers::SOURCED` and `Trackers.url` (`FLEET_UBUNTU_TRIAGE_URL`), which replaces Data sources' "not available" panel with the full one and brings its "turned off on this server" state; lets `advisories:triage_import` and `advisories:triage_refresh` accept `TRACKER=ubuntu`; writes `tracker` on its audit entries; and renames the audit filter's three triage labels, which still read "Debian triage …" (an entry's own label is built per tracker, so it keeps naming it).

- **Stale and "not available" must agree** (review of #428). Until a tracker is in `SOURCED`, every stale status reads "not available" on the tab and Data sources (`FindingTriage#unavailable_reason`, `triage_not_available?`), while `VulnerabilityExposure.qualifiers` reads only stale and never: a stale Ubuntu import would say "Ubuntu's triage data is out of date" on the tier and "not available" on the tab. Once `ubuntu` joins `SOURCED` the two agree; a spec renders a stale Ubuntu tracker on both.
- **The Risk page's suffix** (review of #428). A stale Ubuntu tier qualifier on the Risk page gains "; Ubuntu 26.04 LTS hosts are scored with the last imported data" (words table, "Risk tier qualifier"), using UB-DASH's codename-free label. The state is reachable only from this issue, so whichever of this issue and UB-DASH lands second adds it.

## Test notes

- Specs over UB-SPIKE's VEX fixtures:
  - each status stored as mapped;
  - an unreadable note stored as `needs_triage`;
  - a truncated document held back by the guard;
  - a decompression bomb fixture (small compressed, over the decompressed cap) refused with nothing stored;
  - a redirect to another host refused;
  - Debian's tracker import is unchanged;
  - the manual refresh: a Ubuntu refresh chains Ubuntu's triage only, a Debian refresh Debian's only, with the audit entry and the words above; with `FLEET_UBUNTU_TRIAGE_URL` empty, nothing is chained.
- The real archive's import time and peak memory are in the PR.

## Open questions

None. The fallback is decided ([owner decision 2](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07): automatic, OSV alone), and so are the source and egress (decisions 4 and 8).

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): once-over default 2 (the Ubuntu chip). Decided here 1 and 2 are applied by UB-TRIAGE-RULES.
