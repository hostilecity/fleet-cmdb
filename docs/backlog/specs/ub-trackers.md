# UB-TRACKERS: Triage freshness and words per distribution's tracker

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Split out of UB-TRIAGE-SOURCE by the review of #394 (2026-12-07). Whatever UB-SPIKE finds about Ubuntu's VEX data, every page must stop reading Debian's tracker for Ubuntu hosts (honesty rule 8) and must say when a host's distribution has no triage data (honesty rule 3). This issue does that, with no Ubuntu importer; UB-TRIAGE-SOURCE adds the importer, or is closed as not planned under option B of decision 2. It replaces once-over default 3, which existed only because the two were one issue.

## UB-S40: Freshness per tracker, everywhere

Today every freshness reader asks Debian's tracker (`DebianTriage::Freshness`, keyed by release). Each reads the tracker of the host's profile instead (honesty rule 8: a stale Debian tracker never marks a Ubuntu host, and the reverse), in the same number of statements:

- `HostSummary` and `HostsController`'s scores (the fleet list's tier qualifier);
- `HostComplianceRead`'s `tracker_data_stale` (the operator API);
- `FleetRisk.stale_ecosystems` and `RiskController` (which hosts the Risk page withholds, and its tracker lines);
- `ExposureHelper`'s qualifier text ("Debian's tracker data is out of date or not imported" becomes "<tracker>'s triage data …") and `VulnerabilityExposure::SOURCE_NAMES`;
- `TriageDataSources` (one panel per tracker on Data sources);
- `Backports` keeps reading Debian's tracker only (Debian's backports).

**Words elsewhere:** the audit log's triage entries (`advisory.triage_imported`, `triage_import_failed`, `triage_import_held_back`) carry `tracker` and their words name it ("Ubuntu triage imported"); the evaluation run's label reads "… exploitation signals or a distribution's triage changed"; `bin/rails advisories:status` prints each tracker's freshness, and `advisories:triage_import` and `advisories:triage_refresh` take `TRACKER=` (only `debian` exists until UB-TRIAGE-SOURCE).

**Docs:** `docs/operations/health-and-jobs.md` gains a "Ubuntu triage" section beside "Debian triage", saying for now that it is not available and what that means for the buckets (UB-TRIAGE-SOURCE fills in the source); `docs/operations/README.md`'s row names both.


**Mapping a profile to its tracker** (review of #420). UB-PROFILE added `DebianTriage::Releases.tracker_release(os)` → `[tracker, release]` and kept `for_os`, `for_ecosystem`, `table` and `in_use` on Debian's tracker. When the readers move to `tracker_release`, a profile key is mapped to its os through `Ecosystems::TABLE.key(Ecosystems.primary(profile))`, never by splitting the key: `for_ecosystem` splits on the first `:`, so `"Ubuntu:26.04:LTS"` becomes `["Ubuntu", "26.04:LTS"]`, which no tracker table matches, and a `+pro` key would be worse.

## UB-S41: The host tab's words and "not available"

`DebianTriageHelper` becomes per tracker (`host_vulnerabilities/show.html.erb`, `package.html.erb`, `_groups.html.erb`):

- the legend names the host's tracker and source ("Ubuntu: … lines are Ubuntu Security's own status for resolute, from Canonical's VEX data"), or says the host's distribution has no triage data;
- the "Debian: no security update planned" chip is shown only on Debian hosts (UB-TRIAGE-SOURCE adds Ubuntu's);
- the package page's "Debian triage for" line reads "<tracker> triage for <release>", or "Ubuntu's triage is not available";
- "not available" reasons (`FindingTriage::REASONS`) name the host's tracker and its setting;
- **Data sources** has a panel per tracker (`TriageDataSources`): Debian's as today, and Ubuntu's saying "Ubuntu's triage: not available" until UB-TRIAGE-SOURCE imports it, or "turned off on this server" when its URL is empty;
- the tier qualifier says "not checked against Ubuntu's triage" (honesty rule 3).
- **The views** follow the approved mockups (UB-MOCKUP).

## As built (UB-TRACKERS, PR on 2026-12-08)

Built on #420's tracker table, with #420's owner items approved on 2026-12-08 (Debian's import and triage rules stay on `for_os`; an unknown tracker stops the boot).

- **Lookup.** `DebianTriage::Releases.for_profile(profile)` maps a profile to `[tracker, release]` through `Ecosystems::TABLE.key(Ecosystems.primary(profile))`, so `Ubuntu:26.04:LTS` and every `+pro` key map to `["ubuntu", "resolute"]`. `DebianTriage::Freshness.statuses` returns one status per tracker and release (still one statement), each with its `tracker`; `Freshness.for_profile(statuses, profile)` is what every per-host reader takes. `DebianTriage::Trackers` holds each tracker's words and whether this server has a source for it (`SOURCED`: Debian's only); a missing tracker's words stop the boot.
- **Readers moved:** `HostSummary#tracker_status`, the fleet list's cells (`ExposureHelper`), `RiskController` (tracker line and withheld profiles), `HostComplianceRead#tracker_stale?`, `FindingTriage` and the host tab and package page (`tracker_release`), `TriageDataSources` (a panel per tracker). Debian's import, `Backports` and `VulnerabilityTriage::Base` stay on Debian's `for_os`, as #420 item 2 approved.
- **"Not available".** A tracker with no source and no current data reads as never imported: the tier says "not checked against Ubuntu's triage", the run is withheld ("Ubuntu's triage data is out of date or not imported"), the Risk page counts the host as withheld, and the compliance read carries `tracker_data_stale`. The tab draws it as the approved mockup does (states.html#no-triage, review of #428): no notice, the qualified tier, and the legend "Ubuntu's triage for resolute is not available on this server, so no Ubuntu line is shown beside findings. The rules that need it (F2, I3, I4, N3 for "ignored", L4) do not apply, which is more cautious."; no chip; the package page reads "Ubuntu triage for resolute (Ubuntu 26.04). Ubuntu's triage is not available". A stale Ubuntu tier reads "Ubuntu's triage data is out of date" (the approved words); Debian's keep "not re-checked against Debian's tracker since …".
- **Data sources.** Debian's panel as before; Ubuntu's ("Ubuntu's triage: not available", data-sources-states.html#s-tna) once an active host uses `resolute` or Ubuntu data is stored, so a Debian-only page is unchanged in words and statements. Its words are the mockup's alone, and it costs no statement: its freshness line comes from the statuses and host counts the panels share. "Turned off on this server" for Ubuntu comes with `FLEET_UBUNTU_TRIAGE_URL` in UB-TRIAGE-SOURCE.
- **Words.** Audit entries of the three triage actions record `tracker` and their label names it, built per tracker and action rather than from the filter's labels (an entry without one is Debian's); the action filter's labels are unchanged. The evaluation run label, the Risk page's withheld line and the run's withheld reason use the words this spec and the words table give, for Debian hosts too. Every other Debian word is unchanged. An Ubuntu release outside the table (24.04) names Ubuntu's triage, by its os id.
- **Left for later.** UB-TRIAGE-SOURCE: Ubuntu's importer, lines, chip, setting and "turned off" state (it adds `ubuntu` to `Trackers::SOURCED`). UB-DASH and UB-TRIAGE-SOURCE, whichever lands second: the Risk page's "; Ubuntu 26.04 LTS hosts are scored with the last imported data" after a stale Ubuntu qualifier, which needs UB-DASH's codename-free label and is reachable only with UB-TRIAGE-SOURCE (both specs say so).

## Test notes

- A stale Debian tracker leaves a Ubuntu host's tier, the Risk page's withholding and its compliance read untouched, and the reverse (a Ubuntu tracker row written by hand in the spec).
- With no Ubuntu triage: Data sources, the tier, the legend and the package page say "not available"; nothing reads Debian's tracker for a Ubuntu host.
- Debian's pages, words and statement counts unchanged (request and query-count specs); axe-core on the changed pages.

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none. It replaces once-over default 3 (withdrawn by the split).
