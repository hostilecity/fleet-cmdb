# UB-DEVIATIONS: Show baseline and package-source deviations on the host page and in the operator API

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-S16: The baseline files

`server/config/baselines/ubuntu-26.04.yml` holds ADR 0036's baseline B2 to B7 as data:

- the allowed apt hosts (the Ubuntu archive and the mirror the owner names), suites and components;
- the allow-listed vendor repositories (owner decision 7): Docker (`download.docker.com`) and PostgreSQL's PGDG (`apt.postgresql.org`), and nothing else (owner, 2026-12-07, second round on #394), each with its Ubuntu suite;
- needrestart's expected effective mode, `l` (owner decision 5);
- the expected kernel metapackage;
- Ubuntu Pro optional, ESM only: when `pro.attached` is true, both `esm-infra` and `esm-apps` enabled; Livepatch expected off (ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08), owner 2026-12-08; this replaces "Pro and Livepatch expected off");
- automatic updates on;
- no snaps.

**`server/config/baselines/debian-13.yml`** ([owner decision 10](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07), 2026-12-07) holds Debian's package sources only, in the same `apt:` shape:

- the allowed apt hosts (the Debian archive, its security host, and the mirror the owner names), suites (`trixie`, `trixie-updates`, `trixie-security`, and `trixie-backports`, which Debian's matching supports, ADR 0011) and components (`main`, `contrib`, `non-free`, `non-free-firmware`);
- the allow-listed vendor repositories for Debian: the same two vendors, Docker (`download.docker.com`) and PostgreSQL's PGDG (`apt.postgresql.org`), with their Debian suites (Docker's and PGDG's Debian repositories are separate from their Ubuntu ones). Any other repository is flagged on both distributions.

Debian has no other baseline item: no kernel, Pro, Livepatch, snap, needrestart or automatic-update expectation, so none of those codes is ever given to a Debian host.

Both files are checked when the server starts: a malformed file stops it, and so does a vendor repository listed for a distribution it does not name. The files name the distributions' own archive hosts, which are public; the deployment adds its mirrors through settings, `FLEET_UBUNTU_APT_HOSTS` and `FLEET_DEBIAN_APT_HOSTS` (review of #499; the files held `example.lan` placeholders before). The agent's manifest parameters for `apt.vendor_packages` are built from these files, per distribution (UB-AGENT-EVIDENCE).

## UB-S17: Evaluation and display

- `BaselineEvaluation` runs on each new config snapshot of a Ubuntu host, and of a Debian host for its package sources only (`apt_sources_outside_baseline`, `vendor_packages_untracked`, and `baseline_unknown` when those two facts are unreadable or missing, for example from an older agent). It is fixed code, not CIS-aligned rules, so it changes no pass rate. It writes a short list of deviation codes and the facts behind each to a column of the host's summary row, so pages read them in the host statement. The codes:
  - `kernel_track_hwe` (keyed only on a `-hwe-` metapackage, so a `linux-virtual` host is not flagged);
  - `apt_sources_outside_baseline` (naming the entries; an allow-listed vendor repository is not one);
  - `vendor_packages_untracked` (with the count; not a deviation, a note that these packages are "vendor, not tracked");
  - `needrestart_not_list` (the effective mode is not `l`; `ubuntu_auto` says "services restart automatically after unattended upgrades");
  - `pro_services_incomplete` (Pro attached without `esm-infra`, `esm-apps` or both, with the missing services in its facts; Amendment 1, A3 and A4). A Pro-attached host with both services gets no code: Pro is allowed since 2026-12-08, and `pro_attached` is no longer a code (A2);
  - `pro_contract_expired` (owner, 2026-12-08, on #418; ADR 0036 Amendment 1, "Expired contracts"): `pro.contract_expires` is present and earlier than the server's clock when the baseline is evaluated, with the date in its facts. The host is on the standard profile (UB-PRO), whatever `pro.services` lists, and gets no `pro_services_incomplete` for the same cause. The date is compared on every config report, not only on a changed snapshot, so a lapse shows within one report interval. A present but unreadable date is `baseline_unknown` (as A5); no date at all changes nothing, and the panel's Pro line says "Contract expiry is not checked";
  - `livepatch_active` (unchanged: Livepatch stays outside the baseline, since it ships only as a snap and B7 purges snapd; never credited);
  - `auto_updates_off`;
  - `snaps_installed` (with the count);
  - `baseline_unknown` (a fact unreadable or missing, for example from an older agent, or `pro.attached` true with `pro.services` unreadable; Amendment 1, A5).
- `kernel_not_matched` comes from UB-KERNEL's evaluation column (`host_vulnerability_evaluations.kernel_not_matched`, #384: true, false, or NULL when not checked). This issue copies it to the summary row with the other codes, and with it draws what UB-KERNEL left (#384's pull request): the tier qualifier "kernel findings may be incomplete" (host tab, fleet list's Exposure cell, Risk page's tier line, `words.html`), and the notice's "(from <metapackage>)" and "See the baseline" link (`states.html#hwe`).
- **The host page** shows a "Baseline" panel, with the host's Pro state as information ("Ubuntu Pro: not attached", or "Ubuntu Pro: attached, esm-infra and esm-apps"; not a deviation), with "Contract expiry is not checked yet" after it until UB-SPIKE's VM capture confirms the expiry field, and "Contract expires <date>" once it is read (approved mockup `baseline-panels.html#u-expired`). It shows "Matches the op-works baseline (as of <snapshot time>)" only when every fact was read and none deviates; otherwise each deviation in words, with what it means for the counts. Snaps and outside sources say "packages from these sources are not checked" (ADR 0036, honesty rules 5 and 6).
- **The fleet list** gains a "Baseline" filter with one choice, **"Deviates or not known"** (the approved mockup `fleet.html`, named after the review of #418; the owner confirmed it for the fleet list on 2026-12-12), on an indexed summary column, in keyset pages: hosts with any deviation code, `baseline_unknown` included; not a host whose only note is `vendor_packages_untracked`. The row line under the distribution ("Deviates from the baseline", "Baseline not known") and the empty state (`states.html#fleet-empty`) come with it. UB-DASH (#392) built the Distribution column and filter beside it, and left the Baseline filter here, since no deviation code is stored before this issue (an empty filter would read as "every host matches").
- **The Packages tab** marks each package in `apt.vendor_packages` "vendor, not tracked", on Debian and Ubuntu hosts alike.
- **On a Debian host** the panel is "Package sources": "Packages come only from Debian's archive and the allow-listed vendor repositories (as of <snapshot time>)" when both facts were read and nothing deviates; otherwise the deviation or the vendor note in words. The fleet list's "Deviates or not known" filter includes Debian hosts with `apt_sources_outside_baseline`.
- **The views** (the Baseline panel, the filter, the Packages tab's mark) follow the approved mockups (UB-MOCKUP, which blocks this issue).
- **The operator API's compliance read** (`docs/api/operator/`, OP-COMPLIANCE) returns each code as a host-scoped caveat in the same number of statements. The contract and examples are updated, and "Not covered" names what is still not detected.
- **A host outside the fleet profile** (plan once-over, 2026-12-07) (an interim or other-LTS Ubuntu, or another Debian release) gets a host caveat, `distribution_not_in_profile`, on both parts of the compliance read. Without it, its CIS part reads as evaluated with every rule `not_applicable`, so `failed` is 0 and a tool gating on that count would pass it (honesty rule 1). Decided by the owner 2026-12-07 (ADR 0036, once-over default 1); ADR 0033 already makes a tool treat an unknown code as not accepted. **Served since UB-API (#427, 2026-12-12)**, for a host whose `distribution` is null or not in the profile; this issue keeps the host page's panel for it and the other codes.
- **The contract's words** (plan once-over, 2026-12-07) (`docs/api/operator/README.md`): `tracker_data_stale` means (done by UB-TRACKERS, 2026-12-12, with "or is not available on this server") "the triage data of the host's distribution (Debian's tracker, Ubuntu's VEX data) is stale or was never imported", and `retriage_pending` names "a distribution's triage change"; "Not covered" adds what Ubuntu leaves undetected (universe packages with no Pro fix published, vendor packages' flaws, snaps); `docs/operations/fleet-operations.md`'s gating section lists the new codes.
- **Settings:** `docs/operations/configuration.md` documents `FLEET_UBUNTU_APT_HOSTS` and `FLEET_DEBIAN_APT_HOSTS`.
- **Freshness caveats** (`advisory_data_stale`, `tracker_data_stale`) are computed from the sources of the host's own ecosystem (ADR 0036, honesty rule 8); this holds for the host tab's qualifiers too. UB-PROFILE (advisory data per profile) and UB-TRACKERS (UB-S40, triage data per tracker) build it; this issue's specs check it once more in the compliance read beside the new codes.

## As built (#388)

Where this differs from the text above, this section holds.

- **The codes are not stored.** `BaselineEvaluation` works them out where they are shown (the host statement, the compliance read's one statement), from the facts of `host_configs`, the os, `kernel_not_matched` and the clock. A stored list would go stale by itself: a contract lapses and a report becomes overdue with no write. Only the state is stored, for the filter: `host_configs.baseline_state` (written on every config report, changed or not, and when an inventory brings another os) and `host_compliance_summaries.baseline_state` (0 matches, 1 deviates, 2 not known; kept by triggers, `host_compliance_summaries_baseline`), with a partial index over the active hosts that do not match.
- **Not known** (`baseline_unknown`) is also: no config report, one received before the host's newest credential (the previous machine's), one that is over 3 days old (`BaselineAgeJob` stores it hourly for the filter), and on Ubuntu a running kernel no matching run has checked. Both states start at 2, so every host is "not known" until its next config report after the upgrade.
- **The owner's decisions on #498** (2026-12-22) hold here too: a contract counts as expired from 00:00 UTC of the day it names, a date that is present and cannot be read means that the host does not count as a Pro one (the panel says so), and a config report is no evidence after 3 days. The panel, the stored state and the API take these rules from `ProEvidence` (#389), as matching does, so a report's age counts from when it was collected if that is earlier than when it arrived. The panel gives a report that same one date.
- **The filter** also lists hosts outside the fleet profile (they have no baseline to match), and hosts with no config report.
- **The API's codes** are caveats of the vulnerabilities part only, after `distribution_not_in_profile`, listed whether or not the part is evaluated. A host outside the profile has none.
- **Archive hosts.** The files allow `archive.ubuntu.com`, `security.ubuntu.com` and `ports.ubuntu.com`, and `deb.debian.org` and `security.debian.org`, by exact name (ADR 0036 B3: the archive or its mirror). Each setting adds mirrors.
- **`security_source_missing`** (review of #499; its text "No security update source is enabled." approved by the owner on 2026-12-22): no enabled source has a `-security` suite with `main`, an empty source list included. On both distributions. Ubuntu Pro's suites do not count. A source list that was not read is `baseline_unknown` instead.
- **The kernel check counts only for the machine and the kernel the host runs now.** After a re-enrollment, or a boot into another kernel, it is not known until a matching run has read the new machine's inventory and packages (`BaselineEvaluation.kernel_sql`, and the same in the database function). #430's `HostEvidence` also clears it as a re-enrollment starts.
- **A pending host** has no report of its current machine, so its panel says that none was sent. The same until a re-enrolled host's new machine sends its inventory, also when the previous machine's release was outside the fleet profile: the panel names no release. The API then gives `distribution_not_in_profile` and no baseline code, since the host's `distribution` is null.
- **Ubuntu Pro's own sources** (`esm.ubuntu.com`, the four `resolute-*` ESM suites) are in the baseline file and are allowed unless the host says that it is not attached.
- **"(N now)"** counts the open Needs attention findings whose only fix is in the services the item names, by their verdicts' pocket: one more query, only on a host with such an item and such findings. No number is given between a change of the evidence (a contract that lapses, a service switched off) and the match that moves the host, since its findings are then still another profile's; the Vulnerabilities tab shows the panel's own Pro state line until then.

## Test notes

- Specs:
  - each code for its fixture;
  - expired contracts (owner, 2026-12-08): a host with both services and `pro.contract_expires` yesterday gets `pro_contract_expired` and no other Pro code; the same host with tomorrow's date gets none, and gets the code after a later config report with no changed fact once the date has passed; no date gives none; an unreadable date gives `baseline_unknown`;
  - Pro (Amendment 1): a Pro host with both ESM services gets no code; one with only `esm-infra`, only `esm-apps` or neither gets `pro_services_incomplete` naming what is missing; `pro.services` unreadable gives `baseline_unknown`; Livepatch enabled gives `livepatch_active`;
  - a baseline host with every fact read gets none;
  - an unreadable fact gives `baseline_unknown` and no "matches" text;
  - a stale Debian tracker does not mark a Ubuntu host, and the reverse;
  - Debian (owner decision 10): a host with a Docker package from Debian's allow-listed repository gets `vendor_packages_untracked` and the mark, one with any other repository gets `apt_sources_outside_baseline`, one whose agent does not report the facts gets `baseline_unknown`, and none gets a Ubuntu-only code;
  - the compliance read's statement count is unchanged (query-count spec).
- axe-core reports no violations on the host page.

## Open questions

None. The allow-list is decided (owner, 2026-12-07): Docker and PGDG only, any other repository flagged on both distributions.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 3 (`livepatch_active` is shown, never credited; still a deviation after Amendment 1), 5 (`kernel_track_hwe` is a deviation, not a refusal) and 11 (the baseline is a file in Fleet Security), and once-over default 1 (`distribution_not_in_profile`). Amendment 1 (owner, 2026-12-08) and its conservative defaults A2 (`pro_attached` dropped, not kept as an informational code), A3 (one code naming the missing services in its facts) and A5 (unreadable services are `baseline_unknown`), approved by the owner on 2026-12-08.
