# UB-DEVIATIONS: Show baseline deviations on the host page and in the operator API

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 8 on 2026-12-07; its 11 conservative defaults still await the owner's OK, and a change to one changes this spec in the same PR as the code.

## UB-S16: The baseline file

`cmdb/config/baselines/ubuntu-26.04.yml` holds ADR 0036's baseline B2 to B7 as data:

- the allowed apt hosts (the Ubuntu archive and the mirror the owner names), suites and components;
- the allow-listed vendor repositories for op-works' service roles (owner decision 7), each with its host and suite, for example Docker's and PostgreSQL's PGDG;
- needrestart's expected effective mode, `l` (owner decision 5);
- the expected kernel metapackage;
- Pro and Livepatch expected off (or on, if decision 1 is B);
- automatic updates on;
- no snaps.

It is checked when the server starts: a malformed file stops it. Hostnames in the file are `example.lan` placeholders in the repository; the deployment sets the real mirror through a setting, `FLEET_UBUNTU_APT_HOSTS`.

## UB-S17: Evaluation and display

- `BaselineEvaluation` runs on each new config snapshot of a Ubuntu host. It is fixed code, not CIS-aligned rules, so it changes no pass rate. It writes a short list of deviation codes and the facts behind each to a column of the host's summary row, so pages read them in the host statement. The codes:
  - `kernel_track_hwe` (keyed only on a `-hwe-` metapackage, so a `linux-virtual` host is not flagged);
  - `apt_sources_outside_baseline` (naming the entries; an allow-listed vendor repository is not one);
  - `vendor_packages_untracked` (with the count; not a deviation, a note that these packages are "vendor, not tracked");
  - `needrestart_not_list` (the effective mode is not `l`; `ubuntu_auto` says "services restart automatically after unattended upgrades");
  - `pro_attached`;
  - `livepatch_active`;
  - `auto_updates_off`;
  - `snaps_installed` (with the count);
  - `baseline_unknown` (a fact unreadable or missing, for example from an older agent).
- `kernel_not_matched` comes from UB-KERNEL's evaluation column.
- **The host page** shows a "Baseline" panel: "Matches the op-works baseline (as of <snapshot time>)" only when every fact was read and none deviates; otherwise each deviation in words, with what it means for the counts. Snaps and outside sources say "packages from these sources are not checked" (ADR 0036, honesty rules 5 and 6).
- **The fleet list** gains a "Deviates from the baseline" filter on an indexed summary column, in keyset pages.
- **The Packages tab** marks each package in `apt.vendor_packages` "vendor, not tracked".
- **The views** (the Baseline panel, the filter, the Packages tab's mark) follow UB-DASH's mockup UB-D01, which covers them; they are built only after the owner approves it.
- **The operator API's compliance read** (`docs/api/operator/`, OP-COMPLIANCE) returns each code as a host-scoped caveat in the same number of statements. The contract and examples are updated, and "Not covered" names what is still not detected.
- **A host outside the fleet profile** (plan once-over, 2026-12-07) (an interim or other-LTS Ubuntu, or another Debian release) gets a host caveat, `distribution_not_in_profile`, on both parts of the compliance read. Without it, its CIS part reads as evaluated with every rule `not_applicable`, so `failed` is 0 and a tool gating on that count would pass it (honesty rule 1). A default of this once-over, listed in its PR for the owner's OK; ADR 0033 already makes a tool treat an unknown code as not accepted.
- **The contract's words** (plan once-over, 2026-12-07) (`docs/api/operator/README.md`): `tracker_data_stale` means "the triage data of the host's distribution (Debian's tracker, Ubuntu's VEX data) is stale or was never imported", and `retriage_pending` names "a distribution's triage change"; "Not covered" adds what Ubuntu leaves undetected (universe packages with no Pro fix published, vendor packages' flaws, snaps); `docs/operations/fleet-operations.md`'s gating section lists the new codes.
- **Settings:** `docs/operations/configuration.md` documents `FLEET_UBUNTU_APT_HOSTS`.
- **Freshness caveats** (`advisory_data_stale`, `tracker_data_stale`) are computed from the sources of the host's own ecosystem (ADR 0036, honesty rule 8); this holds for the host tab's qualifiers too. UB-PROFILE (advisory data per profile) and UB-TRIAGE-SOURCE (UB-S14a, triage data per tracker) build it; this issue's specs check it once more in the compliance read beside the new codes.

## Test notes

- Specs:
  - each code for its fixture;
  - a baseline host with every fact read gets none;
  - an unreadable fact gives `baseline_unknown` and no "matches" text;
  - a stale Debian tracker does not mark a Ubuntu host, and the reverse;
  - the compliance read's statement count is unchanged (query-count spec).
- axe-core reports no violations on the host page.

## Open questions

- **Which vendor repositories are on the allow-list?** [Owner decision 7](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07) names Docker's and PGDG "for example"; `config/baselines/ubuntu-26.04.yml` needs the exact list, each with its host and suite. It is the same answer as UB-AGENT-EVIDENCE's question.

Pending ADR 0036 defaults this issue builds on (not blocking): decided here 3 (`livepatch_active` is shown, never credited), 5 (`kernel_track_hwe` is a deviation, not a refusal) and 11 (the baseline is a file in fleet-cmdb).
