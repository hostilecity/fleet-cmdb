# UB-MATCH: Match Ubuntu hosts, with signed kernel sources and Pro fixes shown

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

## UB-S08: Matching on the standard profile

- A Ubuntu host's ecosystem is `Ubuntu:26.04:LTS` (UB-PROFILE). Chunks are matched for it as for `Debian:13` (ADR 0028): verdicts and evaluations keyed by ecosystem, and locks keyed `"Ubuntu:26.04:LTS:<chunk id>"`.
- **Pro fixes.** `chunk_matches` gains `pro_fixed_version`. When the same advisory names the verdict's source under `Ubuntu:Pro:26.04:LTS` with a fix, that version is stored there. It is never `fixed_version`, never counts as fixable (VT-FIXABLE), and never resolves a finding. It is compared like any column by ADR 0034's change test, so a new Pro fix re-triages its hosts.
- **The host's fix** is the standard ecosystem's. A finding resolves only on the standard data, exactly as for Debian. An installed `~esm` or `+esm` version with no Pro evidence stays matched on the standard data (ADR 0036, alternatives).
- **Signed sources.** `config/signed_sources.yml` gains a `Ubuntu:` family with `linux-signed` mapped to `linux`, version rule `binary`, after checking UB-SPIKE's listing that the image's version is the kernel's (`7.0.0-22.22` from both). Any other signed source in the listing is either added with its reason or listed as left out with its reason, as the Debian rows are.
- **Not evaluated** cases are unchanged (`HostContext`).

## UB-S09: Scale

- ADR 0034's runs need no change: the bound comes from one sequence for every import. The spec shows that a Ubuntu import's run selects no Debian host.
- **Benchmark:** seed 100,000 hosts, half Debian 13 and half Ubuntu 26.04, with about 4,000 findings per host (VT-M6). Record:
  - a full Ubuntu match (distinct chunks, verdicts, time);
  - the run of one changed kernel advisory (hosts touched, time);
  - the statements and database time of the fleet list, the Risk page and a host's Vulnerabilities tab against a Debian-only seed of the same size.
  - Drop the benchmark databases afterwards.
- The number of statements per page is unchanged.

## Test notes

- Specs over UB-SPIKE fixtures: open and resolve on a Ubuntu host; a Pro-only fix stored in `pro_fixed_version` and not fixable; the signed image matched as `linux`.
- A mixed fleet's Debian findings are identical to a Debian-only fleet's.
- The benchmark numbers are in the PR.
