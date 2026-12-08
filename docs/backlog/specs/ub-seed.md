# UB-SEED: Seed and simulate a mixed Debian and Ubuntu fleet

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Added by the plan once-over (2026-12-07, refs #378). UB-MATCH, UB-DASH and UB-PRO each measure a fleet half Debian and half Ubuntu at 100,000 hosts (ADR 0036 section 12), but `bin/benchmark seed` copies one Debian 13 template host and imports only `Debian:13` advisories (`script/benchmark/seed.rb`, `jobs.rb`), and `bin/simulate-fleet` reports only Debian 13 (`lib/fleet_simulator/phase2.rb`). This issue makes both tools take a Ubuntu share, so the measuring issues need not each build it.

## UB-S32: `bin/benchmark seed`

- `--ubuntu-share PERCENT` (0 to 100, default 0). With 0 the seed is exactly today's (a spec compares the tables' row counts on a small seed).
- With a share, the seed builds **two template hosts** through the real API and jobs: today's Debian 13 one and a Ubuntu 26.04 one, whose inventory reports `ubuntu` `26.04` and whose packages carry Ubuntu version strings (`ubuntu` revisions, a `linux-signed` kernel image and its module companion). Simulated advisories are imported for each ecosystem it needs (`Ubuntu:26.04:LTS` records in the OSV shape, with a few `Ubuntu:Pro:26.04:LTS` fixes once UB-MATCH stores them; the seed skips what the code does not have yet). Hosts are copied from either template in the share given, in SQL, as today.
- `--advisories-per-source` and `--package-variants` apply to both templates.
- CIS results: each template evaluates the rules for its own distribution. Until UB-CIS lands, the Ubuntu template has only `not_applicable` results, and the seed says so.
- Pro hosts are not seeded here: UB-PRO adds `--pro-share PERCENT` once the Pro evidence and profile exist, and measures with 10%. Its Pro hosts report Pro attached with both `esm-infra` and `esm-apps`, the baseline's Pro setup since the owner allowed Pro on 2026-12-08 (ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08)), so they are matched on `+pro`.
- `bin/benchmark jobs` times an advisory import of one changed source **per ecosystem** (today `{ "Debian:13" => [...] }` only), so UB-MATCH can show that a Ubuntu import does not re-match Debian chunks.
- `docs/operations/benchmark.md` documents both options and says the seeded fleet has two template distributions.

## UB-S33: `bin/simulate-fleet`

- `--ubuntu-share PERCENT` (default 0): that share of simulated hosts report Ubuntu 26.04's os-release and the Ubuntu package listing, from the shared examples in `docs/api/examples` (a Ubuntu example is added there and validated by the contract specs).
- `--phase2` imports simulated advisories and rules for each distribution present.
- `docs/operations/fleet-simulator.md` documents it.

## Test notes

- Specs for both options at a small size (10 hosts, half Ubuntu): each host's ecosystem, its findings come from its own ecosystem's advisories, and a share of 0 seeds as today.
- The contract specs pass with the new Ubuntu examples.
- Drop the benchmark databases afterwards.

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none.
