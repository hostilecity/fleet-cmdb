# UB-API: The host's distribution in the operator API's host and compliance reads

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

[Owner decision 9](../../decisions/0036-ubuntu-2604-lts.md#decided-by-the-owner-2026-12-07) (2026-12-07, on the plan once-over #394): "add `distribution` to the v1 host and compliance reads, as a new issue". It is additive. The once-over PR already added `distribution` to the v1 schemas as an **optional** property, with examples, and documented it in FR-S.6 and the contract README, so a client can prepare for it; this issue serves it.

## UB-S38: The field

- **Shape** (`docs/api/operator/schemas/v1/host.response.schema.json`, `hosts.response`, `host-token.response`, `compliance.response`): `distribution` is `{ "id", "version_id", "in_fleet_profile" }` or `null`.
  - `id` and `version_id` are the latest inventory's `os.id` and `os.version_id` (os-release), each at most 64 characters, `null` when the host did not report it. Self-reported, like every agent fact (threat model U6).
  - `in_fleet_profile` is `true` only when the pair is exactly a row of `Ecosystems::TABLE` (`debian` `13`, `ubuntu` `26.04`; UB-PROFILE), compared as HostContext compares it (`Ecosystems.for_os`: `version_id` exactly, `id` without regard to case; `id` is returned as reported). `false` for `ubuntu` `26.10` or `24.04`, another distribution, or a missing `version_id`.
  - `null` before the host's first inventory (a pending host, or one that never reported).
  - `null` from a re-enrollment until the rebuilt machine reports (review of #427, B1, 2026-12-12): while the host is pending, and while its inventory was received before its newest agent credential was created (the previous machine's). Read in the same statement, by a probe of `agent_credentials`' host_id index. A revoked or retired host keeps what its last machine reported.
  - Never `pretty_name`, the kernel or anything else from the inventory: the read stays as narrow as ADR 0033 made it.
  - **Ubuntu Pro is no part of it** (ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08), owner 2026-12-08): a Pro host reads `ubuntu` `26.04`, `in_fleet_profile: true`, like any 26.04 host, and the read never shows a `+pro` profile key. A Pro host missing an ESM service is the compliance read's `pro_services_incomplete` caveat (UB-DEVIATIONS), not a field here.
- **Where:** every answer that carries a host (`GET /hosts/:id`, `GET /hosts?hostname=`, the pre-register, new token, re-enroll and retire answers) and `GET /hosts/:id/compliance` (top level, beside `host_id`).
- **Cost:** the host reads add the inventory's two fields to the statement that loads the host (or the page of hosts), so each read keeps its number of statements at any fleet size (query-count specs). The compliance read already loads the host's context.
- **Schemas:** once served, `distribution` moves into each schema's `required` list; the invalid example `distribution-without-profile-flag.json` stays. A v1 client that validated against the earlier schema still validates (the property was already declared). Each schema also refuses `in_fleet_profile: true` beside a null `id` or `version_id` (invalid example `in-profile-without-version.json`), so the contract itself says an in-profile answer is never partly unknown (built 2026-12-08).

- **The caveat `distribution_not_in_profile`** (ADR 0036 once-over default 1, decided by the owner 2026-12-07) is served here on both parts of the compliance read, for a host whose `distribution` is `null` or has `in_fleet_profile: false`, from the same row as `distribution` (no statement added). Taken from UB-DEVIATIONS (#388) on the review of #427 (2026-12-12), because the field ships with CD on merge and an off-profile host's CIS part otherwise reads as evaluated with every rule not applicable.

## UB-S39: Docs

- `docs/api/operator/README.md`: drop "optional until UB-API is deployed" and say from which release the field is present.
- `docs/operations/fleet-operations.md`: a provisioning tool can compare `distribution` with the image it built, and should treat `in_fleet_profile: false` or `null` as not accepted, and a CIS part with `score: null` as having checked nothing (an in-profile release with no rules, such as Ubuntu 26.04 before UB-CIS).
- FR-S.6 already describes the field (once-over PR).

## Test notes

- Request specs for each endpoint: a Debian 13 host, a Ubuntu 26.04 host, a Ubuntu 26.04 host with Pro attached (the same `distribution`), a Ubuntu 26.10 host (`in_fleet_profile: false`), a pending host (`null`), a host whose inventory has no `version_id`; each answer validates against its schema.
- Query-count specs for `GET /hosts` with 1 and 50 hosts, and for the compliance read, unchanged in count.
- The contract spec passes with `distribution` required.

## Open questions

None. The field is decided by owner decision 9.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none.
