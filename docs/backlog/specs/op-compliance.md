# OP-COMPLIANCE: Read a host's CIS-aligned summary and vulnerability buckets

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-04** ([ADR 0033](../../decisions/0033-operator-api.md)). The third of three issues, built after [OP-HOSTS](op-hosts.md).

## Scope

`GET /api/operator/v1/hosts/:id/compliance` (scope `compliance:read`), for any host, retired included. A read: not audited, and not limited to the credential's own hosts.

| Field | Source |
|---|---|
| `cis.evaluated` | Whether the host has any `CisResult` other than `not_evaluated` |
| `cis.evaluated_at` | The latest `cis_results.evaluated_at` for the host |
| `cis.passed`, `cis.failed`, `cis.not_readable`, `cis.not_applicable` | Counts of the host's `CisResult` rows by result, with the same rows and filters as the host's Configuration tab |
| `cis.score` | `passed / (passed + failed + not_readable)`, the same formula as `host_compliance_summaries.pass_rate` (not-applicable rules are left out); `null` when that sum is 0 |
| `cis.failing_rules` | The `cis_rules.key` of every rule whose result is `fail`, sorted. Keys only, never rule text (ADR 0010 wording stays inside the app). The rule set is bounded, so there is no paging |
| `vulnerabilities.evaluated` | `host_compliance_summaries.vuln_evaluated` |
| `vulnerabilities.fix`, `.attention`, `.low_risk`, `.ignorable` | `host_compliance_summaries.vuln_fix`, `vuln_attention`, `vuln_low_risk`, `vuln_ignorable` ([ADR 0026](../../decisions/0026-dashboard-summaries-and-keyset-pages.md), [ADR 0032](../../decisions/0032-vulnerability-triage-buckets.md)) |

- CIS and vulnerabilities each carry their own `evaluated` flag, since a host can have one and not the other (compare `nothing_evaluated`). A part that was never evaluated returns `"evaluated": false` and no counts, not zeros.
- The CIS fields read the same `CisResult` rows the Configuration tab reads, so they match it exactly. The bucket counts read the per-host summary row, as the dashboard's fleet and risk pages do; like those pages, they can lag an advisory import until `ComplianceSummaryRecountJob` has run (ADR 0026). The API docs say so.

## Acceptance criteria

- [ ] The CIS fields match the host's Configuration tab, and the bucket counts match the host's summary row, for the same fixtures (spec over fixtures)
- [ ] CIS and vulnerabilities each carry their own evaluated flag, and a part never evaluated returns no counts, not zeros
