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

## Delivered in #348

- `GET /api/operator/v1/hosts/:id/compliance` (`OperatorApi::V1::ComplianceController`, `HostComplianceRead`), scope `compliance:read`, for any host, retired included; `404 not_found` for an unknown id. Not audited; the base controller records the credential's last use. Contract: [`compliance.response`](../../api/operator/schemas/v1/compliance.response.schema.json), the README's "Compliance" section.
- **The same rows as the Configuration tab.** `CisCompliance.tab_rows` is now what the tab itself reads (`HostConfigsController#load_checks`), so the two cannot drift: every rule with a current version, with the host's result or none (not evaluated). `cis.evaluated` is true when any of those rows has a result other than `not_evaluated`, and `cis.evaluated_at` is the latest `evaluated_at` among those results (a disabled rule's `not_evaluated` row does not make it newer). The score is the tab's pass rate, which equals `host_compliance_summaries.pass_rate` for the same rows.
- **The vulnerability part reads the summary row only**, with `host_vulnerability_evaluations`, `host_package_sets`, `host_configs` and the recount queue, in one statement of key probes: no read of `vulnerability_findings` (ADR 0026), and the same number of statements however many findings the host has (a spec checks both).
- **Never safer than the evidence** (the dashboard's honesty rules, VT-M5; added beyond the field table above, for the owner's OK):
  - `cis.not_evaluated` is counted beside the four counts the table names, as the tab shows it, so a score over a few rules reads as such.
  - `vulnerabilities.not_triaged`: open findings with no bucket yet (`vuln_open` less the four buckets), from the same row, so the four are never read as every finding.
  - `cis.config_report_received_at`, `vulnerabilities.evaluated_at` and `vulnerabilities.package_report_received_at`: how old the evidence is.
  - `caveats` on each part: fixed codes for every reason the server knows the counts may be behind the evidence or lower than it would make them. CIS: `not_evaluated`, `config_report_overdue` (`ReportSchedule`, the host page's "overdue"), `config_report_pending` (a changed config's snapshot not evaluated yet), `rule_evaluation_pending` and `rule_evaluation_failed` (a `cis_rules` run). Vulnerabilities: `not_evaluated`, `not_triaged`, `package_report_old` (older than the badge setting, VT-M5 rule 2), `package_report_pending` (`HostSummary#report_pending?`), `advisory_data_stale`, `tracker_data_stale`, `kev_data_stale`, `epss_data_stale` (stale or never imported, `VulnerabilityExposure.qualifiers`' sources), `retriage_pending` and `retriage_failed` (`Signals::Freshness`' KEV re-triage, plus pending EPSS changes, which move findings between buckets), `summary_recount_pending` (the host in `host_compliance_recounts`) and `upgrade_recount_pending` (a `ComplianceFixRecount` progress table that has not reached the host).
  - Nothing is withheld: the counts match their sources, as the acceptance criteria ask, with the caveats beside them. The fleet-wide reasons are read before the host's rows, so a run committing between them can only leave a newer count beside an older reason.
  - A part not evaluated has `null` for every count, `score`, `failing_rules` and `evaluated_at`, and the caveat `not_evaluated`. A host not evaluated now keeps its findings (the dashboard lists them as "may be out of date"); they are not counted here.
- Measured at 100,001 hosts (1,001 with about 4,450 open findings each, 4.46 million in all; test-mode Rails through the whole Rack stack, query cache off, 2 shared CPUs, median of 200, two runs): 13 to 15 ms a request (p99 20 to 24 ms) for a host with 4,450 findings and for one with none, 15 statements either way, none reading `vulnerability_findings`. The host's statement is five key probes (0.05 ms in `EXPLAIN ANALYZE`), the fleet-wide one three index or tiny-table probes (0.01 ms).

