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
- The CIS fields read the same `CisResult` rows the Configuration tab reads, so they match it exactly. The bucket counts read the per-host summary row, as the dashboard's fleet and risk pages do (ADR 0026); like those pages, they can lag a data change until the re-triage run has reached the host (a KEV, EPSS, Debian tracker or advisory change), a new package report until its matching job has run, and a lapsed control until the hourly expiry job. `ComplianceSummaryRecountJob` recounts the severities and decisions due an advisory's new severity or an accepted risk moves, not the buckets. The API docs say so (corrected in #348, owner, 2026-12-05).

## Acceptance criteria

- [ ] The CIS fields match the host's Configuration tab, and the bucket counts match the host's summary row, for the same fixtures (spec over fixtures)
- [ ] CIS and vulnerabilities each carry their own evaluated flag, and a part never evaluated returns no counts, not zeros

## Delivered in #348

- `GET /api/operator/v1/hosts/:id/compliance` (`OperatorApi::V1::ComplianceController`, `HostComplianceRead`), scope `compliance:read`, for any host, retired included; `404 not_found` for an unknown id. Not audited; the base controller records the credential's last use. Contract: [`compliance.response`](../../api/operator/schemas/v1/compliance.response.schema.json), the README's "Compliance" section.
- **The same rows as the Configuration tab.** `CisCompliance.tab_rows` is now what the tab itself reads (`HostConfigsController#load_checks`), so the two cannot drift: every rule with a current version, with the host's result or none (not evaluated). `cis.evaluated` is true when any of those rows has a result other than `not_evaluated`, and `cis.evaluated_at` is the latest `evaluated_at` among those results (a disabled rule's `not_evaluated` row does not make it newer). The score is the tab's pass rate, which equals `host_compliance_summaries.pass_rate` for the same rows.
- **The vulnerability part reads the summary row only**, with `host_vulnerability_evaluations`, `host_package_sets`, `host_configs`, the recount queue and one probe of the active decisions, in one statement of key probes, and `host_applicability` by its key (the listener evidence): no read of `vulnerability_findings` (ADR 0026), and the same number of statements however many findings the host has (a spec checks both).
- **Never safer than the evidence** (the dashboard's honesty rules, VT-M5; added beyond the field table above, approved by the owner on 2026-12-05):
  - `cis.not_evaluated` is counted beside the four counts the table names, as the tab shows it, so a score over a few rules reads as such.
  - `vulnerabilities.not_triaged`: open findings with no bucket yet (`vuln_open` less the four buckets), from the same row, so the four are never read as every finding.
  - `cis.config_report_received_at`, `vulnerabilities.evaluated_at` and `vulnerabilities.package_report_received_at`: how old the evidence is.
  - `caveats` on each part: one `{code, scope}` per detected state in which the counts may be behind the evidence or lower than it would make them; `scope` is `host` (about this host) or `fleet` (a fleet-wide state that may or may not reach it), owner, 2026-12-05. CIS: `not_evaluated`, `config_report_overdue` (`ReportSchedule`, the host page's "overdue"), `config_report_pending` (any evaluated result from a snapshot older than the newest, set-aside rows included), `rule_evaluation_pending` and `rule_evaluation_failed` (fleet: a `cis_rules` run). Vulnerabilities, host: `not_evaluated`, `not_triaged`, `packages_not_checked` (`not_evaluated_count` above 0, the tab's unchecked pairs), `control_lapsed` (a control past its last day, still holding its findings in Low risk until `FindingDecisionExpiryJob`), `listener_evidence_unknown` (`HostFacts.listener_coverage` not `:known`, so rule N5 cannot apply), `package_report_old` (older than the badge setting, VT-M5 rule 2, or none), `package_report_pending` (`HostSummary#report_pending?`), `retriage_queued` (#364, owner decision 2026-12-06: the evaluation row's re-check marker, set when a report changed the host's running kernel or listener evidence and its re-triage has not run; a column of the host statement, so still 17 statements), `summary_recount_pending` (the host in `host_compliance_recounts`), `upgrade_recount_pending` (an upgrade recount of a column this read returns, `HostComplianceRead::RECOUNTS`: none today, so the kernel and score recounts are left out). Fleet: `advisory_data_stale`, `tracker_data_stale`, `kev_data_stale`, `epss_data_stale` (stale or never imported, `VulnerabilityExposure.qualifiers`' sources), `retriage_pending` and `retriage_failed` (`Signals::Freshness`' KEV re-triage, plus pending EPSS changes, which move findings between buckets).
  - A tool treats a code it does not recognise as not accepted (owner, 2026-12-05); the README says so. The schema forbids counts other than `null` when a part is not evaluated (`if`/`then`, so response schemas are no longer held to the request schemas' keyword list in the contract spec).
  - **Not detected** (the README's "Not covered"; the residual in threat row K11): a CIS re-evaluation queued after an operating system change, which nothing records (#355; the owner decided on 2026-12-06, #364, that it gets no marker); a host's re-triage queued before the upgrade that added `retriage_queued`, until its job runs; and gaps in backport advisory data (`HostBackports`, which reads the host's chunks and findings, too costly per read).
  - Nothing is withheld: the counts match their sources, as the acceptance criteria ask, with the caveats beside them. Every fleet-wide reason (signals, runs, recount tables, data freshness, settings) is read before the host's rows, so a run committing between them can only leave a newer count beside an older reason; a spec pins the order.
  - A part not evaluated has `null` for every count, `score`, `failing_rules` and `evaluated_at`, and the caveat `not_evaluated`. A host not evaluated now keeps its findings (the dashboard lists them as "may be out of date"); they are not counted here.
- Measured at 100,001 hosts (1,001 with about 4,450 open findings each, 4.46 million in all; test-mode Rails through the whole Rack stack, query cache off, 2 shared CPUs, median of 200, two runs): 13 to 15 ms a request (p99 20 to 24 ms) for a host with 4,450 findings and for one with none, 15 statements either way (17 since the review of #360: the listener evidence's primary-key read and `Partitions.with_set_aside`'s catalog probe, not measured again at scale), none reading `vulnerability_findings`. The host's statement is five key probes (0.05 ms in `EXPLAIN ANALYZE`), the fleet-wide one three index or tiny-table probes (0.01 ms).

## A re-enrolled host (#430)

From the start of a re-enrollment until the new machine's own reports have been evaluated, both parts are not evaluated, and so are the host's pages and its summary row (`HostEvidence`):

- **At the start** (`Host#begin_reenrollment!`, the dashboard's token, an approved onboarding re-enrollment, or `hosts:reenroll`), in the same transaction, the host's evaluation row becomes `not_evaluated` with the reason `reenrolled`, and its CIS results become `not_evaluated`, each change recorded in the history.
- **Until the new machine reports**, matching and CIS evaluation refuse a report received while the host is pending with a credential, or before the newest credential of a host enrolled more than once. So an advisory import or a rule change in between does not evaluate the previous machine again. `cis` needs the new machine's inventory and config report, `vulnerabilities` its inventory and package report.
- **The new machine's first report of each type is evaluated even when its content is unchanged** (a VM rebuilt from the same image), which otherwise queues nothing.
- **Nothing is resolved or deleted** by the re-enrollment. The findings are kept as any host's not evaluated now; the next evaluation resolves those that no longer apply.
