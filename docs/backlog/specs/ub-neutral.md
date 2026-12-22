# UB-NEUTRAL: No page, default or document assumes Debian

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Added by the plan once-over (2026-12-07, refs #378) for owner decision 3 (2026-12-07): "one fleet and one triage view for Debian and Ubuntu", and the owner's instruction the same day, "I want a unified view regardless of the distro". The once-over searched every view, helper, model and operations document for "Debian", "trixie" and `Debian:13`. Each hit that is about Ubuntu's own data, kernels, triage or tasks is in the acceptance criteria of the issue that changes that behaviour (the table below says which). What is left, text and defaults that say "Debian" where they mean any supported system, is this issue.

## UB-S34: The places this issue changes

The words follow the approved mockups (UB-MOCKUP), which list each changed text; nothing here changes a layout.

| Place | Today | After |
|---|---|---|
| Rules page search placeholder (`rules/index.html.erb`) | "ssh or CIS Debian 13 5.1" | an example that names no distribution, or one of each |
| New rule form (`RuleForm.blank`, `rules/_form.html.erb`) | platform preselected as `debian` `13`; reference placeholder "CIS Debian Linux 13 v1.0.0 5.1.9" | **no platform preselected**: the operator chooses one from the fleet profile's distributions, and the preview refuses a rule with none, as it refuses other missing fields (decided by the owner 2026-12-07, ADR 0036 once-over default 4) |
| Configuration tab with no rules (`host_configs/show.html.erb`) | "Import the starter rules with `... FILE=config/rules/debian-13.yml`" | names the file for the host's distribution and release, or both files when the host is not in the profile |
| Privacy page (`pages/privacy.html.erb`) | "from OSV and the Debian Security Tracker" | every outside source the server is configured to fetch, Canonical's included (UB-OSV and UB-TRIAGE-SOURCE add theirs; this issue makes the list come from one place) |
| `docs/operations/install-server.md` step 5 | loads `debian-13.yml` | loads both starter files |
| `README.md`, `server/README.md`, `docs/operations/README.md` | "Debian 13" as the fleet | the fleet profile (DEC-01, DEC-36) |
| `docs/api/schemas/v1/inventory.request.schema.json` and `onboarding.request.schema.json` descriptions | "for example `debian`"; `reboot_required` "Debian's `/run/reboot-required`" | name both systems; the file is the same on Ubuntu |

## UB-S35: Places other issues change (for the record)

| Place | Issue |
|---|---|
| Install page ("Needs Debian 13"), the install commands' packages, `install-agent.md`, `agent/README.md`, `vm-test*.sh` | UB-AGENT-INSTALL |
| Data sources heading, upload hint, refresh confirmation, advisory audit labels, `configuration.md` feeds | UB-OSV |
| Tracker panel, triage lines, legend, chip, package page "Debian triage for", tier qualifier, `VulnerabilityExposure::SOURCE_NAMES`, triage audit labels, evaluation-run label, `health-and-jobs.md` | UB-TRACKERS (Ubuntu's lines and chip: UB-TRIAGE-SOURCE) |
| Reasons (F1, F2 and the shared ones), section and score notes, `triage_controls.yml`, the Risk page's "daily EPSS and Debian tracker re-triage" | UB-TRIAGE-RULES |
| Task guide and catalog, `agent-task-privileges.md`, `troubleshooting.md` | UB-TASKS |
| Operator API README's tracker wording | UB-DEVIATIONS |
| Fleet list, Compliance, Risk page totals and quick wins | UB-DASH |

## UB-S36: The guard

A spec reads the views, the helpers and `config/triage_controls.yml`, and fails on "Debian 13", "debian-13" or `Debian:13` outside an allow-list. Each allow-list entry names the file and why it is Debian-specific (Debian's backports, Debian's tracker panel, the Debian starter file's own name), or, for a place another issue still has to change (UB-S35), that issue's key, so the entry is removed by that issue. It is a guard against new text, not a parser, and it runs in `bin/ci`. Operations documents are not guarded (they rightly quote Debian measurements); the ones in UB-S34 are changed by hand.

## Test notes

- Request specs for each changed page, with a Debian and a Ubuntu host.
- The rule form refuses a rule with no platform, and the preview says why.
- axe-core reports no violations on the changed pages.

## As built

- **Words** are the words table's UB-NEUTRAL rows as the owner approved them on 2026-12-08 (`docs/mockups/ubuntu/words.html`; `rule-form.html` and choice O24; `app-config.html`'s note), walked by `spec/requests/distribution_neutral_spec.rb` with a Debian, a Ubuntu, an off-profile and an unreported host. A Debian host's Configuration tab is unchanged, word for word.
- **Rule form**, as `rule-form.html` draws it (review of #432). `RuleForm.blank` fills in no platform. The add form's Applies to hint reads "Choose at least one. The fleet profile's distributions are `debian` `13` and `ubuntu` `26.04`." before today's sentences, from `Ecosystems::TABLE` (`RulesHelper#fleet_profile_platforms`). A rule with no distribution is refused by the import's own check (`applies_to` needs one entry) on preview and on save, worded "Applies to: choose a distribution. A rule with none applies to no host." in the list, which links to the Distribution input, and "Choose a distribution. …" beside the fieldset (`RuleForm::NO_PLATFORM`). The input then has `aria-invalid` and the `invalid` class, and the refused add form's hint is the fleet-profile sentence alone. No mockup redraws the edit form, so its hints are today's. The reference placeholder is gone and its example is in the add form's hint ("such as CIS Ubuntu Linux 26.04 LTS v1.0.0 5.1.9", O24). `CisRule.define!` also refuses a definition with no distribution, whoever calls it.
- **Configuration tab's empty state.** `CisRules::STARTER_FILES` names each profile's starter file; the tab names the host's own (`Ecosystems.for_os` on the inventory the tab already loads, so no statement is added), or both, joined by "and", for a host outside the profile or with no inventory. A spec checks that every starter file exists; `ubuntu-26.04.yml` came with UB-CIS (#395).
- **Privacy page.** `OutsideSources.security_information` lists every source whose download URL is set: OSV, the Debian Security Tracker, UB-OSV's "Canonical's Ubuntu security data at security-metadata.canonical.com" (its host as configured), and KEV and EPSS named by the host they come from, by default "GitHub for CISA's Known Exploited Vulnerabilities catalog" and "Empirical Security for FIRST's EPSS scores". UB-TRIAGE-SOURCE adds its source there. With none set, the sentence names only agent updates. "Last updated" moves to 14 December 2026, the date this was ready to merge, because the default text changes (accepted per review, 2026-12-12).
- **The guard** is `spec/lint/distribution_wording_spec.rb`: Debian 13 in any case, as "Debian Linux 13" or "Debian GNU/Linux 13", with a space, a non-breaking space or `&nbsp;`, and `debian-13` and `Debian:13`. Each allow-listed file has the number of times it names Debian 13 and why, so new text in an allowed file fails too. An example runs the same scan over files it writes.
- **axe-core 4.14.1** (WCAG 2.1 A and AA, best practices) reports no violations on the Configuration tab's empty state (Debian, Ubuntu, off-profile host), the rules list, the add form, the add form refused for no distribution, the edit form and the privacy page.

## Open questions

None.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): none. The rule form's "no platform preselected" is ADR 0036's once-over default 4, decided by the owner 2026-12-07.
