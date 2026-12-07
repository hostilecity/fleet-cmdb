# UB-SPIKE: Measure Ubuntu's data feeds and record 26.04 packaging fixtures

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

The build environment that wrote ADR 0036 could not reach `storage.googleapis.com` or `security-metadata.canonical.com`. This issue measures what the ADR could only cite, on a machine that can, and commits small fixtures. It writes no application code. Its PR changes the ADR and the later specs wherever the data says otherwise.

## UB-S01: Measurements

Fill in this table in the PR and copy it here when merged, with the date and the command or method for each row.

| What | Why it matters | Result |
|---|---|---|
| OSV `Ubuntu/all.zip`: zipped size, record count, JSON bytes, largest record (id and size) | P2-S10's limits: 512 MiB an archive, 2 MiB a record, a million records, 8 GiB of JSON. A refused kernel record hides kernel findings (ADR 0036 section 4) | not measured yet |
| Records per ecosystem in it: `Ubuntu:26.04:LTS`, `Ubuntu:Pro:26.04:LTS`, and the share of `UBUNTU-CVE`, `USN` and `LSN` records | Import time; whether the Pro profile has any data yet | not measured yet |
| `vex-all.tar.xz`: compressed size, decompressed size, entry count, largest entry | UB-TRIAGE-SOURCE's caps | not measured yet |
| A VEX document's shape: products as source or binary purls; where the release, `status_notes`, the Pro note and the priority are; whether `ignored` carries a reason | Whether VEX reduces to (release, source package, CVE) with a status. If not, decision 2 falls back to option B | not measured yet |
| VEX `LICENSE` file | Attribution on Data sources | not read yet |
| Import of the real OSV archive on the current `main` importer with the Ubuntu ecosystems kept (a throwaway branch): time, peak memory | UB-OSV's sizing | not measured yet |

## UB-S02: Fixtures

Commit under `cmdb/spec/fixtures/ubuntu/` and `agent/tests/fixtures/ubuntu/`. Trim each to what the specs need, and keep no hostnames or addresses (use `vm-01.example.lan` and 192.0.2.0/24):

- **OSV.** Five to ten records:
  - a USN with a `Ubuntu:26.04:LTS` fix (USN-8477-1, tar, is one);
  - a `UBUNTU-CVE` with no fix;
  - a record with a `Ubuntu:Pro:26.04:LTS` fix and none in the standard ecosystem, if one exists;
  - a kernel CVE record naming `linux`;
  - a withdrawn record;
  - an `LSN`.
- **VEX.** The documents for the same CVEs, covering `needed`, `deferred`, `ignored`, `needs-triage`, `released` and `not-affected`.
- **Packages and kernel.** A 26.04 server VM's `dpkg-query` listing (the agent's format), with every package of sources `linux`, `linux-signed` and `linux-meta`, and `uname -r`.
- **Evidence sources** for UB-AGENT-EVIDENCE: os-release, the Pro client's local status with Pro detached and attached (from a test machine, never a real token), Livepatch state, the snap list (empty and not), apt sources in deb822 and one-line form, and needrestart's configuration.

## UB-S03: Confirmations to record

- The names of the kernel's companion packages (modules, modules-extra) and of every binary built from `linux` on 26.04, for UB-KERNEL's classification.
- Whether 26.04 starts SSH from a socket unit, for UB-TASKS.
- Whether Ubuntu's VM image writes `/var/run/reboot-required` after a kernel, libc and dbus upgrade. This only informs decided-here 7 of ADR 0036; nothing changes now.
- The Pro client's local status source that needs no network call, for UB-AGENT-EVIDENCE.

## Test notes

There is no code. `LANG=C.UTF-8 ruby import.rb check` passes, and the fixtures are referenced by the later specs.
