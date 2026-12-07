# UB-AGENT-EVIDENCE: Report the Ubuntu baseline evidence as config facts

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design proposed** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36-proposed)). Milestone "Ubuntu 26.04 LTS", no gate. If the owner's answer to one of ADR 0036's blocking decisions differs from its recommendation, change this spec in the same PR as the code.

## UB-A04: Facts

These are added to `cmdb/config/fact_manifest.yml` with schemas. The agent reads each read-only, with no new privilege, no network call and no change to the unit's sandbox (exposure stays at most 1.9). A fact the agent cannot read is reported as unreadable with a reason (FR-2.1). On Debian, the Ubuntu-only facts are `not_applicable`.

| Fact | Type | Source (confirmed by UB-SPIKE) |
|---|---|---|
| `pro.attached` | boolean | The Pro client's local status, read without a network call |
| `pro.services` | list of strings | The same: the enabled services' names only (`esm-infra`, `esm-apps`, `livepatch`) |
| `livepatch.state` | string (`absent`, `disabled`, `enabled`, `applied`) | The Livepatch client's local state |
| `snaps.count` | integer | snapd's state on disk; 0 when snapd is absent |
| `apt.sources` | list of strings (`<host> <suite> <components>`) | `/etc/apt/sources.list` and `/etc/apt/sources.list.d/` (one-line and deb822 `.sources`), enabled entries only; at most 64 |
| `needrestart.mode` | string (`a`, `i`, `l`, `absent`) | needrestart's configuration files |
| `kernel.metapackage` | list of strings | The installed flavour metapackages (`linux-generic`, `linux-generic-hwe-26.04`), from the package listing the agent already has |

- **No token, account, contract or machine id** is read or reported from the Pro client. If its status file carries them, the reader extracts only the fields above and drops the rest before anything leaves the parser (threat model U4).
- Hosts and suites in `apt.sources` are the VM's own configuration. They are stored and shown like other config facts, escaped (NFR-1).

## Test notes

- Agent tests over UB-SPIKE's fixtures for each fact, attached and detached, present and absent, unreadable, and a deb822 file with a disabled entry.
- A test that the Pro reader's output holds no field other than the two above, for a fixture that has a token-like field.
- Manifest specs on the server.
