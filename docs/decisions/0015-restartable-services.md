# ADR 0015: Remotely restartable services

- Status: Accepted (owner, first requirements review)
- Decision issue: DEC-15
- Requirements: `docs/requirements.md`

## Context

The restart task takes a service name and must refuse unsafe ones.

## Decision

The server and agent allowlists are **empty** until services are named. The agent's own units (`fleet-agent` and any `fleet-agent-*`), `sshd`/`ssh`, and `systemd-*` are always refused, even if listed. Networking and `dbus` are also protected. A protected name covers its template instances too (`sshd@blue.service`).

**Every SSH unit (#452, tightening this decision; the wording is for the owner to confirm).** `sshd`/`ssh` above means every unit that carries SSH on Debian 13 and Ubuntu 26.04, not only those two names. Both ship `sshd-keygen.service` and `sshd-unix-local@.service`, another name for `sshd@.service`. So:

- **By name, on the server and the agent:** `ssh`, `sshd` and every `sshd-*` unit, template instances included. `sshguard.service` and other names that only begin alike are not protected. One list of names, [`docs/api/tasks/protected-services.json`](../api/tasks/protected-services.json), is checked against both sides in their tests, so the two cannot drift.
- **By the unit it is, on the agent:** a name is refused if it is an alias of any protected unit, or the other way round, through any number of links, across systemd's unit directories and outside them. When the agent cannot tell, it refuses: links that lead in a circle or go on past the kernel's limit of 40, and, for every unit, a unit directory that exists but cannot be read. Only the VM can tell this, so the server cannot check it.
- **Sockets** (`ssh.socket`) are not service names, so they are refused as invalid parameters.

The name rule alone would miss an alias with another name. The alias rule alone would leave the server accepting what the agent refuses. A unit that merely takes SSH down with it because of a dependency declared on that VM is not covered: the VM's own allowlist is the control for that.

## Consequences

- **An existing local entry for an `sshd-*` unit turns off every task on that VM once its agent is updated (#452)**, `refresh_reports` included, until the entry is removed. That is the rule for any protected name in `allowed_services`: the whole `[tasks]` section is refused. The update does not catch it, because the new version's self-test does not check that section. How to find and remove such entries first: [install-agent.md](../operations/install-agent.md#before-the-first-release-that-protects-sshd--units-452).
- The restart task refuses everything until the owner adds services on both the server and the VM.
- Services are added by editing the allowlists, never by a free-text task parameter.
