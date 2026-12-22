# Fleet Security

**Inventory, vulnerabilities, hardening and patching for Linux VMs.**

A Ruby on Rails server and dashboard (`server/`) and a Rust agent on each VM (`agent/`), for Debian 13 and Ubuntu 26.04 LTS. Built in phases: inventory and liveness, then config/CIS/package/vulnerability reporting, then allowlisted remote tasks. See `docs/requirements.md`.

Project structure:
```
  docs/
    requirements.md
    mockups/
    decisions/
    operations/     # installation and operations guides
    api/            # agent API spec, JSON Schemas, example payloads (issue P0-CONTRACT)
    backlog/        # issues.yml (issue stubs) and specs/ (implementation details, source of truth)
  server/
  agent/
  ops/              # backup, restore, and restore-drill scripts and the backup timer
  .github/
```

**Install it:** [server](docs/operations/install-server.md) (deployed by `.github/workflows/cd.yml`), then [agents](docs/operations/install-agent.md). All installation and operations guides, including the [configuration reference](docs/operations/configuration.md) and [troubleshooting](docs/operations/troubleshooting.md): [docs/operations/](docs/operations/README.md).

- Contributing, branch and commit conventions: [CONTRIBUTING.md](CONTRIBUTING.md)
- Decisions (ADRs): [docs/decisions/](docs/decisions/README.md)
- Running it all locally (tests, server, a simulated fleet, a real agent): [docs/operations/running-locally.md](docs/operations/running-locally.md)
- Server setup and development: [server/README.md](server/README.md)
- Backup, restore, and the restore drill: [docs/operations/backup-and-restore.md](docs/operations/backup-and-restore.md)
- Agent build and checks: [agent/README.md](agent/README.md)
- Reporting a vulnerability: [SECURITY.md](SECURITY.md)
- License: [MIT](LICENSE)
