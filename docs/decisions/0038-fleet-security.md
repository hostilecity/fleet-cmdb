# ADR 0038: The project is called Fleet Security

- Status: Accepted (decided by the owner, 2026-12-22)
- Decision issue: #500
- Requirements: none change

## Context

"CMDB" no longer describes the app: it is vulnerability, hardening and patch management built on an inventory.

## Decision

- The product is **Fleet Security**, on screens and in docs: "Inventory, vulnerabilities, hardening and patching for Linux VMs."
- The server's folder is `server/`, not `cmdb/`.
- The GitHub repository `hostilecity/fleet-cmdb` becomes `hostilecity/fleet-security`. The owner renames it, by the steps in [upgrades.md](../operations/upgrades.md#rename-the-github-repository). Links to issues, pull requests and runs keep the old name: GitHub redirects them.
- **Nobody creates a new repository called `fleet-cmdb`.** GitHub redirects the old name only while no repository has it, and installed units, older docs, op-works and servers not yet updated still use it.

**These names stay**, because production data or an installed machine depends on them:

| Name | Why |
|---|---|
| `fleet-agent`: its service, user, paths, config, release names and tags | Installed on every VM; the update path is signed |
| `FLEET_*` settings | Set in GitHub and on hosts |
| The role `cmdb` and the databases `cmdb_*` | Production data |
| The containers and image `fleet-cmdb`, the volume `fleet-cmdb_storage`, `~/fleet-cmdb`, `/var/backups/fleet-cmdb`, the backup sets, the `fleet-cmdb-backup` units and their folders | The next deploy must find what the last one left |
| `fleet-cmdb active record encryption` and `fleet-cmdb recovery codes` in `server/config/initializers/encryption.rb` | Keys are derived from these texts: a new text makes every stored second factor unreadable |
| The session cookie `_fleet_cmdb_session` | A new name signs everyone out |
| `fleet-cmdb upgrade step needed` | Past migrations print it, and the container's entrypoint looks for it |
| `$id` of `docs/api/rules/v1/cis-rules.schema.json` | An identifier, not an address |

The Rails module `Cmdb` stays too: nobody sees it.

History keeps its words: ADRs before this one, the Phase 3 security review, the original requirements, and past migrations say "Fleet CMDB" and `cmdb/`.

## Consequences

- `script/check-names.sh`, run by Server CI on every pull request, refuses "Fleet CMDB" and `cmdb/` outside those records.
- The agent's units and installer messages say "Fleet CMDB" up to release 0.2.0, and "Fleet Security" after it. An update writes the new units.
