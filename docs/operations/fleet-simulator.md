# Fleet simulator and load check

`cmdb/bin/simulate-fleet` (P1-O04) runs fake hosts against a local server through the real agent API: they enroll, send heartbeats and inventory reports on the agent's intervals, and can misbehave on purpose. It serves three purposes:

- **Development seed data:** a fleet of `sim-NNN` hosts (tag `simulator`) that stay online while it runs and go stale and offline when it stops.
- **The NFR-3 load check:** 50 hosts for one simulated hour, with accumulated snapshots, checked against the targets.
- **A scaled-down AC-1.2:** one host goes silent and the real liveness job must move it to stale, then offline, then back online when it resumes.

It is development and test tooling only. It refuses to run in production, and the application never loads it (`lib/fleet_simulator` is outside autoloading). To time the dashboard it allowlists `simulator@example.com` (audited) and gives that operator a session without Google, which only this tool does.

## Running it

Start the development server with higher enrollment limits, then run the simulator from `cmdb/`:

```sh
FLEET_ENROLL_RATE_LIMIT_PER_MINUTE=100 FLEET_ONBOARDING_RATE_LIMIT_PER_MINUTE=100 bin/dev
bin/simulate-fleet --hosts 50                     # 50 hosts on the default intervals for 10 minutes
bin/simulate-fleet --load-check --liveness-check  # NFR-3 and the AC-1.2 check, about 20 minutes
```

With the default limits it still works, waiting out each of the server's `429 rate_limited` answers as an agent would (for at most 15 minutes; like the agent, it does not wait out a `429` without that code, #223); enrolling 50 hosts then takes about five minutes. `bin/simulate-fleet --help` lists every option.

Credentials are kept in `tmp/fleet_simulator/credentials.json` (mode 0600), so a rerun brings the same hosts back instead of adding new ones. A host whose saved credential no longer works (revoked, or the database was reset) is enrolled again. To remove the simulated hosts, retire them in the dashboard or reset the development database (`bin/rails db:reset`).

| Option | Effect |
|---|---|
| `--enroll-via token` | Pre-registered hosts redeem enrollment tokens at `/api/v1/enroll` (the default). |
| `--enroll-via onboarding` | The installer's flow (DEC-17): each request is approved at once by the simulator's operator, then collected. |
| `--time-scale X` | Every interval divided by X, so a run covers X times its length in simulated time. |
| `--stop N` | N hosts go silent halfway through the run. |
| `--hostile N` | N hosts report markup, a right-to-left override, and zero-width characters in free-text fields. |
| `--churn N` | N hosts change their kernel version in every report, so a snapshot is written each time. |
| `--duplicates N` | N hosts resend every report with the same report id; each must be answered `duplicate: true` (AC-1.4). |
| `--seed-snapshots N` | Before the run, every host sends N reports with a changed stable field, through the API. |
| `--phase2` | Hosts also send configuration and package reports, at startup and every `--report-seconds` (default 21600, as the agent). Before the run the simulator imports the starter CIS rules (if the server has none) and 150 simulated advisories, and evaluates and matches every host. Part of `--load-check`. |
| `--seed-reports N` | With `--phase2`, before the run, every host sends N changed configuration and package reports. |
| `--ubuntu-share PERCENT` | That share of the hosts run Ubuntu 26.04 LTS (default 0): they report Ubuntu's os-release and kernel, and Ubuntu's packages (below). Spread evenly, so 50 makes every even-numbered host Ubuntu. With `--phase2`, Ubuntu's advisories are imported too (UB-SEED). |
| `--pro-share PERCENT` | That share of the Ubuntu hosts report Ubuntu Pro attached with `esm-infra` and `esm-apps`, the baseline's Pro setup (ADR 0036 Amendment 1); the other Ubuntu hosts report Pro not attached. Needs `--ubuntu-share`. |

**Phase 2 data** (`lib/fleet_simulator/phase2.rb`). Every host runs the same 800 dpkg packages from 300 source packages (`simpkg-*`, `simsrc-*`), and its configuration report is the documented typical one. The simulated advisories (`SIM-0001` to `SIM-0150`) each affect one of the first 150 sources, fixed in `2.0-1`. These names exist only on simulated hosts, so the advisories never match a real one. Each seeded report flips the SSH root-login setting, which moves a CIS result, and upgrades the next five vulnerable sources, so findings resolve a few at a time. A churning host changes both on every report. The rules and advisories stay on the server after the run, audited as imported by the system; the advisories disappear with the next full OSV import.

**Ubuntu hosts** (`--ubuntu-share`, UB-SEED). A Ubuntu host's inventory is the shared example `inventory.request/valid/ubuntu-26.04.json` (`ubuntu`, `26.04`, kernel `7.0.0-44-generic`). Its packages are the minimal 26.04 container listing UB-SPIKE captured, container-only (from the UB-SPIKE container run: 128 packages with `ubuntu` revisions, no `systemd`, `openssh-server` or `apparmor`), plus a kernel pair from the archive (`linux-image-7.0.0-44-generic` from `linux-signed` and its `linux-modules` companion from `linux`), in `packages.request/valid/ubuntu-26.04.json`, followed by the same 800 simulated packages with Ubuntu versions (`1.4-1ubuntu0.1`, fixed in `2.0-1ubuntu0.1`). `--phase2` then also imports `SIMU-0001` to `SIMU-0150` for `Ubuntu:26.04:LTS`, and 10 records (`SIMU-PRO-*`) whose sources (`simsrc-150` to `simsrc-159`, installed at `1.4-1` on Ubuntu) have no fix in the standard archive and one only in Ubuntu Pro's `esm-apps` pocket (`1.4-1ubuntu0.1~esm1`), so a Ubuntu host has 480 open findings, all from its own ecosystem. A server VM has several hundred packages more than the container, so Ubuntu package sets, and the chunks and findings on real packages, are smaller than a real VM's until a VM listing replaces this one (UB-ACCEPT, or UB-SPIKE's VM follow-up). Until UB-TRIAGE-RULES and UB-PRO, the 30 Pro-only findings are triaged Low risk, where ADR 0036 makes them Needs attention (N3): do not quote them as Low risk. A Ubuntu host keeps running the kernel its packages list; its stable change (`--churn`, `--seed-snapshots`) is a memory resize. The simulated advisories still name only `simsrc-*` sources, never the real packages. Ubuntu's CIS-aligned rules (`config/rules/ubuntu-26.04.yml`, UB-CIS) are imported with Debian's, so a Ubuntu host is evaluated against its own rules and Debian's do not apply to it. The Pro facts (`pro.attached`, `pro.services`) are stored (the rest of the baseline's evidence is missing, as from an older agent), and Pro hosts are matched on the standard profile until UB-PRO.

Behaviours go to the last hosts in the list, so `sim-001` is always well behaved.

## The load check

`--load-check` runs 50 hosts for 15 minutes at four times the default rates (a heartbeat every 15 seconds, a report every 3¾ minutes), which is one simulated hour at four times the real request rate. Before the run each host sends 90 reports with a changed stable field, the history one change a day would leave within the default 90-day retention. The fleet list is loaded every 10 seconds, sorted by name and by status, as a signed-in operator. Phase 2 is included (P2-S12): each host also seeds 13 configuration and package reports (one change a week over the retention window) and sends both at startup, and every 10 seconds the probe also loads the fleet compliance view, `sim-001`'s vulnerabilities (255 open findings, 195 resolved), and its package comparison.

It passes when:

| Check | Target |
|---|---|
| Hosts enrolled and reporting | at least 50 |
| Simulated time | at least one hour |
| Fleet list response, every load | under 2 seconds, and every simulated host listed (NFR-3) |
| Compliance view, host vulnerabilities, package comparison, every load | under 2 seconds, with their content (P2-S12) |
| Configuration and package reports | at least 50 hosts had both accepted |
| Heartbeat p95, whole run and last quarter | under 200 ms (NFR-3: no degradation as snapshots accumulate) |
| Heartbeats and reports | every one accepted, and every resent report recognised |

Times are measured by the simulator from sending the request to reading the last byte of the response, so they include the network and the server's queueing; the browser's own rendering is not included. The development server is slower than production (no eager loading, verbose logging, three Puma threads), so a pass there is a conservative result.

`--liveness-check` sets the liveness thresholds to their minimum (online 1 minute, stale 2), silences one host 30 seconds into the run, and waits for the `LivenessEvaluationJob` that `bin/dev` runs to record stale and then offline, and for the host's next heartbeat to bring it online. Each step must happen within its threshold plus two minutes. The previous thresholds are restored afterwards, and both changes are audited.

The command exits 1 when a check fails. Results go to `tmp/fleet_simulator/<time>/` (or `--output`): `summary.md` for the delivery note, `summary.json`, and every request in `samples.csv`.
