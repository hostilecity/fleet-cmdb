# fleet-agent

The Fleet Security agent: a single static Rust binary that runs as a systemd service on each VM and reports host facts to the server (FR-1.6). The fleet is Debian 13 or Ubuntu 26.04 LTS on x86_64 ([DEC-01](../docs/decisions/0001-fleet-profile.md), [DEC-36](../docs/decisions/0036-ubuntu-2604-lts.md)), so the only release target is `x86_64-unknown-linux-musl`. The agent runs as root under a hardened unit ([DEC-03](../docs/decisions/0003-agent-privilege.md)).

Status: Phase 1 in progress. Config, logging, the state directory, the HTTPS client, and the retry policy are in place (P1-AGENT-CORE), and so are the read-only fact collectors (P1-AGENT-COLLECT) and heartbeats and inventory reports (P1-AGENT-REPORT); `run` reports until it gets a stop signal. `install` and `uninstall` (P1-AGENT-INSTALL) install, enroll, start, and remove it. Releases are built, signed, and published on a version tag, and the systemd unit is hardened (P1-PACKAGING; see [Releases](#releases) and [`contrib/`](contrib/README.md)). The agent updates itself from a signed release, with a supervisor and automatic rollback (P1-AGENT-UPDATE; see [Updates](#updates)).

## Build and check

The toolchain is pinned in `rust-toolchain.toml`, and rustup installs it, the musl target, rustfmt and clippy on first use.

```sh
cd agent
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --target x86_64-unknown-linux-musl
file target/x86_64-unknown-linux-musl/release/fleet-agent   # "statically linked" (or "static-pie linked")
target/x86_64-unknown-linux-musl/release/fleet-agent --version
```

The agent builds and runs only on Linux ([DEC-01](../docs/decisions/0001-fleet-profile.md)): it reads `/proc`, runs under systemd, and some system structures differ elsewhere, so on macOS even `cargo build` stops with an error saying so. On macOS, run the same commands in a Linux container, from the repository root (not yet verified on a Mac; CI is the reference):

```sh
docker run --rm -v "$PWD":/src -w /src/agent -e CARGO_TARGET_DIR=/src/agent/target/linux \
  -v fleet-agent-cargo:/usr/local/cargo/registry rust:1.97-bookworm \
  sh -c 'cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo build --release'
```

The whole repository is mounted because the build compiles in the task catalog from `docs/api/tasks/` and the tests read the API contract in `docs/api/`. The binary lands in `agent/target/linux/release/fleet-agent`, a Linux binary for the container's architecture; `CARGO_TARGET_DIR` keeps it apart from anything built on the Mac itself, and the named volume keeps downloaded crates between runs. CI also uploads the musl binary as a workflow artefact on every push to `main`. Those artefacts are unsigned; signed releases come only from a version tag ([Releases](#releases)).

`--version` prints the agent version (from `Cargo.toml`) and the agent schema version, the integer `schema_version` sent with reports ([DEC-08](../docs/decisions/0008-api-conventions.md)):

```
fleet-agent 0.1.0 (agent schema 1)
```

## Commands

```
fleet-agent [run] [--config PATH]          run the agent (the default command)
fleet-agent run --recovery [--config PATH] recovery mode: started only by fleet-agent-recovery.service (see Recovery mode)
fleet-agent check-config [--config PATH]   validate the config and trusted certificates; never contacts the server
fleet-agent install [OPTIONS]              install, enroll, and start the agent (see below)
fleet-agent uninstall [--keep-state]       stop and remove the agent (see below)
fleet-agent verify-release --manifest PATH --signature PATH --binary PATH
                                           check a downloaded release's signature and checksum (see Releases)
fleet-agent self-test [--config PATH]    check this binary against this host's config; never contacts the server (see Updates)
fleet-agent update-supervise, update-rollback
                                           internal: run by the agent and by systemd while updating (see Updates)
fleet-agent library-scan                   internal: the optional library-use scan, run only in its own transient
                                           unit when [packages] library_scan = true (FR-2.6, VT-A02)
fleet-agent note-stop [--config PATH]      internal: run by the unit's ExecStopPost= to record how the agent stopped,
                                           which the next process's heartbeats report (#251)
fleet-agent --version | --help
```

The config path defaults to `/etc/fleet-agent/config.toml`. Exit status of `run` and `check-config`: `0` success, `2` usage error, `78` (`EX_CONFIG`) invalid, missing, or unreadable config, `1` any other startup failure. A server outage never makes the agent exit.

## Install, onboarding, and uninstall

One command, run as root on a Debian 13 or Ubuntu 26.04 LTS x86_64 VM with the downloaded binary ([P1-AGENT-INSTALL](../docs/backlog/specs/p1-agent-install.md), [ADR 0017](../docs/decisions/0017-agent-onboarding.md)):

```sh
sudo ./fleet-agent install --server https://agent.example.lan
```

It prints each step and, on any failure, what happened and what to do next:

1. **Checking this VM.** Root, Debian 13 or Ubuntu 26.04 LTS on x86_64 ([DEC-01](../docs/decisions/0001-fleet-profile.md), [DEC-36](../docs/decisions/0036-ubuntu-2604-lts.md); `ID` and `VERSION_ID` in `/etc/os-release` compared exactly, so Ubuntu 26.10, 24.04 or any other system is refused, naming what it found), systemd, every path it would touch is safe, and the server answers as the agent API with a certificate this VM trusts (add `--ca-file PATH` for a private certificate authority; it is copied to `/etc/fleet-agent/ca.pem`). Nothing is changed until these pass.
2. **Installing.** The binary goes into the side-by-side layout from [P1-PACKAGING](../docs/backlog/specs/p1-packaging.md) and [ADR 0018](../docs/decisions/0018-signed-agent-updates.md), and the systemd unit built into the binary (`src/install/fleet-agent.service`) is written:

   ```
   /usr/lib/fleet-agent/versions/<version>/fleet-agent    mode 0755
   /usr/lib/fleet-agent/current  -> versions/<version>
   /usr/lib/fleet-agent/previous -> versions/<older>    after an upgrade; older versions are removed
   /usr/bin/fleet-agent -> ../lib/fleet-agent/current/fleet-agent
   /etc/systemd/system/fleet-agent.service
   ```

3. **Enrolling.** By default it starts onboarding: it prints the approval page, the user code (for example `WDJB-MJHT`), and on a terminal a QR code of the page, then waits with a countdown while an operator approves the VM in the dashboard. With a one-time token from pre-registration it enrolls with no person present: `--token` asks for the token with the input hidden, `--token-stdin` reads it from standard input, and `FLEET_ENROLLMENT_TOKEN` is read from the environment. The token is never accepted on the command line (`--token VALUE` is refused), so it cannot appear in the process list or shell history. The credential is written only once received, to `/etc/fleet-agent/config.toml` (directory `0700`, file `0600`, written atomically with the mode set before any content).
4. **Starting.** A heartbeat with the new config confirms the server accepts the credential, then `fleet-agent.service` is enabled, (re)started, and watched until it stays running and the server has accepted the service's own first heartbeat (it records that in the state directory as `heartbeat.json`, with its process id), which shows the service reaches the server under its systemd sandbox. `systemctl` calls have a time limit of a minute each. The summary names the host as approved, the version, the service state, and where the logs are (`journalctl -u fleet-agent`).

**Re-running is safe.** On an enrolled VM the same command keeps the credential (and every setting in the config) and repairs or upgrades the installation: a newer binary becomes `current` and the old one `previous`, and the service restarts only if something changed. This is the manual upgrade (NFR-4). `--server` may be left out on a re-run. `--reenroll` starts onboarding again for a lost or revoked credential, keeping the other settings; `--token` re-enrolls with a new one-time token. A failed or interrupted install leaves the previous config, or none, never a partial one, and the next run removes any temporary files a killed run left. Two installers cannot run at once (a lock on `/usr/lib/fleet-agent`).

**Uninstall.** `sudo fleet-agent uninstall` stops and disables the service, removes the unit, `/usr/bin/fleet-agent`, `/usr/lib/fleet-agent`, the config and copied CA certificate (and `/etc/fleet-agent` if nothing else is in it), and `/var/lib/fleet-agent`, then lists what it removed. `--keep-state` keeps the config and state for a reinstall. Anything the installer did not create (a unit without its header, another file at `/usr/bin/fleet-agent`, other files in `/etc/fleet-agent`, a `state_dir` configured elsewhere) is listed and left alone. The host record on the server is not changed; retire it in the dashboard.

**Output.** Plain, ordered lines without colour. `--quiet` prints only errors and, during onboarding, one line with the page and code; `--json` prints one JSON object per line (`step`, `detail`, `warning`, `approval_required`, then `installed` or `uninstalled`, or `error` with `exit_code` and `next_step`). No output contains the credential, the token, or the device code.

| Exit | Meaning |
|---|---|
| 0 | Installed (or uninstalled, or nothing to uninstall) |
| 1 | A step on this VM failed, for example the service did not stay running; re-run after fixing the cause |
| 2 | Usage error, including a malformed token |
| 3 | Preflight failed; nothing was changed |
| 4 | Rejected: an operator rejected the request, or the server rejected the existing credential |
| 5 | Expired: the onboarding request expired, or the token is invalid, expired, or used |
| 6 | Server error or unreachable server during enrollment or the confirming heartbeat |
| 130 | Interrupted (Ctrl-C or SIGTERM) |

## Configuration

TOML, root-owned, mode `0600` ([DEC-03](../docs/decisions/0003-agent-privilege.md)). The agent refuses to start if the file is not owned by the user it runs as, is readable or writable by group or others, or contains unknown keys, so there is no way to add a setting such as `insecure`: certificate verification cannot be turned off.

```toml
server_url = "https://fleet-agent.example.lan"   # required; https only, host and optional port
credential = "EXAMPLEkey01.EXAMPLE-secret-not-a-real-credential-0001"   # required; written by `fleet-agent install`
log_level = "info"                               # error, warn, info (default), debug, trace
# ca_file = "/etc/fleet-agent/ca.pem"            # extra CA bundle for a private CA; not needed for a Cloudflare Origin CA certificate (ADR 0024)
# state_dir = "/var/lib/fleet-agent"             # default shown; created with mode 0700
# update_confirm_seconds = 300                   # how long a new version has to confirm an update; 10..=3600 (see Updates)

[heartbeat]                                      # optional; seconds; allowed 10..=3600
interval_seconds = 60                            # starting interval
min_seconds = 30                                 # a server-directed interval is clamped to min..=max (ADR 0019)
max_seconds = 600

[inventory]                                      # optional; seconds; allowed 60..=86400
interval_seconds = 900
min_seconds = 300
max_seconds = 21600

[config_report]                                  # optional; seconds; allowed 300..=86400 (see Configuration reports)
interval_seconds = 21600
min_seconds = 3600
max_seconds = 86400

[task_poll]                                      # optional; seconds; allowed 5..=3600 (see Tasks)
interval_seconds = 300
min_seconds = 10                                 # min and max bound the server's poll_seconds
max_seconds = 300

[tasks]                                          # optional; remote tasks (see Tasks)
enabled = ["refresh_reports"]                    # default shown; also restart_service, apply_package_updates
allowed_services = []                            # units restart_service may restart, for example "nginx.service"
```

If only `interval_seconds` is set, the default bounds widen to include it. [`contrib/config.example.toml`](contrib/config.example.toml) documents every option.

`state_dir` is created with mode `0700` if it does not exist. Under the systemd unit only `/var/lib/fleet-agent` is writable (`ProtectSystem=strict`): for another `state_dir`, add `ReadWritePaths=<directory>` with `systemctl edit fleet-agent`; the agent checks at startup that it can write the directory and says this if it cannot. An existing directory is never changed: the agent refuses to start if it is a symlink, is owned by another user, or is accessible by group or others, and says how to fix it. Never point `state_dir` at a shared directory. `ca_file` must hold only valid PEM certificates; a malformed entry is an error rather than being skipped. Config errors name the key but never repeat its value, so a misplaced credential does not end up in the logs.

## Tasks

Phase 3 remote tasks (FR-3.1, FR-3.2, FR-3.3). This version has the catalog, the local settings, and capability reporting (P3-A01), the poller and its durable ledger (P3-A02), and the executor framework and privilege model (P3-A03, P3-A05), and three task types: `refresh_reports` and `restart_service` (P3-A04, P3-A06), and `apply_package_updates` (P3-AGENT-UPDATES), which stays off until `[tasks] enabled` lists it. Because `refresh_reports` is on by default, the agent polls for tasks. The module documentation in `src/tasks/` has the details.

- **Catalog.** The shared [`docs/api/tasks/task-catalog.json`](../docs/api/tasks/task-catalog.json) itself is compiled in with `include_str!` (so building needs the repository, not just `agent/`) and parsed with `serde_json` on first use; there is no copy to keep in step. The agent never takes a task definition from the server. The tests check that this is the file compiled in, byte for byte, and that it passes the catalog's schema; a catalog change therefore needs a new agent release (`docs/api/tasks/README.md`).
- **Local settings** (`[tasks]`). `enabled` lists the task types this VM runs; when it is absent only the catalog's `enabled_by_default` types run, which is `refresh_reports` alone, and only a `read_only` type can be on by default (DEC-14). `restart_service` and `apply_package_updates` need a local edit. `allowed_services` lists full service unit names `restart_service` may restart (at most 64, with the catalog's `service` pattern); it is empty by default, and the agent's own units, `ssh`/`sshd`/`sshd-*`, `systemd-*`, networking (`networking`, `NetworkManager`), and D-Bus (`dbus`, `dbus-broker`) are refused even when listed, including template instances (DEC-15). `apply_package_updates` has no local settings (DEC-16). On a VM whose `os-release` or architecture is outside the fleet profile (Debian 13 or Ubuntu 26.04 LTS on x86_64), for example after an in-place release upgrade, `restart_service` and `apply_package_updates` are refused with `not_in_fleet_profile` and nothing is run; `refresh_reports` still runs (UB-TASKS, ADR 0036 decision 16).
- **Fail safe.** The section is checked as strictly as the rest of the file (unknown keys, wrong types, unknown task types, malformed, protected, or repeated services), but a mistake in it does not stop the agent: every task type is turned off, heartbeats and reports carry on, the error is logged at startup, the server is told `local_config: invalid`, and `check-config` fails (exit 78) with the message. A misspelt section name (`[task]`) is an unknown key of the file and stops the agent as before. Messages never repeat a configured service name. `install` keeps the section when it rewrites the config; one that was invalid is replaced by `enabled = []` with the old error in a comment.
- **Capabilities.** Every heartbeat (and the installer's first one) carries `tasks`: the compiled-in `catalog_version`, the types this version `supported` (`refresh_reports`, `restart_service`), the locally `enabled` types, and `local_config` (`valid` or `invalid`). The server offers a type only when it is both supported and enabled. Settings are read at startup, so a change needs `systemctl restart fleet-agent`.
- **Poller** (`src/tasks/poller.rs`). It polls only when a type is both enabled here and implemented by this version: every `[task_poll]` interval (300 s by default), and at once (within 5 s) when a heartbeat carries the `tasks_available` directive, which the server sends on every heartbeat while a task waits. So a task normally starts within one heartbeat (60 s by default) of being created, and the interval only bounds how late it starts when the hint is missed. One task at a time. For each task it records `received`, then refuses with a reason (`unknown_type`, `not_enabled_locally`, `not_supported`, or the executor's own checks) before anything starts, or records `started`, sends `start`, and runs the task only after the server answers `run: true`, recording `executing` first. Any other answer is recorded as not run: a task the server put back in its queue is reported `failed` with `not_run`, others send nothing. A known id the server delivers again is closed with `failed` (`not_run` if it never ran, `agent_error` if it may have), never run. While a task runs, progress goes to the server every 15 s, and its `cancel` stops an interruptible task. The server's `poll_seconds` sets the poll interval, within `[task_poll]`'s bounds. A task that cannot run because the ledger is on hold is reported `failed` with `agent_error`. Every result is sent until the server accepts it. A task id already in the ledger is never run again. While a task is in flight an agent update waits, and while an update is in progress (until confirmed or rolled back) the agent does not poll.
- **Executor** (`src/tasks/executor/`, P3-A03). A fixed registry of task types; strict typed parameters (refused `invalid_params` with nothing run); programs with an absolute path, fixed arguments, and at most one validated operand after `--`, never a shell; environment exactly `PATH`, `LANG=C`, `DEBIAN_FRONTEND=noninteractive`; working directory `/`; standard input closed; its own process group, ended (`SIGTERM`, 10 s, `SIGKILL`) at the lower of the server's and the catalog's timeout and reported `timed_out`; output bounded to its first and last 64,000 bytes with a marker. `scripts/check-task-spawns.sh` (CI) fails on a shell or a process started anywhere else in `src/tasks`.
- **`refresh_reports`** (P3-A04, `src/tasks/refresh_reports.rs`). No parameters: anything in `parameters` is refused `invalid_params`. It asks the report loops for one fresh config, inventory, and package report each, as the `report_request` directive does (DEC-13), so each type's own reporter collects, sends, and retries it, and a scheduled report or a directive due at the same time does not add a second one. It succeeds when all three, collected after the task started, are accepted, with `details.reports_sent`; a report the server rejects for its content fails it (`agent_error`); one that cannot be sent by the deadline (600 s) times it out. A cancel stops the wait.
- **`restart_service`** (P3-A06, `src/tasks/restart_service.rs`). Refused, with nothing run: a `service` that is not a full unit name by the catalog's pattern (`invalid_params`); a protected unit, or a name that shares a unit with a protected one through symbolic links in the systemd unit directories (any number, across directories; one without an end, or an unreadable directory, is refused too), such as `messagebus.service` to `dbus.service` or `ssh.service` to the listed name (`protected_service`, no override); a name not in `[tasks] allowed_services` exactly (`not_allowed_locally`, AC-3.9; a template instance must be listed by its full name). Otherwise `/usr/bin/systemctl restart -- <unit>`, then `systemctl is-active -- <unit>` after 2 s and every second for up to 15 s more. It succeeds when the unit is active (`details.unit_active`); otherwise it fails with `nonzero_exit` and `systemctl status` in the output. A cancel does not stop it (not interruptible).
- **Privileges** (P3-A05, [`docs/operations/agent-task-privileges.md`](../docs/operations/agent-task-privileges.md)). The unit does not change: `read_only` and `service_manager` programs run inside it; `package_manager` programs run in a transient unit `fleet-agent-task-<id>-<step>.service` outside it, which keeps running if the agent stops, and which the agent waits for and reports when it starts again.
- **Ledger** (`task-ledger.jsonl` in the state directory, mode `0600`). Append-only lines, each with a SHA-256 checksum, flushed with `fsync` (and the directory when the file is created or replaced) before the step returns. The result of the last task waits in `task-result.json` until the server accepts it. At startup every unreported task is reported, never run: one recorded as received only is reported `failed` with `not_run`, one started but not finished `failed` with `interrupted`. An unterminated last line (the agent stopped while writing it) is dropped. Any other damage keeps the readable records, saves the file as `task-ledger.damaged`, and holds every task for 25 hours (the longest a task can wait plus run), reporting tasks received meanwhile instead of running them. Once the file passes 256 KiB it is compacted to the last 1,000 task ids plus every id reported in the last 25 hours; it never grows past 1 MiB, and a full ledger takes no new task.

## HTTP client and retries

- `rustls` with the system trust store (`/etc/ssl/certs/ca-certificates.crt`, at the same path on Debian and Ubuntu), Cloudflare's Origin CA roots compiled in from `trust/` (ADR 0024; [trust/README.md](trust/README.md)), plus `ca_file`. Every request sends `Authorization: Bearer <credential>` and `User-Agent: fleet-agent/<version>`. Redirects are not followed and environment proxies are ignored, so the credential only goes to `server_url`. Connect timeout 10 s, request timeout 30 s, response body at most 1 MiB.
- Errors are mapped from the envelope in [`docs/api`](../docs/api/README.md). Transient failures (unreachable, TLS, timeouts, `5xx`, other `4xx`) back off exponentially from 5 s to a cap of 5 minutes with full jitter, and reset after a success. `401`, `403` (including `reenrollment_required`), and `426` are logged plainly and wait about 30 minutes. A `429 rate_limited` (the server's own limit) waits at least `Retry-After`, plus up to 10% (at most a minute) so throttled agents do not retry together, and at most 15 minutes. A `429` with another code or none, for example from a proxy in front of the server, is transient (#223).
- Logs are `key=value` lines with an RFC 3339 UTC timestamp on stdout, for the journal. The credential is held in a type that prints `<redacted>`; logs carry its non-secret key id.

## Heartbeats and inventory reports

`run` sends heartbeats and inventory reports ([`docs/api`](../docs/api/README.md)) on two threads, so a slow collection or a hung report never delays a heartbeat. The module documentation in `src/report/` has the details.

- **Heartbeats** (FR-1.2): the first at once, then every heartbeat interval minus up to 10% jitter, so never later than the interval. Each carries the hostname, agent version, agent uptime, and agent clock. A failure waits as the retry policy says and never stops the agent; the interval resumes with the next accepted heartbeat.
- **Server-directed intervals** (ADR 0019): `directives` in the heartbeat response is an object keyed by directive name (ADR 0020), and may set `directives.intervals` (`heartbeat_seconds`, `inventory_seconds`). Each is clamped to the config's `min_seconds..=max_seconds`, logged when it changes, and dropped back to `interval_seconds` when the server stops sending it. Anything else in the response the agent does not understand, including an `agent_update` directive (acted on from P1-AGENT-UPDATE; one that lacks `rollout_id`, `version`, or an https `manifest_url`, `signature_url`, or `binary_url` is a logged problem and not kept), is ignored and logged once, and so is a `directives` that is not an object (an array, for example); none of these fails the heartbeat. A clock more than 5 minutes off the server's is logged.
- **Inventory reports** (FR-1.3, DEC-07): one at startup, one every inventory interval (minus up to 10% jitter), and one within a minute of a **stable** fact changing: the facts are collected every 60 seconds and a hash of the stable ones and the agent version is compared with the last report's. Changes to free memory, free disk space, or uptime alone send nothing extra.
- **Retries:** a failed report is retried with the same `report_id` and body, so the server can discard a duplicate. Nothing is queued or replayed: a report still waiting for its retry is replaced by current state (a new `report_id`) when the stable facts change or once it is one interval old. A report rejected for its content (`400`, `413`, `422`) is logged with the server's code and message and not retried.
- **Logs:** every report line carries its `report_id`, and its outcome (`sent`, `duplicate`, or rejected with the reason). Routine accepted heartbeats are logged at `debug`.
- **State:** after each accepted report, `inventory.json` in `state_dir` records its stable hash, boot identifier, agent version, and `report_id`, written atomically. The startup report logs whether the stable facts changed and whether the host rebooted since then. A missing or corrupt record is treated as none. `libc-at-boot.json` records which file the C library was when the agent first ran in this boot, and whether it had been replaced earlier in it (#502); then, or once it is another, the inventory and the update task say that a reboot is required, until one (#487).
- **Stopping:** `SIGTERM` or `SIGINT` ends both loops between requests; a request in flight finishes first (at most the 30 s timeout). If either loop fails unexpectedly, the agent stops and exits with status `1`, so systemd restarts it.

## Configuration reports

A third thread sends the configuration report ([FR-2.1](../docs/backlog/specs/p2-agent-facts.md), `POST /api/v1/reports/config`): the value of every fact in the server's manifest, or why there is none. What is read for each fact, and what the three states mean, is in [docs/operations/agent-config-facts.md](../docs/operations/agent-config-facts.md). The module documentation in `src/report/config.rs` and `src/facts/` has the details.

- **Manifest.** `GET /api/v1/manifest/config` with the last `ETag` before each report (`304` keeps the cached copy; if the fetch fails the cached copy is used). The manifest is data: the agent reads only the keys it has a reader for, reports every other key `unsupported`, and runs nothing the manifest names. File paths and unit names from the manifest are validated, secret paths are never opened, at most 512 files and 512 units are read, and limits are clamped to hard caps.
- **When.** At startup, every `[config_report] interval_seconds` (6 hours) less up to 10% jitter, once per `report_request` directive (`directives.report_request.types` in the heartbeat response; many heartbeats carrying the same request give one report; a later request gives another, whether a heartbeat without the type came between or the first request's report was accepted before the heartbeat that carries it was sent), and at once when the server's answer names a manifest newer than the one used. `inventory` in the same directive gives one extra inventory report, and `packages` one extra package report (see [Package reports](#package-reports)).
- **Retries.** As for inventory: the same `report_id` and body on retry, replaced by a new report when a request arrives or the report is one interval old, and never retried after `400`, `413`, or `422`.
- **Bounded and safe.** Every command is an absolute path with fixed arguments, no shell, a cleared environment, a time limit, and an output cap, within a 60 second budget for the whole collection, which filesystem calls share (5 seconds each, none started once it is spent). A value outside the manifest's limits is reported `unreadable`, never cut. The body is kept under 1,000,000 bytes (the server accepts 1 MiB; the agent does not compress) by turning the largest list facts `unreadable`.
- **Firewall.** The unit's capability set has no `CAP_NET_ADMIN`, so the firewall facts come from systemd unit state, not the live ruleset (see the operations page).

## Package reports

A fourth thread sends the package report ([FR-2.3](../docs/backlog/specs/p2-agent-packages.md), `POST /api/v1/reports/packages`): every installed dpkg package with its full version (epoch included), architecture, and source package; the names of packages it did not list as installed (`skipped`: an interrupted installation, or a line it cannot carry); or `unsupported` (no dpkg) or `unreadable` (dpkg is there but cannot be listed) with the reason. What counts as installed, what `skipped`, `unsupported`, and `unreadable` cover, and how to check a report against the host are in [docs/operations/agent-packages.md](../docs/operations/agent-packages.md); the details are in the module documentation of `src/packages.rs` and `src/report/packages.rs`.

- **When.** As the config report: at startup, every `[config_report] interval_seconds`, and once per `report_request` episode naming `packages`. Retries reuse the `report_id` and body; `400`, `413`, and `422` are not retried.
- **Source.** One fixed command, `/usr/bin/dpkg-query --show` with a fixed `--showformat` of five tab-separated fields, through the same bounded `Host` as the fact readers (no shell, cleared environment, 20 s limit, 8 MiB output cap). Nothing else is read but a `stat` of `/var/lib/dpkg/status`.
- **Never cut.** A line the contract cannot carry is left out with a warning, and named in `skipped` when its package name is readable; status `installed` and the trigger states (`triggers-awaited`, `triggers-pending`) are listed, and an interrupted installation (`unpacked`, `half-installed`, `half-configured`) is named in `skipped` (at most 64, the rest counted in a warning). A list too large to send whole (over 20,000 packages, 4,000,000 bytes of JSON, or 1,000,000 bytes compressed) or a dpkg that cannot be listed is reported `unreadable` with the reason rather than sent in part.
- **Compressed and bounded.** The body is serialized straight into a gzip encoder and sent with `Content-Encoding: gzip`; only the compressed body is kept for a retry. A 3,000-package host peaks at about 1.0 MB of heap for the report.

## Releases

A version tag `agent-v<version>` on `main` makes a release: `.github/workflows/agent-release.yml` builds the static binary, writes a manifest (version, target, SHA-256, size), has it signed with the Ed25519 release key after the owner approves the run, and publishes the binary, the manifest, its minisign signature, and `SHA256SUMS` as a GitHub release. The release public keys, current and next, are built into the agent from `release-keys/`; until the owner generates them those files hold no key and no release verifies. Formats, key generation and rotation, and the release steps: [docs/releases.md](../docs/releases.md).

`fleet-agent verify-release --manifest PATH --signature PATH --binary PATH` checks a downloaded release exactly as the updater will (P1-AGENT-UPDATE): the signature against the embedded keys, then the manifest, then the binary's size and SHA-256. It changes nothing and exits `0` if verified, `1` if not (with the reason), `2` on a usage error. Run it with an agent binary you already trust.

## Updates

The agent updates itself only through the signed release channel ([ADR 0018](../docs/decisions/0018-signed-agent-updates.md), [P1-AGENT-UPDATE](../docs/backlog/specs/p1-agent-update.md)); it never takes a command, a path, or a unit name from the server.

1. **Directive.** A heartbeat answer with `directives.agent_update` (`rollout_id`, `version`, and the three release URLs) starts it. The agent refuses a version that is not newer than the one it runs, whatever the server says.
2. **Staging.** It downloads the manifest, the signature, and the binary into `/var/lib/fleet-agent/update/<version>/` without any credential (resuming an interrupted download, within the size the manifest gives, after a free-space check), verifies the manifest signature with the embedded keys and then the binary's size and SHA-256, and runs the staged binary's `self-test`. Every refusal is posted to `POST /api/v1/update-results` as `failed` with the reason, and nothing is installed.
3. **Switch.** The agent starts the supervisor, `fleet-agent update-supervise`, as the transient unit `fleet-agent-update` (`systemd-run`, outside the service's sandbox) from the version that is running. The supervisor installs `versions/<version>/`, copies the state records, moves `previous` and `current`, and restarts `fleet-agent`.
4. **Confirmation.** The new version writes `update-confirmed.json` after its first heartbeat the server acknowledged. Without it within `update_confirm_seconds` (default 300), or if the service fails to start or keeps failing, the supervisor stops the new version, returns `current` to `previous`, restores the state, starts the service, and records `rolled_back` with the reason. A confirmation after the deadline does not count. Killing the supervisor does not matter: its decisions are written ahead to `update.json`, `update.lock` is released when it dies, and the agent's watchdog (at startup, then every 10 seconds, independent of heartbeats) starts it again. If the VM restarts before the update is confirmed, it is rolled back (ADR 0018). While an update is in progress, `fleet-agent install` and `uninstall` refuse to run. If the service itself gives up (`StartLimitBurst`), `OnFailure=` starts `fleet-agent-rollback.service`, which does the same from the previous binary.
5. **Result.** The outcome (`succeeded`, `failed`, or `rolled_back`) is written to `update-result.json` and posted after each heartbeat until the server accepts it.

An agent older than the server's minimum version still updates: the update path uses only `heartbeat`, `update-results`, and the public release downloads, none of which are refused with `426` (NFR-5). Two versions are kept; older ones are removed after a confirmed update. `fleet-agent self-test` can be run by hand to check a binary against this host's config. No release verifies until the owner has put real keys in `release-keys/` ([Releases](#releases)).

### Recovery mode

When the agent keeps failing on a version it has already confirmed, there is nothing to roll back ([ADR 0030](../docs/decisions/0030-agent-recovery-mode.md), #180). Instead of staying stopped, it runs in recovery mode so the server can still reach it:

- **Start.** The service sets `RestartMode=direct`, so `OnFailure=` runs once, when it has given up (its start limit), and starts `fleet-agent-rollback.service` and then `fleet-agent-recovery.service`, which waits for it and runs `current/fleet-agent run --recovery`. As a fallback, recovery mode checks the service for 20 seconds: it goes on only if it stays `failed` and enabled, exits if it runs (a rollback restarted it) or a person stopped or disabled it, and fails (systemd retries in 5 minutes) if `systemctl` cannot say. Only systemd starts it; nothing the server sends can.
- **What it does.** Heartbeats only, each with a `recovery` object: since when, why (the agent's own record of why it last stopped, `last-failure.json`, with what systemd says), and when it will try normal mode again. It posts update results and installs a signed update exactly as normal mode does. No collector, no report, no task poll; it confirms nothing. The episode is kept in `recovery.json`.
- **Sandbox.** The service's, with no capabilities, no netlink socket, and home directories hidden (exposure 1.6 against 1.9).
- **End.** It checks the service every 3 seconds and exits once it runs again, or once a person disables, masks, or `reset-failed`s it. A plain `systemctl stop fleet-agent` is not seen (a `failed` unit stays `failed`), so to keep the agent off during an episode use one of those, or `sudo systemctl stop fleet-agent-recovery`. It ends: the supervisor after an update, an operator (`sudo systemctl reset-failed fleet-agent && sudo systemctl start fleet-agent`), or recovery mode itself once an hour has passed and no update is in progress. Normal mode removes the episode's records after 10 minutes of running.
- **If it fails too.** No start limit; restarted after 5 minutes, growing to an hour.
- **Release ordering.** It needs the recovery unit and the new `OnFailure=` and `RestartMode=` lines. `fleet-agent install` writes them, and since #232 so does a confirmed update: once the new version has confirmed, the supervisor runs it as `versions/<new>/fleet-agent install --refresh-units` (see Units after an update). The refresh is the supervisor's, and the supervisor is the version being replaced, so the first update *to* a release with #232 does not refresh; the update after it does, or re-run the installer. Heartbeats report whether recovery mode is set up (`units.recovery`), and the fleet list can show the hosts without it.

### Units after an update

`sudo fleet-agent install --refresh-units` writes this version's three units over the installer's own (and the rollback and recovery units if they are missing), always runs `systemctl daemon-reload`, and touches nothing else: no config, credential, state, or version link, and no restart (systemd uses the new settings at the next start; `OnFailure=` and `RestartMode=` apply once reloaded). It reloads even when there is nothing to write, so a run that wrote the files and then failed or was killed before its reload is completed by the next. Before writing, it checks the units with `systemd-analyze verify` (copies whose `ExecStart=` runs this binary) and refuses a unit systemd would not load; warnings, such as a setting an older systemd ignores, do not stop it. It refuses, changing nothing (exit 3), when a unit file lacks the installer's marker (a local copy: keep local changes in a drop-in), when `fleet-agent.service` is missing, or when `current` is not the binary that runs it; and (exit 1) while an update that has not confirmed is in progress. Run by hand, it holds the update locks (`update.lock`, `updater.lock`) for the run, so no update is staged or supervised meanwhile; while a supervisor holds `update.lock`, it goes on only for that supervisor's confirmed update of this version. The update supervisor runs it after a confirmed update, before it removes the update record. If it fails, the update still counts as succeeded (the old units run the new binary) and its result says why, which the host's update history shows. `fleet-agent install` also reloads systemd when `systemctl show` says a unit needs it, for the same reason. Heartbeats report `units.recovery` from what systemd has loaded (two `systemctl show` calls, one per unit, at most 10 s each), not from the files, and `null` when the agent could not check. Without `systemd-analyze` the refresh is refused with its own message (no check, no write).

`scripts/update-smoke.sh` is the end-to-end test CI runs on systemd with throwaway keys (see the spec's "As built"), on every change under `agent/` and every push to main, as four parallel jobs (`refusals`, `rollbacks`, `recovery`, `limits`: pass the group as a second argument to run one part). It rewrites `/usr/lib/fleet-agent`, `/etc/fleet-agent`, and `/etc/systemd/system`, so it refuses to run outside CI unless `UPDATE_SMOKE_DISPOSABLE=yes`, and never where an agent is installed.

`scripts/vm-test.sh` (workflow "Agent VM tests") is the failure test on a disposable Debian 13 or Ubuntu 26.04 LTS VM under QEMU, booted from the system's official cloud image (pass `debian-13` or `ubuntu-26.04` as a fifth argument). Ubuntu's image is pinned by build and SHA-256, and its `SHA256SUMS` must carry a good signature from the committed key `scripts/ubuntu-cloudimg-signing-key.asc` (`scripts/verify-signed-sums.sh`, self-tested with throwaway keys by `scripts/verify-signed-sums-selftest.sh`). It installs the agent with the real installer, then kills the supervisor and restarts the VM in the middle of updates, and each time checks that exactly one working version runs (see the spec's "Recorded runs"). Last, it makes a confirmed version crash-loop with a test-only fault build (`--cfg fleet_vm_fault`, `src/vm_fault.rs`) and checks that recovery mode installs a fixed release. It needs only QEMU, runs as an unprivileged user, and uploads its results as the `vm-test-results` artifact. The scenarios are in independent groups (`install`, `updates-a`, `updates-b`, `packages`, `recovery`: pass the group as a fourth argument; the default `all` runs every scenario in one VM), and CI runs each group on a VM of its own, side by side, on both systems, on GitHub-hosted runners only (the repository is public), with one check, "Update failure tests on Debian 13 and Ubuntu 26.04 VMs", that is green only when every job passed (#288, UB-AGENT-INSTALL). The `install` group also compares the inventory report with `hostnamectl`, `os-release`, `/proc/meminfo` and `findmnt` (310), reads `systemd-analyze security` for the installed units (311: at most 1.9 for the service, no higher for recovery mode), and on Ubuntu checks the agent under Ubuntu's AppArmor defaults (312). The `packages` group runs on Debian only until UB-TASKS adds its control over needrestart's apt hook on Ubuntu. In the `packages` group the installed 1.0.0 is a fault build too, so the lock scenario (371) can set a 20 s lock wait in the state directory instead of waiting out the 300 s a release waits; a release cannot read that file, since the code is not compiled in. To run the full 300 s path on normal builds, start the workflow by hand with the `group` input set to `all`.

## Systemd unit

`src/install/fleet-agent.service` is built into the binary and written by `install`; [`contrib/fleet-agent.service`](contrib/fleet-agent.service) is a copy for review, kept identical by a test. The sandbox and the reason for each option, with the `systemd-analyze security` result, are in [`contrib/README.md`](contrib/README.md). `scripts/check-unit.sh` runs `systemd-analyze verify` and `security` as CI does.

The unit also caps the agent's memory and tasks (#182): `MemoryMax=128M`, `MemorySwapMax=0`, `OOMPolicy=stop`, `TasksMax=64` (no `MemoryHigh=`: a leak is killed and restarted, not slowed), the same in the recovery unit and none in the rollback unit. The agent runs one `dpkg-query` listing at a time, so the limit has to fit only one. What they rest on, and what happens when one is reached, is in [`contrib/README.md`](contrib/README.md#memory-and-task-limits-182); how to see a kill and raise a limit is in [troubleshooting.md](../docs/operations/troubleshooting.md#the-agent-was-killed-for-using-too-much-memory). A VM gets these lines when its units are written: by `fleet-agent install`, or by the unit refresh after a confirmed update (#232), whose `daemon-reload` puts them in force at once. That refresh is done by the supervisor of the version being replaced, so an update from a release without #232 does not refresh; the next one does.

## Layout

| Module | Responsibility | Filled in by |
|---|---|---|
| `config` | TOML config: server URL, credential, intervals and their bounds, log level, extra CA bundle, state directory | P1-AGENT-CORE |
| `client` | HTTPS client for `/api/v1`, error mapping | P1-AGENT-CORE |
| `retry` | Backoff with jitter and cap, long waits for `401`/`403`/`426`, `Retry-After`, failure log lines | P1-AGENT-CORE |
| `shutdown` | Graceful stop on `SIGTERM` and `SIGINT` | P1-AGENT-CORE |
| `collect` | Read-only system, disk, and network collectors; see [Collected facts](#collected-facts) | P1-AGENT-COLLECT |
| `report` | Heartbeat loop, server-directed intervals, inventory reports, config reports, package reports, and on-demand report requests; see [Heartbeats and inventory reports](#heartbeats-and-inventory-reports) | P1-AGENT-REPORT, P2-A01 |
| `facts` | Configuration fact readers behind a `Host` trait (files, `sshd -T` or `-G`, systemd, apt, passwd), the manifest parser, and bounded, validated collection; see [Configuration reports](#configuration-reports) | P2-A01, P2-A02, P2-A03 |
| `packages` | Package manager detection and the dpkg listing, checked against the contract; see [Package reports](#package-reports) | P2-AGENT-PACKAGES |
| `in_use` | What is in use, sent in the package report: listening and running services' packages from `/proc/net`, `sock_diag`, the cgroup tree, `systemctl`, and dpkg's file lists, and the optional library-use scan in its own unit (`library-scan`); see `docs/operations/agent-packages.md` | FR-2.6, VT-APPLICABILITY |
| `process` | The heartbeat's `process` object: this process's start, systemd's `NRestarts` (one `systemctl show` per process), and how the process before it stopped, from `last-stop.json`, which `note-stop` writes when the unit's `ExecStopPost=` runs it; every value checked and capped | #251 |
| `state` | Persistent state in `/var/lib/fleet-agent` | P1-AGENT-CORE, P1-AGENT-REPORT |
| `fsx` | Shared file helpers: bounded reads of regular files, atomic writes, stale temporary-file cleanup, `flock` locks | P1-AGENT-REPORT |
| `logging` | Structured journal logging, no secrets | P1-AGENT-CORE |
| `update` | Updater: download, verify, and stage (`stage`, `fetch`), supervised switch and rollback (`supervise`), the agent's side and the `self-test`, `update-supervise`, and `update-rollback` commands | P1-AGENT-UPDATE |
| `recovery` | Recovery mode's records (`recovery.json`, `last-failure.json`), its reason, and the panic summary; the loop is `report::run_recovery` | #180, ADR 0030 |
| `vm_fault` | The VM test's crash-loop fault and its shorter lock wait; only in unit tests and the `fleet_vm_fault` build, never in a release | #180, #288 |
| `install` | `install` and `uninstall`: preflight, layout, onboarding and token enrollment, systemd unit | P1-AGENT-INSTALL, P1-PACKAGING (unit hardening) |
| `tasks` | The compiled-in task catalog, the `[tasks]` settings, the capabilities reported in each heartbeat, the poller, the durable ledger, and the executor seam; see [Tasks](#tasks) | P3-A01, P3-A02 |
| `release` | Release manifest, the release public keys built in from `release-keys/`, signature and checksum verification, `verify-release` | P1-PACKAGING |

## Collected facts

`collect::Collector` gathers the fact fields of an inventory report ([`inventory.request`](../docs/api/schemas/v1/inventory.request.schema.json)); the reporter adds the envelope. It reads files and calls syscalls directly and never runs a command. The module documentation in `src/collect/` has the full source table and rules; in short:

- **Graceful degradation.** Every field is read and parsed independently. A missing, unreadable, corrupt, or hung source makes that field `null` and adds a warning (`field`, `message`); the rest is still collected. Each read (one file or one syscall) has a 5 second limit, judged by when the read finished, so a collection ends within about 10 seconds. A read that never returns keeps its thread, but the source is not read again until it does (that field is reported as still blocked), so a stuck source holds one thread rather than one per collection. Sources must be regular files of at most 16 MiB, opened without blocking, so a FIFO or device planted at a source path is refused at once.
- **System facts** come from `/proc/sys/kernel/{hostname,osrelease}`, `/etc/os-release` (or `/usr/lib/os-release`), `uname(2)`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`, `/proc/sys/kernel/random/boot_id`, and `/etc/machine-id`. An architecture other than `x86_64` is `null` plus a warning (DEC-01).
- **Disks** are mounts from `/proc/self/mounts` whose filesystem type is not pseudo or virtual (`proc`, `sysfs`, `tmpfs`, `devtmpfs`, `cgroup2`, `overlay`, and the others listed in `src/collect/disk.rs`) and whose source is a block device under `/dev/`; network filesystems are therefore left out. A mount hidden by a later mount on the same path or on a parent directory (an overmount) is ignored, then only the first mount of each device is kept, which drops bind mounts and further btrfs subvolumes. Filesystems without a block-device source, such as ZFS datasets, are not reported. At most 128 mounts, the first by path, are passed to `statvfs`, and the first 64 are reported. Sizes come from `statvfs`: `size_bytes` and `free_bytes` are the `Size` and `Avail` columns of `df`.
- **Network interfaces** are those that are up and not loopback, minus container and VM bridges by name (`docker*`, Docker's `br-<12 hex>`, `veth*`, `virbr*`, `lxcbr*`, `lxdbr*`, `podman*`, `cni*`, `flannel*`, `cali*`, `cilium*`, `weave*`, `kube-bridge`), each with its IPv4 and IPv6 addresses in CIDR form, excluding link-local. The primary interface carries the lowest-metric IPv4 default route in `/proc/net/route`, or the IPv6 one from `/proc/net/ipv6_route` when there is no IPv4 default route. A missing IPv6 table (IPv6 disabled) is quiet; any other failure of it is a warning when it is needed. A default route on an interface that is not reported (down, a container bridge, no reportable address) is a warning, and the primary interface is kept even when the 64-interface limit is reached. A hostname or kernel version containing control characters is `null` plus a warning.
- **Partial lists.** When a list fact is readable but incomplete (one mount's `statvfs` failed, no routing table to pick the primary interface, a contract size limit reached), the entries that could be read are kept and a warning explains what is missing.
- **A report the server accepts.** Values the server would reject as a whole are fixed at the source: available memory above total memory is `null` plus a warning, and two disks or interfaces whose names match once the server strips control characters (or once invalid UTF-8 is replaced) keep only the first, with a warning. Over the contract's 64 warnings, every field with a warning keeps at least one.

Fixture tests use a fake root directory built from Debian 13 files in `tests/fixtures/collect/debian13/`. To see what the collectors report on the machine running the tests, compare the output of this ignored test with `hostnamectl`, `free -b`, `df -B1`, and `ip route`:

```sh
cargo test collects_from_this_host -- --ignored --nocapture
```

## Dependencies

The agent runs as root, so every dependency is attack surface and audit work: keep the list short, prefer pure-Rust crates, and never pull in OpenSSL or an async runtime. A dependency is added in the pull request that first uses it, not before.

| Need | Choice | Why |
|---|---|---|
| HTTP client | `ureq` with its `rustls-no-provider` feature, default features off, plus `rustls` with the `ring` provider passed to it explicitly | Small, blocking (the agent does one request at a time), no OpenSSL; `rustls` builds cleanly for static musl. The provider is named in `src/client.rs`, not left to ureq's feature defaults: ureq 3.6 made its `rustls` feature use `aws-lc-rs`, a C library, and link Mozilla's root list (`webpki-roots`), neither of which the agent wants |
| TLS roots | The system store (Debian's or Ubuntu's) plus the optional CA bundle from config | Follows OS root updates; supports a private CA (FR-1.6). Verification cannot be disabled |
| Serialisation | `serde`, `serde_json` | Standard; payloads are checked against `docs/api/` schemas (P0-CONTRACT) |
| Config | `toml`, parse only | Config file format |
| Logging | `tracing`, `tracing-subscriber` (`fmt` only) | Structured fields (host, `report_id`) on timestamped lines to stdout, which systemd sends to the journal |
| Randomness | `getrandom` | Report ids and jitter seeds from the kernel (`getrandom(2)`): no file to open, so it works under systemd sandboxing, and hosts booted together do not share jitter. Already linked through `ring`, so it adds no code |
| Report ids | `std` | `uuid_v4` in `src/report/mod.rs` sets the version 4 and RFC 4122 variant bits on 16 bytes from `getrandom` and writes them as a hyphenated UUID, checked against fixed test vectors. No crate for one format |
| Timestamps | `time`, only its `std` feature | RFC 3339 for `agent_time`, `collected_at`, task and update records, the ledger and recovery state, and reading `server_time`. `time` does the calendar arithmetic, so none is maintained here; `src/report/time.rs` writes and reads only the contract's fixed layout (`YYYY-MM-DDTHH:MM:SS[.f]Z`), checked against golden values recorded from the crate it replaced. No formatting, parsing, macro or local-offset features, so no `libc` calls of its own. It brings `deranged`, `num-conv`, `powerfmt`, and `time-core`, all from the same maintainers, and was already in `Cargo.lock` through `rcgen`. It replaced `humantime`, which RustSec marks unmaintained (RUSTSEC-2026-0542) |
| Hashing | `ring` (SHA-256) | The stable-facts change hash and the task ledger's line checksums. Already linked as the TLS crypto provider, so it adds no code |
| Signals | `signal-hook` | Graceful `SIGTERM`/`SIGINT` handling without an async runtime or hand-written `unsafe` |
| Syscalls | `libc` | `statvfs`, `uname`, and `getifaddrs` for the collectors (and the updater's free-space check), `geteuid` and `open` flags for the ownership checks, and `termios` for the installer's hidden token prompt, none of which `std` exposes. Locks use `std`'s `File::try_lock` (`flock`). No transitive dependencies; `rustix` lacks `getifaddrs` and `nix` brings more code for a few calls. The collectors' unsafe code is confined to `src/collect/sys.rs`, with a safety comment on each block |
| Arguments | `lexopt` | Splits the command line (`--opt value`, `--opt=value`, `--`, non-UTF-8 arguments without a panic) for `run`, `check-config`, `install`, and `uninstall`. No dependencies of its own. Error messages never repeat an argument that could be a secret (`src/cli.rs`) |
| Release signatures | `minisign-verify` | Verifies the minisign (Ed25519) signature of a release manifest against the embedded release keys ([ADR 0021](../docs/decisions/0021-release-signature-format.md), proposed). Verify-only, by minisign's author, no dependencies, used by the Tauri updater. It brings its own Ed25519 and BLAKE2b code rather than `ring`'s; legacy (not pre-hashed) signatures are refused |
| Versions | `semver` | Strict SemVer parsing of release versions and their ordering, for the no-downgrade rule (ADR 0018). dtolnay's crate, as used by Cargo; no dependencies |
| Compression | `flate2` with its `rust_backend` (`miniz_oxide`), default features off | Gzip for the package report body (P2-S08). rust-lang's crate; the backend is pure Rust, so no C zlib is built or linked. It brings `miniz_oxide`, `adler2`, `simd-adler32`, and `crc32fast`. `ureq`'s own gzip feature only decodes responses, which the agent does not need |
| QR code | `qrcodegen` | The installer prints a QR code of the approval page (P1-AGENT-INSTALL). Nayuki's reference encoder: pure Rust, no dependencies, `forbid(unsafe_code)`, about 1,200 lines |

Test-only dependencies (`[dev-dependencies]`, never in the binary): `jsonschema` (default features off, so it never fetches remote schemas), which with `serde_json` checks payloads against the API contract in [`docs/api`](../docs/api/README.md) (in a test, use `assert_conforms` from `tests/support/contract.rs`); `rcgen`, which with `rustls` (also a normal dependency, as the TLS provider) runs a local TLS server with a certificate authority generated per test, so no certificate or key is checked in; and `minisign`, which generates throwaway release keys and signs test manifests, so no release key is checked in either.

Changing a choice in this table needs a note in the pull request that does it. CI runs a dependency audit on every pull request.
