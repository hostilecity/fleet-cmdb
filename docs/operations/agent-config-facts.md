# Agent configuration reports: what the agent reads and how to check it

The agent sends a configuration report ([FR-2.1](../backlog/specs/p2-agent-facts.md), `POST /api/v1/reports/config`) to the server: the value of each configuration fact in the server's manifest ([config-facts.md](config-facts.md)), or the reason it could not give one. This page says what the agent reads for each fact, how to see what it reported, and what the states mean.

The agent runs as root under the systemd sandbox ([`agent/contrib/README.md`](../../agent/contrib/README.md)): it can read configuration files, but it has no network administration capability, writes nothing outside its state directory, and never reads password hashes, private keys, or file contents beyond the settings listed here. A configuration file that is a symlink to a secret file (such as a drop-in linked to `/etc/shadow`) is refused rather than opened, and that fact is `unreadable`.

## When it reports

- once at startup; after a restart it first waits a random delay of up to 10 minutes, so a fleet restarted together does not report together (a newly installed agent reports at once);
- every 6 hours, less up to 10% (set `[config_report] interval_seconds` in `/etc/fleet-agent/config.toml`; allowed 300 to 86400 seconds);
- once when an operator asks for a report from the dashboard (the server puts `report_request` in the heartbeat responses; the agent sends one report, not one per heartbeat);
- once more, at once, when the server's answer names a newer manifest than the report used.

Each report starts with a conditional fetch of the manifest (`GET /api/v1/manifest/config` with the previous `ETag`). If the server cannot be reached for that, the agent uses the manifest it has; with none, it waits and retries. A report that fails to send is retried with the same `report_id`, so the server discards a duplicate. A report the server rejects for its content is logged with the server's message and not retried.

The agent never runs anything the manifest names. The manifest lists keys, file paths, and unit names; the agent has a fixed reader for each key it knows, and it reports every other key as `unsupported`.

**Stopping.** `systemctl stop fleet-agent` takes at most about 40 seconds, inside systemd's default 90 second stop timeout: the inventory loop's collection and send (about 40 s) are the longest; a heartbeat, config report, or package report in flight takes at most 30 s, a package listing at most 20 s. A config report being collected stops after the one command or file read in flight and is dropped, not sent; so is a package listing ([agent-packages.md](agent-packages.md)). The agent sends startup reports when it starts again.

## What each fact is read from

| Facts | Read from | Notes |
|---|---|---|
| `sshd.*` (20) | `sshd -T` (`/usr/sbin/sshd`), 10 second limit; `sshd -G` when `-T` says `/run/sshd` is missing (below); `systemctl show` of the SSH units, for options outside the configuration (below) | The effective values, not the file. Lists are split on commas; `without-password` is reported as `prohibit-password`. Without `sshd`, all are `unreadable`. |
| `login_defs.*` (5), `useradd.inactive` | `/etc/login.defs`, `/etc/default/useradd` | The last assignment wins, as in `shadow`. A setting that is not set is `unreadable` ("not set") rather than a guessed default; `useradd.inactive` is `-1` when absent, which is `useradd`'s own default. |
| `pwquality.*` (8) | `/etc/security/pwquality.conf.d/*.conf` by name, then `/etc/security/pwquality.conf`, then the `pam_pwquality.so` line in `/etc/pam.d/common-password` | As libpwquality reads them, a later setting wins: a PAM option over the files, the main file over every drop-in, a later drop-in over an earlier one. `retry` comes from the PAM line only. A `conf=` option makes them all `unreadable`, since the agent does not follow it. Without `pam_pwquality` set up, they are `unreadable`. |
| `auto_updates.installed`, `.enabled` | `/usr/bin/unattended-upgrade` exists; `apt-config dump`; `systemctl show` of `apt-daily.timer` and `apt-daily-upgrade.timer` | `enabled` needs `APT::Periodic::Enable` not `0`, `Update-Package-Lists` and `Unattended-Upgrade` set to run (`always`, or above 0 with an optional `s`, `m`, `h`, or `d`), and both timers active and enabled (`UnitFileState=enabled`; `enabled-runtime` and `static` do not count). |
| `firewall.backend`, `.enabled` | `systemctl show` of `ufw`, `firewalld`, `nftables`, `iptables`; `/etc/ufw/ufw.conf` | The first mechanism that is present and enabled, else the first present, else `none`. See "Firewall" below. |
| `services.running`, `services.enabled` | `systemctl list-units`, `systemctl list-unit-files` | Service units only, sorted, bounded. Names are kept as systemd prints them (escaped names included); the manifest's item limits apply. |
| `users.*` (3) | `/etc/passwd`, `/etc/group` | Names only; a line that does not parse makes all three `unreadable`. A shell of `nologin`, `false`, `sync`, `shutdown`, or `halt` is not login-capable. |
| `apt.sources` | `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*.list` and `*.sources` | Debian and Ubuntu. Each enabled `deb` entry as `<host> <suite> <components>`. See "Package sources" below. |
| `apt.vendor_packages` | The package indexes apt keeps in `/var/lib/apt/lists/` of the repositories the manifest names (Docker and PGDG, `config/baselines/`), and the `dpkg-query` listing | Debian and Ubuntu. Installed packages whose exact version such a repository offers, as `<name> <arch> <version> <repository>`. See below. |
| `pro.attached`, `pro.services`, `pro.contract_expires` | `/var/lib/ubuntu-advantage/status.json` | Ubuntu only. The three fields and nothing else of the file; the client's `private/` directory, which holds the machine token, is never opened. `not_present` when the file gives no expiry date. Without the file: not attached when the client is not installed, otherwise `unreadable`. |
| `livepatch.state` | `/sys/kernel/livepatch`, `systemctl show` of the client's unit | Ubuntu only. `applied`: a live patch is in effect in the running kernel. `enabled`: the client runs. `disabled`: it is installed and does not. `absent`. |
| `snaps.count` | The file names in `/var/lib/snapd/snaps` | Ubuntu only. Snaps, not revisions. snapd's `state.json` holds credentials and is never opened. |
| `needrestart.mode` | `/etc/needrestart/needrestart.conf`, its `conf.d`, `/etc/apt/apt.conf.d/99needrestart` | Ubuntu only. The mode that is in effect after an apt upgrade: `a`, `i` or `l` where it is set, else `ubuntu_auto` when the apt hook passes `-m u`, else `i`; `absent` without needrestart. The files are Perl: a line about the restart mode that is not a plain `$nrconf{restart} = 'l';` makes it `unreadable`. |
| `kernel.metapackage` | The `dpkg-query` listing | Ubuntu only. The packages of source `linux-meta` that pull in a kernel (`linux-generic`, `linux-generic-hwe-26.04`). |
| `services.telnet_rsh_servers` | The `dpkg-query` listing; `systemctl show` | Which of the packages `inetutils-telnetd`, `rsh-redone-server`, `rsh-server`, `telnetd` and `telnetd-ssl` dpkg has, in any state but removed, and which of `telnet.socket` and `rsh.socket` is active or enabled. An empty list means none of them. When either half cannot be read, or the listing is empty or has a package the agent cannot name, the fact is `unreadable`. |
| `file:<path>` | `stat` only | `{mode, owner, group}`; `null` for a file that does not exist. `/etc/shadow`, `/etc/gshadow`, and other secret paths are never opened, and the test suite asserts it. Paths that are not canonical absolute paths are `unsupported`. |
| `service:<unit>` | `systemctl show` | `{active, enabled}`; `null` for a unit that does not exist. Unit names are validated before use and passed after `--`. |

**SSH started by a socket.** Ubuntu 26.04 enables `ssh.socket`, and `ssh.service` starts on the first connection. Until then `/run/sshd` does not exist, and `sshd -T` stops with "Missing privilege separation directory". After that failure, and no other, the agent runs `sshd -G`, which prints the same settings without the check, so a host nobody has logged in to since it booted still reports them. Any other `sshd -T` failure (no host key, a bad line in the configuration) leaves the facts `unreadable`: that sshd would not start.

**SSH stopped.** The same happens on a Debian or Ubuntu host whose `ssh.service` is stopped: `/run/sshd` goes with the service, and the `sshd.*` facts are then the settings sshd **would start with**, not those of a running server. `service:ssh.service` says whether it is running (with `ssh.socket`, "inactive" only means that nobody has connected yet).

**Options outside sshd's configuration** (#491). An option on the service's command line overrides `sshd_config`, and neither `sshd -T` nor `-G` shows it. The agent does not apply such options. When it finds one, all 20 `sshd.*` facts are `unreadable`, so no SSH check passes or fails on a value sshd is not using.

- **Where it looks:** the command line systemd has loaded for `ssh.service`, `sshd.service`, `ssh@.service` and `sshd@.service`, drop-ins included, and each variable on it (`$SSHD_OPTS`) in the unit's environment files, the unit's environment and systemd's own.
- **What is allowed:** `-D`, `-e`, `-i`, `-4`, `-6` and a port (`-p 2222` or `-p2222`), which change no reported setting; and on the command line `-o AuthorizedKeysFile`, which no fact reports and which Ubuntu 26.04's systemd passes for `sshd@.service`. Everything else counts. So a host with Ubuntu's `ec2-instance-connect` package has unreadable SSH facts: its drop-in for `ssh.service` passes `-o AuthorizedKeysCommand` and `-o AuthorizedKeysCommandUser` (26.04's 1.1.17-0ubuntu2, read 2026-12-22).
- **What it cannot follow** also makes the facts `unreadable`: another program, an environment file that is not only comments and plain `NAME=value` lines, a file that cannot be read, or one that may be hidden from the agent. Its sandbox gives it a `/tmp`, `/var/tmp` and `/dev` of its own and hides parts of `/proc`, `/sys`, `/lib/modules` and `/run/credentials`, so a file there, or a broken link, is never taken as absent. Homes are visible to it. Nothing in them is run or expanded, and a reason names the unit, the variable, the file and the line, never a value.
- **An sshd that another unit starts** (#506) also makes them `unreadable`, with "another unit starts sshd: `<unit>`", whatever its options are and whether or not it runs now. Its options and its configuration file are its own. The agent asks systemd once for every command of every loaded service, idle ones too, and looks for the full path of an `sshd` in it, also behind `sh -c` or `ip netns exec`. An instance of `ssh@.service` or `sshd@.service`, one for each connection a socket hands over, is not another unit while it runs its template's command. A second sshd in a packaged unit, for example in `ExecStartPost=`, gives "ssh.service does not start sshd with one plain command".
  - **A service that only names such a path counts too,** since the agent cannot tell: a container whose command is `/usr/sbin/sshd`, a volume `/srv/ssh:/config/sshd`, or an exporter told to watch `/usr/sbin/sshd`.
  - Remove or disable such a unit and run `systemctl daemon-reload`: the facts are readable again with the next report.
- **To make the facts readable again** after options were found, move the options to `sshd_config` or a file in `sshd_config.d`, run `systemctl daemon-reload` if a unit changed, and restart `ssh`.
- **Not seen, so an SSH check can still pass on values the listening sshd is not using:**
  - An sshd that was started by hand, or that a service starts through a script of its own, under another file name, by a variable or a substitution (`${SSHD} -D`), or from below `/etc`, `/run` or `/var` behind another program such as `sh -c` (one in a `bin` or `sbin` directory there is seen).
  - A socket with `Accept=yes` and a template of its own (`tunnel.socket` with `tunnel@.service`), until its first connection.
  - An sshd in a user's own systemd (`systemctl --user`), in a scope (`systemd-run --scope`), or started by cron, another supervisor or a container engine.
  - A packaged unit that a drop-in gives other files with `BindPaths=` or `RootDirectory=`: its `sshd_config` is then not the one the agent reads.
  - Options that were removed while sshd kept running with them. As for an edited `sshd_config`, the facts say what sshd starts with next, so restart it after a change. The agent's sandbox hides sshd's own process from it.

## Package sources

- A source that is not fetched over HTTP(S) or FTP is named by its method (`file:`, `cdrom:`, `mirror+file:`). A port is part of the host (`mirror.example.lan:3142`). A user name or password in a URI is never reported.
- A file that cannot be read or parsed makes `apt.sources` and `apt.vendor_packages` `unreadable`: an entry might be in it.
- `apt.vendor_packages` is `unreadable` when an allowed repository is switched on but has never been fetched (run `apt-get update`), when its index is kept compressed (`Acquire::GzipIndexes`), or when the index is over 64 MiB. PGDG's was 1.3 MB compressed in December 2026. The index is read as a stream, and only the package names, versions and architectures are kept.
- A package whose repository has been removed from the sources and whose index is gone is not named: nothing on the host says where it came from.

**How much it stores.** A stock Ubuntu host's config snapshot grows from 3.6 to 4.0 KB as PostgreSQL stores it, to 4.1 KB with 4 vendor packages and to 8.5 KB with 512, the most the manifest allows. A vendor package upgrade is a change, so it writes a snapshot. Docker's packages are usually upgraded together, so a host with its repository writes about one more snapshot per Docker release: an estimate of one to three a month, not a measurement.

## The three states

- `ok`: the agent read the value, and it satisfies the manifest's type and limits.
- `unreadable`: the agent has a reader, but it could not read this now. The `reason` says why (permission denied, command missing, timed out, parse error, not set, value over the manifest's limit). A value outside the limits is reported `unreadable`, never cut to fit, because a cut value would be a wrong value.
- `unsupported`: the agent has no reader for this key (or for this type), or refused the path or unit name. Also for a fact of another distribution ("not applicable to this host's operating system"), for which nothing is read: the Configuration tab leaves those out unless asked. The server accepts it and the dashboard shows it, so adding a fact to the manifest never needs an agent release first.

No fact is ever left out. A report that is over the server's size limit turns the largest list facts to `unreadable` until it fits.

## Seeing what was reported

Server side: the server stores each report as the host's configuration snapshot ([P2-S02](../backlog/specs/p2-config-reports.md)), with every fact's state and reason. Agent side, `journalctl -u fleet-agent` shows one line per report with the reason it was sent, the manifest version, the number of facts, and how many were `unreadable` or `unsupported` (for example):

```
collected the configuration facts reason=startup manifest_version=3 facts=99 unreadable=2 unsupported=0 shrunk=0
config report sent reason=startup attempt=1 request_id=... duplicate=false
```

## Firewall

The agent's unit grants only `CAP_DAC_READ_SEARCH`, so it cannot run `ufw status`, `nft list ruleset`, or `iptables -S`, which need `CAP_NET_ADMIN`. The firewall facts therefore describe what is installed and set to start at boot, from systemd unit state (and `ufw.conf` for ufw). `enabled` for `nftables` or `iptables` means "the unit that loads the rules at boot is enabled" (`UnitFileState=enabled`; a unit enabled only until the next reboot, `enabled-runtime`, is not), not "rules are loaded right now". A host whose firewall was loaded by hand shows `none`.

## Checking a reader on a real host

The readers are tested over both systems. The Debian 13 fixtures (`agent/tests/fixtures/facts/debian13/`) are modelled on its file formats and command output; they were not captured from a running host. The Ubuntu 26.04 LTS ones (`agent/tests/fixtures/ubuntu/facts/`) were captured from a VM running Ubuntu's stock server cloud image, which is not op-works' hardened image ([UB-SPIKE's results](ub-spike-results.md)).

On that stock image nine facts are `unreadable`, because the host states nothing, not because they cannot be read: `login_defs.umask` (26.04's `login.defs` has no `UMASK` line) and the eight `pwquality.*` facts (`libpam-pwquality` is not installed). Setting `UMASK` and installing and configuring pwquality makes them readable.

After changing a reader, or on a new image, compare the report with the host:

```sh
sshd -T | grep -i -E '^(permitrootlogin|passwordauthentication) '
stat -c '%a %U %G' /etc/ssh/sshd_config
systemctl show ssh.service -p ActiveState -p UnitFileState
```

and then change a setting (for example `PermitRootLogin`), restart `ssh`, ask for a report from the dashboard, and see the value change (AC-2.1).
