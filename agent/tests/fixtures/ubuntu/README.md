# Ubuntu 26.04 LTS agent fixtures (UB-SPIKE)

Captured by `script/ub-spike/`, with hostnames, addresses and user names scrubbed; none remain. How each was measured and what is still open: [`docs/operations/ub-spike-results.md`](../../../../docs/operations/ub-spike-results.md).

- **container**: an `ubuntu:26.04` container on a Debian 13 host, 2026-12-08.
- **cloud image**: a VM booted from Ubuntu's server cloud image `release-20261129`, 2026-12-22. It is not op-works' hardened image. The one local user is the capture's own (`user1`).

| File | What it is | From |
|---|---|---|
| `collect/etc/os-release` | `/etc/os-release` (identical to `/usr/lib/os-release`, and the same on both) | container |
| `packages/dpkg-query-show` | The agent's `dpkg-query` format, 128 installed packages: a minimal container image's set, no kernel, systemd, openssh or needrestart | container |
| `packages/dpkg-query-show.server`, `packages/uname-r` | The same format on a server after `full-upgrade` and before the reboot: 7.0.0-44 runs and 7.0.0-48 is installed. **Trimmed** to every package whose source starts with `linux` and 32 others of 682, plus Docker's `docker-compose-plugin` as it was installed earlier in the run | cloud image |
| `facts/login.defs`, `facts/common-password` | Stock package files, identical on both | container |
| `facts/sshd-T.stock` | `sshd -T`. `sshd -G` printed the same bytes, with `ssh.service` running and not. `PasswordAuthentication no` comes from the image's cloud-init configuration | cloud image |
| `facts/sshd-T.idle-stderr` | What `sshd -T` says, exiting 255, while `ssh.socket` waits for a first connection | cloud image |
| `facts/ssh-units.socket`, `.socket-idle`, `.service` | `systemctl show` of the SSH units, started by the socket (after and before a login) and by the service. The `#` lines are ours and name the unit | cloud image |
| `facts/ssh-units.command`, `facts/default-ssh` | `systemctl show` of the units that start sshd, with the arguments of `sshd_options`, and `/etc/default/ssh` (#491) | systemd 259 in an `ubuntu:26.04` container, 2026-12-22; `ExecStartPre` and `ExecReload` from the VM test's cloud image, 2026-12-25 (#506) |
| `facts/systemctl-show` | `systemctl show` of every unit in the config fact manifest and the others the readers ask about, one block a unit, each under a `#` line of ours | cloud image |
| `facts/systemctl-running`, `facts/systemctl-enabled` | The two service listings, with the agent's arguments | cloud image |
| `facts/stat` | Path, octal mode, uid and gid of every file in the manifest and of the programs the readers look for. `absent` where there is none | cloud image |
| `facts/passwd`, `facts/group`, `facts/default-useradd` | The files (`/etc/default/useradd` for the last). There is no `pwquality.conf`: `libpam-pwquality` is not installed | cloud image |
| `facts/apt-config-dump.auto`, `.off` | `apt-config dump` with unattended-upgrades on (stock) and set to `"0"` in `20auto-upgrades`. **Trimmed** to the `APT::Periodic`, `Unattended-Upgrade` and two `APT::` lines | cloud image |
| `facts/ufw.conf.off`, `.on`, `facts/ufw-user.rules.on`, `facts/nft-list-ruleset.ufw-on` | ufw off (stock) and on with SSH allowed. The ruleset is **trimmed** to four chains of the IPv4 filter table, counters set to 0. With ufw off it is empty | cloud image |
| `evidence/apt/sources.list`, `evidence/apt/sources.list.d/ubuntu.sources` | The stock apt sources: the one-line file holds only comments, and the deb822 file enables `resolute`, `-updates`, `-backports` and `-security` with `main universe restricted multiverse`. B3 does not allow `-backports` and `multiverse` | container |
| `evidence/apt/sources.list.d/ubuntu.sources.cloud-image` | The same, as cloud-init writes it on a server | cloud image |
| `evidence/apt/sources.list.d/docker.list`, `pgdg.sources`, `evidence/apt/lists/` | Docker's repository in one-line form, PGDG's in deb822 form, and four entries of each one's index, **trimmed** to a few fields | cloud image |
| `evidence/needrestart/` | `needrestart.conf.stock` and `99needrestart.stock` are `ubuntu_auto`. With `conf.d/50-restart.conf.l` they are `l`; `needrestart.conf.a` with that drop-in is still `l`, and without it `a`; the stock file with `99needrestart.without-m-u` is upstream's `i`. No files at all is `absent` | cloud image |
| `evidence/pro/status.json.detached` | The Pro client's public status file. The collector redacted `contract_url` and `tech_support_level` by their names. Attached states are open | cloud image |
| `evidence/snaps/snap-list.none`, `.present`, `evidence/livepatch/systemctl-show.absent` | snapd with no snap (stock) and with three; no Livepatch client | cloud image |
