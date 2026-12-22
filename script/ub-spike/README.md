# UB-SPIKE collector

`collect.sh` gathers what [UB-SPIKE](../../docs/backlog/specs/ub-spike.md) (#379) needs and the build environment cannot reach: Canonical's OSV and VEX archives, and the state of a stock Ubuntu 26.04 LTS server VM (owner decision 12 of [ADR 0036](../../docs/decisions/0036-ubuntu-2604-lts.md)). It writes one tarball, `ub-spike-<date>-<time>.tar.gz`, with `summary.md` at its top: the UB-S01 table filled in, the fixtures it found, and the UB-S03 confirmations.

## On Ubuntu's own cloud image, without a VM of yours

`.github/workflows/ub-spike-capture.yml` (Actions > Ubuntu capture > Run workflow) runs it for you: `vm-capture.sh` boots the cloud image `agent-vm.yml` pins on a GitHub-hosted runner, runs `collect.sh --with-test-packages` without the feeds, then `vm-steps.sh`, which does the by-hand steps below that need no secret (needrestart's modes, SSH by socket and by service, a real upgrade with a kernel and a reboot). **`vm-steps.sh` is for a throwaway VM only: it does not undo what it does.** The sanitised result is an artifact and is also printed to the job log as base64, with its SHA-256:

```sh
sed -n 's/^.*UBS64 //p' job.log | base64 -d > ub-spike-vm.tar.xz
```

Run `collect.sh` yourself, as below, for what a stock cloud image cannot show: a VM built by op-works.

## Before you run it

- A **fresh Ubuntu 26.04 LTS server VM** (amd64), installed as op-works or the server installer leaves it. A throwaway VM is best.
- OPNsense lets the VM reach `security-metadata.canonical.com` over HTTPS (decision 4).
- Up to date package lists, so the apt, kernel and phasing data are current. This is the one step that contacts the Ubuntu archive, and you run it yourself:

  ```sh
  sudo apt-get update
  ```

- Pro **detached**. The script never attaches it.

## Run it

From the machine with the repository's clone (the VM is `vm-01.example.lan` here; use its real name):

```sh
scp script/ub-spike/collect.sh vm-01.example.lan:
ssh vm-01.example.lan
tmux                                      # or screen: an SSH drop must not stop the run halfway
sudo sh collect.sh --keep-downloads       # the default run: reads only, changes nothing
# or, to add the optional test packages too (see below):
sudo sh collect.sh --keep-downloads --with-test-packages
```

It prints `done in …s: /home/<you>/ub-spike-<date>-<time>.tar.gz`. With `--keep-downloads` the two archives are moved beside it as `ub-spike-<date>-<time>-osv-all.tar.xz` and `-vex-all.tar.xz`. The OSV archive is needed for UB-S01's last row (the import timing on `main`'s importer), which is measured in the PR because the build environment cannot reach Canonical's host.

Look before you send it. Name the newest tarball (with two in the folder, `tar -xzf ub-spike-*.tar.gz` would read the second as a member name):

```sh
T=$(ls -t ub-spike-*.tar.gz | head -n 1); D=${T%.tar.gz}
tar -xzf "$T" && less "$D/summary.md"
# Nothing of this VM should be left outside feeds/ (Canonical's own data):
for v in "$(hostname)" "$(hostname -f)" $(hostname -I) $(hostname -d) "$USER" \
         $(cat /sys/class/net/*/address | grep -v '^00:00:00:00:00:00$') "$(cat /etc/machine-id)"; do
  [ -n "$v" ] && grep -rIlF -i -- "$v" "$D" | grep -v "^$D/feeds/" | sed "s|^|$v: |"
done
# (A hostname or user name that is a common word, such as "ubuntu", is left alone and matches everywhere.)
```

The script runs the same kind of check itself (`meta/leak-check.txt`) and refuses to pack if anything is left.

Then copy them back and attach them to the PR (drag the files into a comment, or send them to the main session):

```sh
scp vm-01.example.lan:'ub-spike-*' .
```

Options: `--outdir DIR` (where the tarball and kept archives go; default the current directory), `--keep-downloads` (keep the two archives, as above), `--osv-file FILE` and `--vex-file FILE` (use archives you already have; they are read where they are, and nothing is fetched), `--not-2604-ok` (run on another release, for testing only).

## How long and how much disk

- **Time:** about 5 to 15 minutes, most of it streaming the two archives (about 150 MB compressed; each is decompressed in memory, one entry at a time, never to disk). The optional step adds 2 to 5 minutes, more if it has to wait for apt-daily or unattended-upgrades to finish (it waits up to 30 minutes and never stops them).
- **Disk:** 700 MiB must be free in `/var/tmp`, and with `--keep-downloads` in the output folder too (the script checks both). It uses about 200 MB while it runs and deletes everything except the tarball (a few MB) and, with `--keep-downloads`, the two archives (about 150 MB). A download over 1500 MiB is refused. The optional step installs about 150 MB for a few minutes: about 40 MB of packages, and the `hello-world` snap with the `core` base snap it pulls in.
- **Memory:** small: the analyser peaked at 43 MiB on a 385 MB synthetic archive, since it holds one entry at a time.

## What it changes

**The default run changes nothing on the VM.** It writes only its work directory under `/var/tmp` (deleted at the end) and the tarball. It needs only what a stock server has: `sh`, `curl` or `wget`, `tar`, `xz`, `python3`, coreutils, dpkg and apt.

Its only network access is the two downloads, `https://security-metadata.canonical.com/osv/osv-all.tar.xz` and `.../vex/vex-all.tar.xz`, over HTTPS only (redirects too). Nothing is uploaded. If only `wget` is installed, a redirect is refused rather than followed, because `wget` cannot hold a redirect to HTTPS. The Pro and Livepatch clients are run only inside an empty network namespace (`unshare -n`), so they cannot call out; where that is impossible they are skipped. apt runs only as `--simulate` or `--assume-no`, which prints the plan and stops.

**`--with-test-packages`** (off by default) is the one step that changes the VM, and it undoes what it did. Before each install it waits for apt-daily and unattended-upgrades to finish, every apt call waits up to 10 minutes for the dpkg lock, and each install is simulated first and refused if it would upgrade, downgrade or remove an installed package.

| It adds | Why (spec item) | Network | Removed at the end by |
|---|---|---|---|
| Docker's apt repository in one-line form (`/etc/apt/sources.list.d/ub-spike-docker.list`, its key in `/etc/apt/keyrings/`), or PGDG's if Docker has no `resolute` suite, and one small package from it (`docker-compose-plugin` or `pgdg-keyring`). **Skipped** if the VM already has a Docker or PGDG source | A vendor repository, its trimmed index file, and an installed vendor package | `download.docker.com` or `apt.postgresql.org` and `www.postgresql.org` | Purging the packages, deleting the source, the key, and only the list files its update created |
| The release-pocket version of one package whose update is phasing (only new packages, at most 25), unless an installed package already has a phasing update | apt's "deferred due to phasing" block | the Ubuntu archive | Purging the packages |
| The `hello-world` snap, if snapd is installed, and any base snap it pulls in (`core`) | A non-empty snap list | the Snap Store | `snap remove --purge`, `hello-world` first, then each snap that was not there before |
| ufw enabled, after allowing sshd's ports (a rule that already existed is left alone and never deleted) | `nft list ruleset` and ufw's files with ufw on | none | `ufw disable` and deleting only the rules it added; ufw's empty chains stay loaded until the next reboot |

**What is purged.** Before each install, apt's own plan (the name and version of each new package) is written down. Installs run with `--no-remove`. The cleanup purges only those packages, only if they were not installed at the start, and only at the version apt planned. A planned package that had only its conffiles left at the start is removed, not purged, so those conffiles stay. The cleanup simulates first and refuses if apt would touch anything else, and logs any package the real run removed that the simulation did not show. Anything else that changed meanwhile (unattended-upgrades installing a new kernel, for example) is left alone and listed in the log. At the end it compares every package's name, version and dpkg status with the start.

The snap and ufw changes are recorded before each command runs, so an interrupted `snap install` or `ufw enable` is undone too. For snaps, the cleanup first waits for snapd to finish the change.

It also runs `apt-get update` first. **If the run is interrupted** (Ctrl-C, a dropped SSH session outside tmux, an error), the cleanup still runs, and prints a line for each phase and each wait. It first lets any dpkg still running finish, retrying only while dpkg reports its lock. Then it runs `dpkg --configure -a` (keeping local conffiles, with no prompt) if dpkg was interrupted, removes a package left half-installed, and undoes the rest. A dpkg failure that is not the lock is logged and not retried. Ctrl-C is ignored while the cleanup runs. There is no tarball then, so it writes `ub-spike-<date>-<time>-cleanup.log` (what it did) and `-planned.txt` (what it would have purged) beside where the tarball would be, and prints the log. After a normal run the same log is `test-packages/cleanup.log` in the tarball.

## What it never does

- attach Ubuntu Pro, or open or list `/var/lib/ubuntu-advantage/private/` (it records only that directory's mode);
- copy `/etc/shadow`, `/etc/sudoers` contents, a private key, `/etc/machine-id`, snapd's `state.json` or apt's `auth.conf`;
- run a real `apt-get upgrade`, or upgrade or downgrade an installed package.

## Sanitising

Before packing, it replaces in everything it captured from the VM (not in Canonical's public data):

- the VM's hostname with `vm-01.example.lan` (or `vm-01`), other local hostnames with `host-N.example.lan`, and the DNS search domain with `example.lan`. The domain is replaced only as whole DNS labels, so a search domain `internal` never touches `internal-sftp`;
- the VM's addresses, gateway and DNS servers with `192.0.2.x` (IPv6: `2001:db8::x`; an IPv6 mirror's list file `[addr]:port_…` included), and any other address in network files (sshd, ufw, nft, apt) with `192.0.2.250`. Addresses that identify nothing are never replaced: loopback, unspecified, multicast, link-local (ufw's `fe80::/10` stays), short-prefix network literals and the documentation ranges;
- MAC addresses, including inside an EUI-64 IPv6 address (only the interface identifier: `fe80::5054:ff:fe12:3456` keeps `fe80::`), user names with a UID from 1000 (`user1`, …, with their GECOS names blanked), credentials in URLs (an apt proxy's `user:password@`, up to the last `@`, so a password with `/` or `@` goes too), the machine-id, and the SSH host public keys;
- secrets in Pro's `status.json` (tokens, contract and account fields).

It discovers these from `/etc/hostname`, `/etc/hosts`, resolv.conf, `ip` (IPv4 and IPv6, compressed forms included), DHCP leases, netplan, apt's sources and configuration, the Pro client's `uaclient.conf` and `/etc/environment` (proxies), `/etc/passwd`, the SSH host keys and the machine-id. A name or address ends wherever no letter or digit follows, so apt's list file names (`mirror.lan_ubuntu_dists_…`, `192.0.2.10_ubuntu_…`) are covered; in tables, only version columns keep their dotted numbers.

Last of all, after `summary.md` is written, a leak check searches every file for every original value as plain text (any spelling of an IPv6 address too) and refuses to pack if one is left, keeping the unpacked output in `/var/tmp` for you to inspect. Matches inside Canonical's feed data or a version column are listed but allowed: they cannot come from the VM. `meta/sanitise-report.txt` and `meta/leak-check.txt` give counts and file names, never the values. `test_collect.py` tests this (`python3 -I script/ub-spike/test_collect.py`).

## What it cannot gather (do these by hand)

- **The kernel metapackage op-works' Packer build installs** (`linux-generic` or `linux-virtual`, for B2): it is in op-works' Packer template, not on this VM. If the VM was built by op-works, `confirm/kernel-companions.txt` lists the metapackages it has.
- **Whether a kernel, libc or dbus upgrade writes `/var/run/reboot-required`** (`vm-steps.sh` does this on a throwaway VM) (ADR 0036 decided-here 7): the script records the flag's current state and which maintainer scripts and kernel hooks write it, but does not upgrade. To check: on the VM, `sudo apt-get full-upgrade`, then `ls -l /run/reboot-required*` and `cat /run/reboot-required.pkgs`, and note which packages are named.
- **A real `apt-get upgrade`'s full output** with a phased package: the script captures the plan (`--assume-no`) and the simulation, which hold the phasing block. A real run's tail (dpkg's progress) needs a real upgrade: `sudo apt-get -q -y upgrade` after `--with-test-packages`, if wanted.
- **Pro's status file with Pro attached**: needs a test machine and a test token, which this script never uses: no token belongs in a script, an image or Fleet Security (ADR 0036, Amendment 1 and U4). Since Amendment 1 three captures are needed: both `esm-infra` and `esm-apps` enabled, only one of them, and no ESM service.
- **The import of the real OSV archive on `main`'s importer** (UB-S01's last row): done in the PR, from the archive you copy back with `--keep-downloads`. The build environment cannot download it.
- **The other needrestart fixtures** (`l` in `conf.d`, `a` overridden by `l`, the hook without `-m u`, needrestart absent): made in the PR from the stock files the script copies.
- The **LICENSE** text, if it is not inside the archives: `summary.md` says so; then fetch `https://security-metadata.canonical.com/osv/` and `.../vex/` in a browser and copy the licence beside the tarball.

## Tested

In the build environment, in a Docker container made from an Ubuntu 26.04 (`resolute`) root file system built with `debootstrap` (no VM, no systemd, no Canonical download), with small synthetic OSV and VEX archives. `shellcheck -s sh` is clean and `test_collect.py` passes.

- **Default run.** It was seeded with a hostname, `/etc/hosts` IPv4 and IPv6 entries, a DNS domain, a UID 1000 user with a GECOS name, apt proxies (one with a password, one IPv6), proxies in `/etc/environment` and `uaclient.conf`, a machine-id, an sshd `ListenAddress`, and apt list files named after a local mirror and an IP. None of them survived. It was also given an OSV record with a path-traversal `id` and a VEX member named `../../escape.json`; both were written inside the output folder.
- **`--with-test-packages`.** The installed packages and versions were identical before and after, both after a normal run and after the run was killed while dpkg was unpacking: the cleanup ran `dpkg --configure -a`, removed the half-installed package and purged the rest. Packages that another apt process installed while the step ran were left installed and listed.
- **ufw** was tested in a container with its own network namespace: after a normal run, and after an interrupt right after `ufw enable`, ufw was inactive and its rules matched the start (a rule that existed before was kept). A planned package with only its conffiles left at the start went back to that state.
- **On a VM (2026-12-22).** The capture workflow ran the whole of it on Ubuntu's cloud image, the Docker repository, the snaps and ufw included, and the packages were the same before and after. No update was being phased that day, so the phasing branch found nothing to install.
- The kill test used SIGTERM to the whole process group, because a background job in a non-interactive shell ignores SIGINT; the trap handles INT, TERM and HUP the same way.
