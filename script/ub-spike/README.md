# UB-SPIKE collector

`collect.sh` gathers what [UB-SPIKE](../../docs/backlog/specs/ub-spike.md) (#379) needs and the build environment cannot reach: Canonical's OSV and VEX archives, and the state of a stock Ubuntu 26.04 LTS server VM (owner decision 12 of [ADR 0036](../../docs/decisions/0036-ubuntu-2604-lts.md)). It writes one tarball, `ub-spike-<date>-<time>.tar.gz`, with `summary.md` at its top: the UB-S01 table filled in, the fixtures it found, and the UB-S03 confirmations.

## Before you run it

- A **fresh Ubuntu 26.04 LTS server VM** (amd64), installed as op-works or the server installer leaves it. A throwaway VM is best.
- OPNsense lets the VM reach `security-metadata.canonical.com` over HTTPS (decision 4).
- Up to date package lists, so the apt, kernel and phasing data are current. This is the one step that contacts the Ubuntu archive, and you run it yourself:

  ```sh
  sudo apt-get update
  ```

- Pro **detached**. The script never attaches it.

## Run it

From the machine with the fleet-cmdb clone (the VM is `vm-01.example.lan` here; use its real name):

```sh
scp script/ub-spike/collect.sh vm-01.example.lan:
ssh vm-01.example.lan
sudo sh collect.sh                        # the default run: reads only, changes nothing
# or, to add the optional test packages too (see below):
sudo sh collect.sh --with-test-packages
```

It prints `done in …s: /home/<you>/ub-spike-<date>-<time>.tar.gz`. Look before you send it:

```sh
tar -xzf ub-spike-*.tar.gz && less ub-spike-*/summary.md
grep -rIl -i -e "$(hostname)" -e "$USER" ub-spike-*/ || echo "no hostname or user name left"
# (a hostname or user name that is a common word, such as "ubuntu", is left alone and matches everywhere)
```

Then copy it back and upload it to the PR (drag the file into a comment on the PR, or send it to the main session):

```sh
scp vm-01.example.lan:'ub-spike-*.tar.gz' .
```

Options: `--outdir DIR` (where the tarball goes; default the current directory), `--keep-downloads` (keep the two archives in `/var/tmp/ub-spike.*/downloads` for the import measurement), `--osv-file FILE` and `--vex-file FILE` (use archives you already downloaded; nothing is fetched then), `--not-2604-ok` (run on another release, for testing only).

## How long and how much disk

- **Time:** about 5 to 15 minutes, most of it streaming the two archives (about 150 MB compressed; each is decompressed in memory, one entry at a time, never to disk). The optional step adds 2 to 5 minutes.
- **Disk:** 700 MiB must be free in `/var/tmp` (the script checks); it uses about 200 MB while it runs and deletes everything except the tarball, which is a few MB. The optional step installs about 50 MB of packages for a minute.
- **Memory:** small: the analyser peaked at 43 MiB on a 385 MB synthetic archive, since it holds one entry at a time.

## What it changes

**The default run changes nothing on the VM.** It writes only its work directory under `/var/tmp` (deleted at the end) and the tarball. It needs only what a stock server has: `sh`, `curl` or `wget`, `tar`, `xz`, `python3`, coreutils, dpkg and apt.

Its only network access is the two downloads, `https://security-metadata.canonical.com/osv/osv-all.tar.xz` and `.../vex/vex-all.tar.xz`. Nothing is uploaded. The Pro and Livepatch clients are run only inside an empty network namespace (`unshare -n`), so they cannot call out; where that is impossible they are skipped. apt runs only as `--simulate` or `--assume-no`, which prints the plan and stops.

**`--with-test-packages`** (off by default) is the one step that changes the VM, and it undoes what it did:

| It adds | Why (spec item) | Network | Removed at the end by |
|---|---|---|---|
| Docker's apt repository in one-line form (`/etc/apt/sources.list.d/ub-spike-docker.list`, its key in `/etc/apt/keyrings/`), or PGDG's if Docker has no `resolute` suite, and one small package from it (`docker-compose-plugin` or `pgdg-keyring`) | A vendor repository, its trimmed index file, and an installed vendor package | `download.docker.com` or `apt.postgresql.org` and `www.postgresql.org` | Purging every package the step installed, deleting the source, key and lists |
| The release-pocket version of one package whose update is phasing (only new packages, at most 25, none of the installed ones changed), unless an installed package already has a phasing update | apt's "deferred due to phasing" block | the Ubuntu archive | Purging them (the script checks the installed set matches the one before) |
| The `hello-world` snap, if snapd is installed | A non-empty snap list | the Snap Store | `snap remove --purge` |
| ufw enabled, after allowing sshd's ports | `nft list ruleset` and ufw's files with ufw on | none | `ufw disable` and deleting the rules; ufw's empty chains stay loaded until the next reboot |

It also runs `apt-get update` first. If the script is interrupted, the cleanup still runs (it is a trap on exit); `test-packages/cleanup.log` in the tarball says what it did.

## What it never does

- attach Ubuntu Pro, or open or list `/var/lib/ubuntu-advantage/private/` (it records only that directory's mode);
- copy `/etc/shadow`, `/etc/sudoers` contents, a private key, `/etc/machine-id`, snapd's `state.json` or apt's `auth.conf`;
- run a real `apt-get upgrade`, or upgrade or downgrade an installed package.

## Sanitising

Before packing, it replaces in everything it captured from the VM (not in Canonical's public data):

- the VM's hostname with `vm-01.example.lan` (or `vm-01`), other local hostnames with `host-N.example.lan`, and the DNS search domain with `example.lan`;
- the VM's addresses, gateway and DNS servers with `192.0.2.x` (IPv6: `2001:db8::x`), and any other address in network files (sshd, ufw, nft, apt) with `192.0.2.250`;
- MAC addresses, user names with a UID from 1000 (`user1`, …, with their GECOS names blanked), credentials in URLs (an apt proxy's `user:password@`), the machine-id, and the SSH host public keys;
- secrets in Pro's `status.json` (tokens, contract and account fields).

It then searches the output for every original value and refuses to pack if one is left, keeping the unpacked output in `/var/tmp` for you to inspect. `meta/sanitise-report.txt` gives the counts, never the values.

## What it cannot gather (do these by hand)

- **The kernel metapackage op-works' Packer build installs** (`linux-generic` or `linux-virtual`, for B2): it is in op-works' Packer template, not on this VM. If the VM was built by op-works, `confirm/kernel-companions.txt` lists the metapackages it has.
- **Whether a kernel, libc or dbus upgrade writes `/var/run/reboot-required`** (ADR 0036 decided-here 7): the script records the flag's current state and which maintainer scripts and kernel hooks write it, but does not upgrade. To check: on the VM, `sudo apt-get full-upgrade`, then `ls -l /run/reboot-required*` and `cat /run/reboot-required.pkgs`, and note which packages are named.
- **A real `apt-get upgrade`'s full output** with a phased package: the script captures the plan (`--assume-no`) and the simulation, which hold the phasing block. A real run's tail (dpkg's progress) needs a real upgrade: `sudo apt-get -q -y upgrade` after `--with-test-packages`, if wanted.
- **Pro's status file with Pro attached**: needs a test machine and a token, which this spike never uses (ADR 0036 decision 1).
- **The import of the real OSV archive on `main`'s importer** (UB-S01's last row): done in the PR, from the archive kept with `--keep-downloads` or downloaded again.
- **The other needrestart fixtures** (`l` in `conf.d`, `a` overridden by `l`, the hook without `-m u`, needrestart absent): made in the PR from the stock files the script copies.
- The **LICENSE** text, if it is not inside the archives: `summary.md` says so; then fetch `https://security-metadata.canonical.com/osv/` and `.../vex/` in a browser and copy the licence beside the tarball.

## Tested

In the build environment, in a Docker container made from an Ubuntu 26.04 (`resolute`) root file system built with `debootstrap` (no VM, no systemd, no Canonical download), with small synthetic OSV and VEX archives, `shellcheck -s sh` clean. The default run and `--with-test-packages` both ran; the cleanup restored the installed package set; no seeded hostname, address, user name, proxy password or machine-id survived. apt does not apply phasing in a container, so the phasing block was not seen there.
