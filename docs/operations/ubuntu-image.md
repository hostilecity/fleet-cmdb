# The op-works image for Ubuntu 26.04 LTS

What op-works' hardened Ubuntu image must have so that a new VM reads "Matches the op-works baseline" in Fleet Security, and how to check an image. The image is built in op-works; this page only says what Fleet Security needs from it ([ADR 0036](../decisions/0036-ubuntu-2604-lts.md#9-the-op-works-baseline) section 9, [UB-HANDOFF](../backlog/specs/ub-handoff.md)).

**Whoever changes the op-works image opens the matching pull request here**, linked from the op-works one (owner, 2026-12-07). The baseline is [`server/config/baselines/ubuntu-26.04.yml`](../../server/config/baselines/ubuntu-26.04.yml). If only one side changes, every new VM shows a deviation.

## The baseline

"Reads" is the fact the agent reports ([how each is read](agent-config-facts.md#what-each-fact-is-read-from)). "Shows" is the code on the host page's **Baseline** panel, which is also the caveat in the operator API.

| # | op-works sets | Fleet Security reads | A host built otherwise shows |
|---|---|---|---|
| B1 | Ubuntu 26.04 LTS server, amd64, systemd. No release upgrades (`Prompt=never`) | Inventory: `os`, `architecture` | The installer refuses and changes nothing. A VM upgraded later: `distribution_not_in_profile` |
| B2 | The GA kernel through `linux-generic` (`linux-virtual` matches too). No package with `-hwe-` in its name | `kernel.metapackage`; the running kernel, from the inventory | `kernel_track_hwe`; `kernel_not_matched` when the server does not know the running kernel |
| B3 | In `/etc/apt/sources.list.d/ubuntu.sources`: suites `resolute`, `resolute-updates`, `resolute-security`; components `main`, `restricted`, `universe`. No backports, proposed, multiverse or PPA. Of vendor repositories, only [the two below](#package-sources) | `apt.sources`, `apt.vendor_packages` | `apt_sources_outside_baseline`, with each entry; `security_source_missing` without a `-security` suite that has `main`. `vendor_packages_untracked` for Docker's and PGDG's packages: a note, not a deviation |
| B4 | No Ubuntu Pro in the image. Optional later, [ESM only](#ubuntu-pro). No Livepatch | `pro.attached`, `pro.services`, `pro.contract_expires`, `livepatch.state` | `pro_services_incomplete`, naming the missing service; `pro_contract_expired`; `livepatch_active` |
| B5 | `unattended-upgrades` on for the security pocket, both apt timers enabled, `Automatic-Reboot "false"` | `auto_updates.enabled` | `auto_updates_off` |
| B6 | needrestart installed, with its packaged `needrestart.conf`. A file such as `/etc/needrestart/conf.d/50-restart.conf`, whose **name must end in `.conf`**, with exactly `$nrconf{restart} = 'l';` on a line of its own, not indented. No later file there sets it again | `needrestart.mode` | `needrestart_not_list`, with the mode: `ubuntu_auto` on a stock image or when the file's name does not end in `.conf`, `absent` without needrestart |
| B7 | snapd purged | `snaps.count` | `snaps_installed`, with the count |
| B8 | AppArmor on, as Ubuntu ships it. No profile for the agent | `service:apparmor.service` | No baseline code: the CIS-aligned AppArmor check fails |
| B9 | Phased updates as Ubuntu ships them | Nothing | Nothing. The update task holds a phased update back until Ubuntu has released it to every machine |
| B10 | The agent, only where [op-works' user opts in](#the-agent) | Enrollment | Nothing |

Four things the panel does **not** see, so op-works checks them itself:

- **B2:** that a kernel metapackage is installed at all. Without one the VM gets no new kernels, and nothing here says so.
- **B5:** which origins `unattended-upgrades` takes, and `Automatic-Reboot`. The fact only says that it runs daily.
- **B7:** snapd without a snap. The count is 0, so it matches.
- **B3:** a missing `resolute-updates`. Only a missing security source is a deviation.

**Anything not reported or not readable** shows `baseline_unknown`, never a match. So needrestart's line must be the plain assignment above, and no apt source may hold a password.

### Package sources

**Vendor repositories.** Only these two match, with exactly this suite and component:

| Vendor | Repository | Suite | Component |
|---|---|---|---|
| Docker | `https://download.docker.com/linux/ubuntu` | `resolute` | `stable` |
| PostgreSQL PGDG | `https://apt.postgresql.org/pub/repos/apt` | `resolute-pgdg` | `main` |

Anything else from them, such as Docker's `test`, shows `apt_sources_outside_baseline`.

**Their package index must be on the VM, uncompressed.** Where one of the two is switched on but its index was never fetched, or is kept compressed, `apt.vendor_packages` cannot be read and the host shows `baseline_unknown`. An image build often empties `/var/lib/apt/lists`. So do not set `Acquire::GzipIndexes`, and run `apt-get update` on the VM before the agent is installed.

**cloud-init must not rewrite the sources.** By default it writes a new sources list ([its documentation](https://docs.cloud-init.io/en/latest/reference/modules.html), "Apt Configure") at a VM's first boot. Its template for Ubuntu 26.04 (26.2-0ubuntu1~26.04.3) has `multiverse` and `resolute-backports`, so the VM would deviate although the image was right. Put this in the image, for example in `/etc/cloud/cloud.cfg.d/90-apt-sources.cfg`, and check the sources on a booted VM, not in the image:

```yaml
apt:
  preserve_sources_list: true
```

If the VM's user-data or vendor-data, or a later file in that folder, has an `apt:` block of its own, repeat `preserve_sources_list: true` there: it replaces this one.

**A mirror** is outside the baseline until the server knows it: name it in `FLEET_UBUNTU_APT_HOSTS` ([configuration.md](configuration.md#the-baseline)), for example `mirror.example.lan`. The same goes for a country mirror.

**Debian images too.** A Debian 13 VM is compared for its package sources only, with [`debian-13.yml`](../../server/config/baselines/debian-13.yml): `trixie`, `-updates`, `-security` and `-backports`, from Debian's own hosts, plus Docker (`linux/debian`, suite `trixie`, `stable`) and PGDG (suite `trixie-pgdg`, `main`). Its panel is called "Package sources".

## Ubuntu Pro

Optional. A VM without it matches the baseline. A VM with it must have **both `esm-infra` and `esm-apps`**, and nothing that needs a snap: Livepatch is one, and B7 removes snapd (owner, 2026-12-08).

- **When:** op-works attaches it when it sets up the VM, never in the image.
- **How:** only with an [attach config file](https://ubuntu.com/pro-client/docs/en/docs/howtoguides/how_to_attach_with_config_file/) that root alone can read (mode 0600), such as `/run/pro-attach.yaml`. It holds the token and the two services, which replace the default ones, so Livepatch stays off:

  ```yaml
  token: <from op-works' secret store>
  enable_services: [esm-infra, esm-apps]
  ```

  Run `pro attach --attach-config /run/pro-attach.yaml`, then delete the file, also when attaching failed. **Never put the token on a command line:** the process list and sudo's log would show it.
- **The token** stays in op-works' own secret store. It must not be in the image, a log, an issue, or anything of Fleet Security's. After attaching, no copy of it may stay on the VM or in its metadata: not in `/var/lib/cloud/`, guestinfo, an attach config file or shell history.
- **What Fleet Security sees:** three fields of the Pro client's public status file (`/var/lib/ubuntu-advantage/status.json`): attached, the enabled services, and the expiry date. The agent never opens the client's `private/` directory.
- **Keep `ubuntu-pro-client` installed.** Without it, a VM reads as not attached only if its status file is gone too. A file left behind keeps giving the last state it had.
- **Automatic updates:** if the image replaces Ubuntu's list of `unattended-upgrades` origins, attaching must add ESM's two security origins. Otherwise ESM fixes wait for the update task.

Which services are on is op-works' to set, and so is how many VMs use the subscription.

## The agent

The image holds no agent, no enrollment token and no credential.

- **Tools:** the install needs `curl` (main) and `minisign` (universe). Universe gets security fixes only through Ubuntu Pro, so a flaw in `minisign` shows as a Pro-only fix. Keep it, or remove it after the install: the agent's own updates do not need it.
- **Version:** 0.2.0 or later. Earlier installers refuse Ubuntu, and earlier agents do not report the baseline's facts.
- **Opting in** works as for Debian: op-works pre-registers the host through the operator API, gets a one-time token, and gives it to the installer on standard input ([install-agent.md](install-agent.md#install-unattended-pre-registration), [the operator API](../api/operator/README.md)).

## Egress

| From | To | For |
|---|---|---|
| The VM | The server's **private** agent hostname (`FLEET_AGENT_HOST`, for example `fleet-vm.example.lan`), 443 | The agent, and the download of its binary |
| op-works | The same private name, 443 | The operator API: pre-registering a host, reading its compliance |
| The VM | `raw.githubusercontent.com`, 443 | The release key and the certificate authority, during the install only |
| The VM | `archive.ubuntu.com` and `security.ubuntu.com`, or your mirror: 80, or 443 where the source says `https://` | Packages |
| The VM, where a role uses them | `download.docker.com`, `apt.postgresql.org`, 443 | Vendor packages |
| The VM | Its DNS (53) and time servers (123/udp, and 4460/tcp with NTS) | The private name is only in the LAN's DNS. Signature checks need the right time |
| A VM with Pro | `contracts.canonical.com` and `esm.ubuntu.com`, 443 | Attaching, and ESM packages |
| The Fleet Security server | `security-metadata.canonical.com`, 443 | Ubuntu's advisories and triage. **No VM needs this** |

Neither the agent nor op-works ever uses the dashboard's public name: the server answers both APIs on the private name only.

## Check a new image

1. Build one VM from the image, install the agent and approve it. The server must already have Ubuntu's advisory data, or the running kernel cannot be checked.
2. Wait for its first config and package reports, a few minutes. Until then `baseline_unknown` is normal.
3. Open the host's page. The **Baseline** panel must say **"Matches the op-works baseline (as of …)."** and, above it, "Ubuntu Pro: not attached."
4. Read `GET /api/operator/v1/hosts/:id/compliance` with a credential that has `compliance:read`. `distribution.in_fleet_profile` is `true`, and `caveats` of the `vulnerabilities` part has none of the codes above. `vendor_packages_untracked` is right only where the image installs Docker's or PGDG's packages.
5. Look at the **Configuration** tab for checks that are "not readable". A stock Ubuntu has no `UMASK` in `/etc/login.defs` and no `libpam-pwquality`. Set the first, and install **and configure** the second: the seven password checks need values, such as `minlen = 14` and `minclass = 4` in `/etc/security/pwquality.conf`. An image that uses nftables without ufw fails the two ufw checks: disable those rules ([cis-rules.md](cis-rules.md#ubuntu-2604-lts)).

**If op-works attaches Pro,** check one such VM as well:

- The panel starts "Ubuntu Pro: attached, esm-infra and esm-apps." and still says that it matches. Without a date in the status file it adds "Contract expiry is not checked yet."
- Search the VM's disk and its metadata for the attach token, printing only the names of files that hold it. There must be none.

No attached VM has been measured yet, so the ESM source names in the baseline file are not confirmed ([UB-SPIKE](ub-spike-results.md#what-is-still-open)). If a Pro VM shows an `esm.ubuntu.com` entry as outside the baseline, report it: the file is wrong, not the VM.
