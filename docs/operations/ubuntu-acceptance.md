# Runbook: turn on Ubuntu 26.04 LTS and check it

For the owner. Everything to do by hand to configure Ubuntu support and to gather the evidence for acceptance ([#393](https://github.com/hostilecity/fleet-security/issues/393), [UB-ACCEPT](../backlog/specs/ub-accept.md)). Do the steps in order. Each says what you should see, and what to do if you don't. The [table at the end](#which-step-shows-what) maps AC-4.1 to AC-4.6 to steps. Only you accept.

**What you can do today:** steps 1 to 6. Steps 7 to 17 need a VM from op-works' Ubuntu image, which is not built yet. Step 14 also needs agent 0.2.1, which is not released yet; it says what you can try before.

| Name here | Yours |
|---|---|
| `fleet.example.lan` | The dashboard |
| `fleet-vm.example.lan`, `192.0.2.10` | The server VM: the agent hostname and its address |
| `ub-a.example.lan` | Ubuntu VM A, from the op-works image. You keep it as built |
| `ub-b.example.lan` | Ubuntu VM B, from the same image. You break it on purpose, then delete it |
| `ub-c.example.lan` | Ubuntu VM C, from the same image, for Ubuntu Pro. Delete it afterwards |
| `ub-2610.example.lan` | A VM from Ubuntu's own 26.10 server image. Delete it afterwards |
| `deb-x.example.lan` | A Debian 13 VM you can throw away, enrolled |

"On the server" means a shell on the server VM as the deploy user. "Code" means the 6 digits from your authenticator app.

**Asking for a report:** a host sends its reports every 6 hours. To get one now, open the host and choose **Request fresh config report** on its **Configuration** tab, or **Request fresh package report** on its **Packages** tab. It arrives in about a minute. Each can be asked for once every 5 minutes.

**Evidence:** make one folder per criterion, and save the pages and outputs the steps name. Before you share any of it, take out real hostnames and addresses.

## The server

### 1. Note where you start

1. On the server: `docker exec fleet-cmdb curl -s http://localhost:3000/health`
2. In the dashboard, save the **Risk**, **Compliance** and **Data sources** pages, and the **Configuration** and **Vulnerabilities** tabs of one Debian host. Step 18 compares with them.
3. Check that **Settings > Your second factor** is set up.

**You should see** `"status":"ok"`, and on the **Agents** page release 0.2.0.
**If not:** [health-and-jobs.md](health-and-jobs.md#get-health) says what each check means. `failed_jobs` can be the Ubuntu download itself: its address is set by default, so it has been failing every 6 hours if the firewall blocks it. Step 3 fixes that, and the check clears 24 hours after the last failure.

### 2. Give the background jobs a container of their own

Do this **before** the firewall rule. The Ubuntu import is the largest job there is. Inside the app container, an import that runs out of memory takes the dashboard down with it.

1. In GitHub: **Settings > Environments > production > Environment variables**. Add `FLEET_JOBS_CONTAINER` with the value `true`.
2. **Actions > Deploy > Run workflow**, on `main`. Wait until it is green.
3. On the server, set the memory limit and read it back:

   ```sh
   docker update --memory 1536m --memory-swap 1536m fleet-cmdb-jobs
   docker inspect -f '{{.HostConfig.Memory}}' fleet-cmdb-jobs
   ```

**You should see** `1610612736`, and both `fleet-cmdb` and `fleet-cmdb-jobs` in `docker ps`.
**If not:** when the deploy says the workers did not start, read `docker logs fleet-cmdb-jobs`. To go back, set the variable to `false` and run Deploy again.

**The limit is lost at every deploy,** because the container is made anew, and every merge to `main` deploys. No setting keeps it today. Run step 2.3 again after every deploy.

### 3. Let the server reach Canonical

The server needs HTTPS to one new host, `security-metadata.canonical.com`. No VM needs it.

1. In OPNsense, **Firewall > Aliases**: add an alias of type **Host(s)**, for example `fleet_ubuntu_feeds`, with the content `security-metadata.canonical.com`. Save and apply.
2. Allow the server VM (`192.0.2.10`) to reach that alias on TCP 443, above any rule that blocks it. **If op-works manages your firewall rules,** add this as outbound access of the server's VM in op-works. Otherwise add it under **Firewall > Rules**, on the server VM's interface, and apply.
3. On the server:

   ```sh
   docker exec fleet-cmdb-jobs curl -sSI --max-time 20 https://security-metadata.canonical.com/osv/osv-all.tar.xz | head -n 1
   ```

**You should see** a line with `200`.
**If not:** `Could not resolve host` is DNS. A timeout is the firewall: look for the server's address in OPNsense's live log. If the server may already reach the whole web, you need no rule.

### 4. First import of Ubuntu's advisories

There is nothing to turn on: both Ubuntu addresses are set by default.

1. On the server: `docker exec fleet-cmdb bin/rails advisories:status`. The line "Ubuntu feed" must say `from security-metadata.canonical.com/…`. If it says "turned off", take `FLEET_UBUNTU_ADVISORY_FEED_URL` and `FLEET_UBUNTU_TRIAGE_URL` out of the variable `FLEET_EXTRA_SETTINGS` and deploy.
2. In the dashboard: **Data sources**, the panel **Ubuntu advisories (Canonical OSV)**, **Refresh now**, and confirm. It takes several minutes.

**You should see,** on **Data sources**:

- under **Freshness**, `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS`, both **Fresh**;
- on the panel, "Last full import" with more than 20,000 advisories, 0 malformed and 0 oversized;
- no red notice that records "could not be read".

**Ubuntu's triage stays empty for now.** It downloads nothing until an Ubuntu host has reported. Step 9 fetches it.

**If not:** **Recent imports** gives the reason. For a job that stopped without one, run `docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' fleet-cmdb-jobs` and read `docker logs fleet-cmdb-jobs`.

### 5. Import the CIS-aligned rules

On the server:

```sh
docker exec fleet-cmdb bin/rails rules:import FILE=config/rules/debian-13.yml
docker exec fleet-cmdb bin/rails rules:import FILE=config/rules/ubuntu-26.04.yml
```

**You should see** for the Ubuntu file `Created: 73` the first time, or `Unchanged: 73` if it was imported before. The Debian file has 71 rules: some may be "Versioned", because their check changed since your last import.
**If not:** the command names the problem, and nothing was imported.

Then check that one file never turns off the other's rules. Copy `server/config/rules/ubuntu-26.04.yml` from the repository to your computer. Choose **Rules > Import rules file**, pick that file, tick **Disable rules this file does not list**, and **Check file and preview**.

**You should see** "Outside the platforms this file covers, left enabled:" and the Debian rules. Save the page, then choose **Cancel**. Nothing was changed.

### 6. Make a credential for the operator API

1. **Settings > Service credentials > New service credential**. Name it `Ubuntu acceptance`, tick only `compliance:read` and `hosts:read`, choose 90 days, and enter a code. Copy the secret.
2. On your computer, get the certificate authority and read one Debian host. The number in the host page's address is its id:

   ```sh
   curl -fsSLo fleet-server-ca.pem https://raw.githubusercontent.com/hostilecity/fleet-security/refs/tags/agent-v0.2.0/agent/trust/cloudflare-origin-ecc.pem
   read -rs SECRET
   ```

   Paste the secret and press Enter; it is not shown. Then, in the same shell:

   ```sh
   compliance() {
     printf 'Authorization: Bearer %s\n' "$SECRET" | curl -sS --cacert fleet-server-ca.pem -H @- "https://fleet-vm.example.lan/api/operator/v1/hosts/$1/compliance" |
       python3 -c 'import json, sys; d = json.load(sys.stdin); print(json.dumps({"distribution": d["distribution"], "cis": d["cis"]["caveats"], "vulnerabilities": d["vulnerabilities"]["caveats"]}, indent=1))'
   }
   compliance 1
   ```

**You should see** `debian`, `13`, `"in_fleet_profile": true`, and the lists of caveats.
**If not:** for a certificate error, use `cloudflare-origin-rsa.pem`. A `KeyError` means that the server answered with an error, such as a wrong secret or id.

## A VM as built

### 7. Build VMs A and B from the op-works image

In op-works, create two VMs from its Ubuntu 26.04 image, **without** its fleet agent service: AC-4.1 is about the install command and your approval. On each:

```sh
. /etc/os-release; echo "$ID $VERSION_ID"; uname -m; timedatectl show -p NTPSynchronized
```

**You should see** `ubuntu 26.04`, `x86_64` and `NTPSynchronized=yes`.
**If the image is not there yet,** stop here. A VM from Ubuntu's own cloud image is good for a rehearsal: it enrolls, but it always shows deviations, so it is no evidence for acceptance.

### 8. Install and approve the agent

Do this on both VMs. Follow **Agents > Install an agent**, checking what you paste against [install-agent.md](install-agent.md#install-one-vm-approved-in-the-dashboard). Then open the printed link, compare the code, and choose **Approve**. If the page says that the machine ID matches another host, choose **A new host** and read [VMs cloned from one template](troubleshooting.md#vms-cloned-from-one-template).

**You should see** "Done. fleet-agent is installed, enrolled, and running." and the host **Online** within a minute. Save the terminal output and the host page.
**If not:** the installer says what failed and what to do next.

### 9. Fetch Ubuntu's triage

Now that an Ubuntu host has reported:

1. **Data sources**, the Ubuntu panel, **Refresh now**. The advisories may say "Not modified". The triage is fetched right after them.
2. When **Ubuntu Security (VEX)** shows `resolute` as **Fresh**, sort the findings into their buckets now rather than at the daily run (15:37 UTC). On the server:

   ```sh
   docker exec fleet-cmdb bin/rails vulnerabilities:triage
   ```

**You should see** `resolute` with entries by status and your two hosts, and later the re-triage line on **Data sources** finish.
**If it is held back,** the panel says why, and [health-and-jobs.md](health-and-jobs.md#ubuntu-triage) what to do.

### 10. Look at every page for VM A

If its **Baseline** panel still says "Not known", ask for a config and a package report and wait a few minutes.

| Page | You should see |
|---|---|
| Fleet | "Ubuntu 26.04 LTS" under Distribution, with no "Deviates from the baseline" under it. The **Distribution** filter lists either distribution alone |
| Host, Overview | Distribution "Ubuntu 26.04 LTS in the fleet profile". **Baseline**: "Ubuntu Pro: not attached." and "Matches the op-works baseline (as of …)." |
| Configuration | Checks that pass and checks that fail, and "71 rules for other systems are not counted or listed here" (more if you added Debian rules). With nftables and no ufw, the two ufw checks fail. "Not readable" only where the setting is absent, such as `UMASK` or `pwquality` |
| Packages | A count that equals `dpkg-query --show --showformat='${db:Status-Abbrev}\n' \| grep -c '^.i'` on the VM |
| Vulnerabilities | Findings in four buckets, with Ubuntu's own status beside them. No "Not evaluated", and no notice about the kernel |
| Compliance | Both distributions counted. The **Distribution** filter works |
| Risk | **By distribution** has a row for each, with its own data date. This page has no filter |
| Data sources | Each Ubuntu source with your Ubuntu hosts beside it |

Then run `compliance ID` for VM A (step 6). **You should see** `ubuntu`, `26.04`, `true`, and no `host` caveat from the baseline ([the list](../api/operator/README.md#compliance-get-hostsidcompliance)).

Also open a Debian host's **Configuration** tab: "73 rules for other systems", and the same results as in step 1.

**If the panel shows a deviation,** it names what differs. Fix the image, not the VM: that is op-works' work (#404). A mirror goes into `FLEET_UBUNTU_APT_HOSTS` ([configuration.md](configuration.md#the-baseline)).

### 11. A finding opens, and an upgrade closes it

On VM A, go back to an older `tar` with a known flaw, and add a package whose fixes are only in Ubuntu Pro:

```sh
sudo apt-get update
sudo apt-get install -y --allow-downgrades tar="$(apt-cache madison tar | awk '/ resolute\/main/ {print $3; exit}')"
sudo apt-get install -y imagemagick
```

1. Ask for a package report. **You should see,** on **Vulnerabilities**, `tar` under **Fix available** with `USN-8477-1` among its findings. You should also see the line "Pro-only fix: N", whose findings are in **Needs attention** and never in Fix available. Save the page.
2. Allow the update task on this VM. Add this to `/etc/fleet-agent/config.toml`, then run `sudo fleet-agent check-config && sudo systemctl restart fleet-agent`:

   ```toml
   [tasks]
   enabled = ["refresh_reports", "apply_package_updates"]
   ```

3. A minute later: **Tasks > New task**, **Apply package updates**, pick VM A, confirm with a code.

**You should see** the task **Succeeded**, and a few minutes later the `tar` findings under **Resolved**. Save both.
**If `tar` was already upgraded,** the VM's own daily update got there first: start again. **If a task type is not offered,** the host's **Tasks** tab says what the VM allows. For anything else, see [Package updates succeed, but vulnerabilities stay open](troubleshooting.md#package-updates-succeed-but-vulnerabilities-stay-open).

When you have saved the pages, remove the test package: `sudo apt-get purge -y --autoremove imagemagick`.

## A VM that deviates

### 12. Break VM B on purpose

To try one deviation alone, run the first block only.

```sh
# needrestart back in Ubuntu's default mode
sudo grep -rlF 'nrconf{restart}' /etc/needrestart/conf.d | xargs -r sudo rm
```

```sh
# automatic updates off
sudo systemctl disable --now apt-daily-upgrade.timer
# the proposed suite on
echo 'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] http://archive.ubuntu.com/ubuntu resolute-proposed main' | sudo tee /etc/apt/sources.list.d/proposed.list
# snaps: first take out the rule that keeps snapd away
sudo grep -rl snapd /etc/apt/preferences.d | xargs -r sudo rm
sudo apt-get update && sudo apt-get install -y snapd && sudo snap install hello-world
```

Ask for a config report. **You should see** on VM B's **Baseline** panel:

| Text | Code |
|---|---|
| "needrestart is not in list mode (effective mode: ubuntu_auto)." | `needrestart_not_list` |
| "Automatic security updates are off." | `auto_updates_off` |
| "Package sources outside the baseline (1 entry)." with `archive.ubuntu.com resolute-proposed main` | `apt_sources_outside_baseline` |
| "3 snaps installed." (`hello-world` brings two more) | `snaps_installed` |

The fleet list says "Deviates from the baseline" under its distribution, and the filter **Baseline > Deviates or not known** lists it. `compliance ID` for VM B lists the four codes. Save all three.

**If a snap cannot be installed,** the VM cannot reach Canonical's snap store. Allow it for this VM, or leave the snap out and note it.

### 13. Package updates, and the reboot notice

VM B is now in needrestart's default mode, which is what AC-4.5 asks for. Real updates seldom need a reboot on the day you test, so this uses small test packages, the ones the VM tests use. On VM B, as root (`sudo -i`):

```sh
cd /root && curl -fsSLO https://raw.githubusercontent.com/hostilecity/fleet-security/refs/tags/agent-v0.2.0/agent/scripts/vm-test-packages.sh
p() { bash /root/vm-test-packages.sh "$@"; }
p build fvt-demo 1.0; p build fvt-demo 1.1 'touch /run/reboot-required'
p build fvt-lib 1.0;  p build fvt-lib 1.1;  p build fvt-loadlib 1.0
p build fvt-held 1.0; p build fvt-held 1.1
p build fvt-phased 1.0; p build fvt-phased 1.1
echo 'Phased-Update-Percentage: 0' > /srv/fvt/debs/fvt-phased_1.1_all.deb.index
dpkg -i /srv/fvt/debs/*_1.0_all.deb && apt-mark hold fvt-held
p publish fvt-demo_1.1_all.deb fvt-lib_1.1_all.deb fvt-held_1.1_all.deb fvt-phased_1.1_all.deb
echo 'deb [trusted=yes] file:/srv/fvt/repo ./' > /etc/apt/sources.list.d/fvt.list
printf '%s\n' '[Service]' 'ExecStart=/usr/libexec/fvt-loadlib /usr/lib/fvt/libfvt-lib.so.1' > /etc/systemd/system/fvt-loadlib.service
systemctl daemon-reload && systemctl start fvt-loadlib
systemctl show -p MainPID fvt-loadlib; cat /proc/sys/kernel/random/boot_id
```

Allow the update task on VM B as in step 11.2, then run **Apply package updates** on it.

**You should see** on the task's page:

- **Succeeded**, with "Reboot required. The task never reboots; reboot … when it suits you.";
- "Services using old libraries" with `fvt-loadlib.service`;
- "Held back" with `fvt-held` and `fvt-phased (phased)`.

On the VM, run the block's last line again: the PID and the boot id are the same as before. On the host's **Vulnerabilities** tab, **Work remaining** lists a reboot, and the **Tasks** tab says that a reboot is required.

Then run `reboot`. Once the VM is back and has sent a package report, the reboot is gone from **Work remaining**, unless a new kernel asks for one too.

**If the task fails at `apt-get update`,** one of the VM's package sources does not answer: run `apt-get update` on the VM and fix what it names. Save the task page and the two outputs.

### 14. An agent update, and a forced rollback

**Before 0.2.1 exists,** an Ubuntu VM can't be updated: earlier installers refuse Ubuntu, so 0.2.0 is the first version it can have. What you can test today is the same procedure on Debian. That rehearses the server and the commands below, but it is no evidence for AC-4.5, which asks for Ubuntu:

1. On a fresh `deb-x`, install the older release from the install page with `?version=0.1.1` at the end of its address. If the page is not found, import 0.1.1 on the **Agents** page first. The commands below also need `nft`: `sudo apt-get install -y nftables`.
2. Do both parts below on `deb-x` instead of VM B, with 0.2.0 instead of 0.2.1: first the rollback to 0.1.1, then the update.

The VM tests also run updates and rollbacks on Ubuntu for every change to the agent (scenarios 301 to 308).

**When 0.2.1 is released,** do both parts on VM B, **before** you roll 0.2.1 out to the other VMs. Import it on the **Agents** page first ([upgrades.md](upgrades.md#rename-the-github-repository), item 8).

**The rollback first.** On VM B as root, start this. It waits, then cuts the VM off from the server for 7 minutes at the moment the new version is put in place:

```sh
grep -m1 'switched `current`' <(journalctl -fu fleet-agent-update -n0) &&
  nft -f - <<< 'table inet fvt_block { chain out { type filter hook output priority 0; tcp dport 443 drop; }; }' &&
  sleep 420; nft delete table inet fvt_block
```

On the **Agents** page, start a rollout of 0.2.1 with **only VM B** as the canary.

**You should see,** after 5 minutes, the VM go back to 0.2.0 (`fleet-agent --version`). Once the block ends, the rollout is **halted** and VM B shows **Rolled back**, with "no acknowledged heartbeat from the new version within 300 seconds of the switch". No other VM was offered the release. Choose **Cancel rollout**.

**Then the update.** Start the same rollout again with VM B alone, without the block. **You should see** "Confirmed on 0.2.1". Go on from there as [upgrades.md](upgrades.md#rename-the-github-repository) says for the other VMs.

**Two fixes are to be part of 0.2.1,** and neither is built yet: a libc6 upgrade made before the agent's first run in a boot ([#502](https://github.com/hostilecity/fleet-security/issues/502)), and an sshd that another unit starts ([#506](https://github.com/hostilecity/fleet-security/issues/506)). Once 0.2.1 is on VM B, check what the release says about them. Until then, don't expect either to be reported.

**If VM B confirms in the first run,** the block came too late, and there is no newer release to try with. Note it: the VM tests force the same rollback on Ubuntu (scenarios 301 to 306).

### 15. Releases outside the profile

**A clean 26.10 VM.** On `ub-2610`, follow the install page to its last step, the installer. **You should see** it refuse, naming Ubuntu 26.10 and saying "fleet-agent supports Debian 13 and Ubuntu 26.04 LTS on x86_64". Then:

```sh
ls -d /etc/fleet-agent /usr/lib/fleet-agent /var/lib/fleet-agent; systemctl status fleet-agent
```

None of them exists. Save both outputs.

**VM B, upgraded in place.** This is the last use of VM B, and it takes a while. If op-works removed the upgrade tool, install `ubuntu-release-upgrader-core` first.

```sh
sudo sed -i 's/^Prompt=.*/Prompt=normal/' /etc/update-manager/release-upgrades
sudo rm -f /etc/apt/sources.list.d/fvt.list /etc/apt/sources.list.d/proposed.list
sudo apt-get update && sudo apt-get full-upgrade -y && sudo reboot
sudo do-release-upgrade     # after the reboot
```

Once it runs 26.10, add `restart_service` to `enabled` and `allowed_services = ["fvt-loadlib.service"]` under it in `/etc/fleet-agent/config.toml`, restart the agent, and add the same service under **Settings > Tasks**. Then run **Apply package updates** and **Restart a service** on it.

**You should see:**

- both tasks **Refused**, "outside the fleet profile", `not_in_fleet_profile`, nothing ran;
- its reports still arriving;
- "Ubuntu 26.10: not in the fleet profile" in the fleet list;
- `compliance ID` with `"in_fleet_profile": false`.

Remove the service from **Settings > Tasks** again.

## Ubuntu Pro

### 16. The four Pro captures

No attached VM has ever been measured, so the agent's reading of one is built on assumptions ([UB-SPIKE](ub-spike-results.md#what-is-still-open)). Use VM C: build it as in step 7, enroll it as in step 8, and install `imagemagick` on it.

**Before you start:** the VM needs 443 to `contracts.canonical.com` and `esm.ubuntu.com`. Have your token ready from your Ubuntu Pro dashboard. The commands below take it at a hidden prompt, put it in a file that only root can read, and delete that file. It is never on a command line, and nothing they print holds the token, a contract id or your account's name. Don't share the output of plain `pro attach` or `pro status`, `status.json`, or `/var/log/ubuntu-advantage.log`.

On VM C:

```sh
show() {
  sudo pro status > /dev/null 2>&1
  python3 -c '
import json
s = json.load(open("/var/lib/ubuntu-advantage/status.json"))
print("attached", s["attached"], "| expires", s.get("expires"))
for v in s["services"]: print(v["name"], v.get("status"), v.get("entitled"), v.get("available"))'
}
sudo -v
( read -rsp 'Token: ' T; printf 'token: %s\nenable_services: [esm-infra, esm-apps]\n' "$T" | sudo sh -c 'umask 077; cat > /run/pro-attach.yaml' ); echo
```

Paste the token at the prompt and press Enter. Only then run the rest, which attaches and deletes the file:

```sh
sudo pro attach --attach-config /run/pro-attach.yaml --format json 2> /dev/null |
  python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["result"], [e["message_code"] for e in d["errors"]])'
sudo rm -f /run/pro-attach.yaml; ls /run/pro-attach.yaml
```

**You should see** `success []`, and then that the file does not exist. The file lists the two ESM services, so the default ones, Livepatch among them, stay off.

Take the captures in this order. After each one ask for a config report and look at the host's page:

| # | Run | Baseline panel |
|---|---|---|
| 1. Both | `show` | "Ubuntu Pro: attached, esm-infra and esm-apps." and "Matches the op-works baseline" |
| 2. One | `sudo pro disable esm-apps --assume-yes; show` | "attached, esm-infra only." and `pro_services_incomplete`, "without esm-apps" |
| 3. None | `sudo pro disable esm-infra --assume-yes; show` | "attached, no ESM service." and `pro_services_incomplete`, "without esm-infra and esm-apps" |
| 4. Expired | `show` on a VM whose contract has ended | "contract expired …" and `pro_contract_expired` |

In state 1, **Vulnerabilities** moves the `imagemagick` findings that have a Pro fix from Needs attention to **Fix available**, marked "(Pro)". Look at that before you go on to state 2. Also save `compliance ID` in states 1 and 2.

**The expired one may not be possible.** It needs a contract that has really ended, such as an old trial, and a free personal subscription may never end. If you have none, leave it open and say so in #393. Don't edit `status.json` to fake one: that shows nothing about what the real client writes.

**If attaching says `failure`,** the list names why. `attach-failure` can be the network or the token: check the two hosts above, then start again at `sudo -v`. **If a state differs from the table,** for example an `esm.ubuntu.com` entry outside the baseline or a fact that could not be read, that is the finding this step is for: keep the capture.

Paste the four outputs of `show`, and nothing else, as a comment on [#379](https://github.com/hostilecity/fleet-security/issues/379). Then free the machine and delete the VM: `sudo pro detach --assume-yes`.

## Both distributions

### 17. Vendor packages, and the running kernel

**Vendor packages.** On VM A and on `deb-x`:

```sh
. /etc/os-release
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt-get update && sudo apt-get install -y docker-ce-cli
```

Ask for both reports. **You should see** `docker-ce-cli` marked "vendor, not tracked" on **Packages**, and `vendor_packages_untracked` on the panel ("This is a note, not a deviation."). VM A still says that it matches. On Debian the panel is called **Package sources**.

Then, on `deb-x` only, add a source outside the list, and ask for a config report:

```sh
echo 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie-proposed-updates main' | sudo tee /etc/apt/sources.list.d/proposed.list
```

**You should see** `apt_sources_outside_baseline` with `deb.debian.org trixie-proposed-updates main`.

**The running kernel.** This needs an Ubuntu kernel update that VM A does not have yet, so it may have to wait for the next one. On its **Vulnerabilities** tab:

1. Before: **Work remaining** says "Install the new kernel package", as **one** item, and the kernel is one row together with its modules package.
2. Run `sudo apt-get update && sudo apt-get full-upgrade -y` and ask for a package report. It now says "Reboot into the newer kernel", still one item. If the VM's daily update installed the kernel by itself, start here.
3. Reboot, then ask for the reports. The item is gone.

**If you see "This host runs a kernel this server does not recognise",** report it with the output of `uname -r`.

### 18. Compare, and clean up

1. Compare the Debian host's tabs and the pages with what you saved in step 1. Nothing on Debian hosts may have changed because of Ubuntu. Debian's own new advisories, and the rules step 5 gave a new version, do change numbers.
2. Delete VMs B and C, `ub-2610` and `deb-x`, and **Retire** their hosts in the dashboard. On VM A, remove Docker: `sudo apt-get purge -y docker-ce-cli && sudo rm /etc/apt/sources.list.d/docker.list && sudo apt-get update`.
3. **Settings > Service credentials**: revoke `Ubuntu acceptance`. Close the shell that holds `SECRET`.

## Which step shows what

| Criterion | Steps | What CI shows as well |
|---|---|---|
| **AC-4.1** Install, approve; refused on other releases | 8, 15 | The VM tests install on Ubuntu's cloud image |
| **AC-4.2** Packages match, a finding opens and closes, Pro-only fixes | 4, 10, 11 | `spec/services/ubuntu_matching_spec.rb` |
| **AC-4.3** Every triage status in its bucket; the kernel's work item | 9, 10, 17 | Each status and K1, K2: `ubuntu_triage_rules_spec.rb`, `host_ubuntu_kernel_spec.rb` |
| **AC-4.4** The CIS-aligned set, and neither file touching the other | 5, 10 | `spec/rules/ubuntu_2604_rules_spec.rb` |
| **AC-4.5** The update task, no restart, no reboot, held and phased; agent update and rollback; tasks refused on 26.10 | 13, 14, 15 | The VM tests on Ubuntu, scenarios 301 to 308, 370 and 377 |
| **AC-4.6** Each deviation on the page and in the API; Pro; vendor packages; nothing "matches" without evidence | 10, 12, 16, 17 | HWE, Livepatch and an unknown kernel, which no step here makes: `spec/models/baseline_evaluation_spec.rb`, `host_baseline_spec.rb` |

Attach what you saved to #393. **You** decide whether each criterion passes and tick it there. A step you skipped, or one that could not be done, stays open and is named as such.
