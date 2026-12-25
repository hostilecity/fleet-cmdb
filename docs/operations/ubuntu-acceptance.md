# Runbook: turn on Ubuntu 26.04 LTS and check it

For the owner: the manual steps to configure Ubuntu support and collect the evidence for [#393](https://github.com/hostilecity/fleet-security/issues/393). Do them in order. Only you accept ([UB-ACCEPT](../backlog/specs/ub-accept.md)).

| When | Steps |
|---|---|
| **Possible today** | 1 to 5; the Debian rehearsal in 14; the Debian half of 17 (do step 9 first) |
| **Waits for op-works' Ubuntu image** | 6 to 13, 15, 16 and the rest of 17 |
| **Waits for the image and agent 0.2.1** | 14 on Ubuntu |
| **May not be possible** | The expired Pro contract in 16 |

| VM | What it is |
|---|---|
| **A** | From the op-works image. You keep it |
| **B**, **C** | From the same image. You change them, then delete them. C is for Ubuntu Pro |
| **D** | A Debian 13 VM to throw away, enrolled |
| **E** | Ubuntu's own 26.10 server image, to throw away |

- "On the server" is a shell on the server VM. "Code" is from your authenticator app.
- **A fresh report:** the host's **Configuration** or **Packages** tab, **Request fresh … report**. About a minute; once every 5 minutes each.
- **Evidence:** #393 is public. **Paste text, not screenshots.** Paste only what a step marks **Evidence**. Replace hostnames, addresses and your name. Never paste a machine ID, an approval link or code, your email address ("Signed in as …") or a page header.

## The server

### 1. Note where you start

On the server: `docker exec fleet-cmdb curl -s http://localhost:3000/health`. In the dashboard, save the **Risk** and **Compliance** pages and one Debian host's **Configuration** tab, for step 18.

**See:** `"status":"ok"`, and release 0.2.0 on the **Agents** page.
**Otherwise:** [health-and-jobs.md](health-and-jobs.md#get-health). `failed_jobs` can be the Ubuntu download failing at the firewall. Step 3 fixes that, and the check clears a day later.

### 2. Give background jobs their own container

Do this before step 3: imports start by themselves once the firewall is open, and a large one could take the dashboard down.

1. In GitHub, **Settings > Environments > production**, add the variable `FLEET_JOBS_CONTAINER` = `true`. Then **Actions > Deploy > Run workflow** on `main`.
2. On the server, now and **after every deploy**, which resets the limit:

   ```sh
   docker update --memory 1536m --memory-swap 1536m fleet-cmdb-jobs
   docker inspect -f '{{.HostConfig.Memory}}' fleet-cmdb-jobs
   ```

**See:** `1610612736`.
**Otherwise:** `docker logs fleet-cmdb-jobs`. To go back, set the variable to `false` and deploy.

### 3. Let the server reach Canonical

1. OPNsense, **Firewall > Aliases**: a **Host(s)** alias with `security-metadata.canonical.com`.
2. Allow the server VM to reach that alias on TCP 443, in op-works if it manages your rules, otherwise under **Firewall > Rules**. If the server can already reach the whole web, skip this.
3. On the server:

   ```sh
   docker exec fleet-cmdb-jobs curl -sSI --max-time 20 https://security-metadata.canonical.com/osv/osv-all.tar.xz | head -n 1
   ```

**See:** `200`.
**Otherwise:** "Could not resolve host" is DNS; a timeout is the firewall.

### 4. Import Ubuntu's advisories

The feeds are on by default. **Data sources > Ubuntu advisories (Canonical OSV) > Refresh now**. It takes several minutes.

**See:** `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` **Fresh**, over 20,000 advisories, 0 malformed, 0 oversized. Ubuntu's triage stays empty until step 8. **Evidence:** those lines.
**Otherwise:** if the panel says that the refresh is off, remove `FLEET_UBUNTU_ADVISORY_FEED_URL` and `FLEET_UBUNTU_TRIAGE_URL` from `FLEET_EXTRA_SETTINGS` and deploy. Else read **Recent imports**, then `docker logs fleet-cmdb-jobs`.

### 5. Import the CIS-aligned rules

**An import replaces any edit you made to these rules in the dashboard.** So preview first. Copy `debian-13.yml` and `ubuntu-26.04.yml` from `server/config/rules/` in the repository to your computer. For each, **Rules > Import rules file**, tick **Disable rules this file does not list**, **Check file and preview**:

- **Changed** shows what would be replaced. Note any edit of yours, to make it again afterwards.
- "Outside the platforms this file covers, left enabled:" must list the other distribution's rules, if they are imported already.
- Choose **Cancel** each time.

Then, on the server:

```sh
docker exec fleet-cmdb bin/rails rules:import FILE=config/rules/debian-13.yml
docker exec fleet-cmdb bin/rails rules:import FILE=config/rules/ubuntu-26.04.yml
```

**See:** for Ubuntu, `Created: 73`, or `Unchanged: 73` if you had them. If the preview could not show the other file's rules before, preview both again now and **Cancel**. **Evidence:** the command's output and both "left enabled" lines.
**Otherwise:** the command names the problem, and nothing was imported.

The op-works image uses nftables, not ufw. Disable `ubuntu-2604-firewall-ufw` and `ubuntu-2604-ufw-service` on their rule pages.

## A VM as built

### 6. Build A and B from the op-works image

Create them in op-works **without** its fleet agent service. On each:

```sh
. /etc/os-release; echo "$ID $VERSION_ID $(uname -m)"; timedatectl show -p NTPSynchronized
dpkg-query -W 'linux-generic' 'linux-virtual'; dpkg-query -W snapd
apt-config dump | grep -E 'Origins-Pattern::|Allowed-Origins::|Automatic-Reboot '
```

**See:** `ubuntu 26.04 x86_64`; `NTPSynchronized=yes`; a version of `linux-generic` or `linux-virtual` (the other is not found); no `snapd`; origins with `-security`; `Automatic-Reboot "false"`. The dashboard does not check the last four ([ubuntu-image.md](ubuntu-image.md#the-baseline)). **Evidence:** the output.
**Otherwise:** the image is wrong. Fix it in op-works and start again.

### 7. Install and approve the agent

On both: **Agents > Install an agent**, checked against [install-agent.md](install-agent.md#install-one-vm-approved-in-the-dashboard). Open the link, compare the code, **Approve**. If the page finds the same machine ID on another host, choose **A new host** ([why](troubleshooting.md#vms-cloned-from-one-template)).

**See:** "Done. fleet-agent is installed, enrolled, and running." and **Online**. **Evidence:** that line.
**Otherwise:** the installer says what to do.

### 8. Fetch Ubuntu's triage

It could not be fetched before a Ubuntu host had reported. Choose **Refresh now** as in step 4. When **Ubuntu Security (VEX)** shows `resolute` as **Fresh**, on the server:

```sh
docker exec fleet-cmdb bin/rails vulnerabilities:triage
```

**See:** the re-triage on **Data sources** finish. **Evidence:** the `resolute` row.
**Otherwise:** [health-and-jobs.md](health-and-jobs.md#ubuntu-triage).

### 9. Make a credential for the operator API

**Settings > Service credentials > New service credential**: only `compliance:read`, 90 days. Keep the secret in your password manager until step 18. In each new shell on your computer, with the agent hostname from your install commands in place of `fleet-vm.example.lan`:

```sh
curl -fsSLo fleet-server-ca.pem https://raw.githubusercontent.com/hostilecity/fleet-security/refs/tags/agent-v0.2.0/agent/trust/cloudflare-origin-ecc.pem
compliance() {
  printf 'Authorization: Bearer %s\n' "$SECRET" | curl -sS --cacert fleet-server-ca.pem -H @- "https://fleet-vm.example.lan/api/operator/v1/hosts/$1/compliance" |
    python3 -c 'import json, sys; d = json.load(sys.stdin); print(json.dumps({"distribution": d["distribution"], "cis": d["cis"]["caveats"], "vulnerabilities": d["vulnerabilities"]["caveats"]}))'
}
```

Then this line alone. Paste the secret once it says `Secret:`.

```sh
printf 'Secret: '; read -rs SECRET
```

Run `compliance ID`, with the number from a host page's address.

**See:** its distribution and caveats.
**Otherwise:** for a certificate error, use `cloudflare-origin-rsa.pem`. A `KeyError` is a wrong secret or id.

### 10. Look at every page for A

First ask for both reports and wait a few minutes.

| Page | See |
|---|---|
| Fleet | "Ubuntu 26.04 LTS", without "Deviates from the baseline". The **Distribution** filter works |
| Overview | "Ubuntu Pro: not attached." and "Matches the op-works baseline (as of …)." |
| Configuration | "71 rules for other systems", more if you added some. Nothing "not readable" |
| Packages | The count that `dpkg-query --show --showformat='${db:Status-Abbrev}\n' \| grep -c '^.i'` gives on A |
| Vulnerabilities | Four buckets, Ubuntu's status beside the findings, no notice about the kernel |
| Compliance, Risk | Both distributions. Compliance filters by it; Risk has a row for each |
| A Debian host's Configuration | "73 rules for other systems", and the results of step 1 |

`compliance ID` for A: `ubuntu`, `26.04`, `true`, and no [baseline code](ubuntu-image.md#the-baseline). **Evidence:** the panel's text, both package counts, the pass line, the `compliance` output.
**Otherwise:** the panel names what differs. Fix the image by [ubuntu-image.md](ubuntu-image.md), not the VM.

### 11. A finding opens, and an upgrade closes it

On A, go back to an older `tar`, and add a package with fixes only in Ubuntu Pro:

```sh
sudo apt-get update
sudo apt-get install -y --allow-downgrades tar="$(apt-cache madison tar | awk '/ resolute\/main/ {print $3; exit}')"
sudo apt-get install -y imagemagick
```

Ask for a package report. **See,** on **Vulnerabilities**: `tar` with `USN-8477-1` in **Fix available**; "Pro-only fix: N", in **Needs attention**. **Evidence:** both lines.

Allow the update task: add this to `/etc/fleet-agent/config.toml`, then `sudo fleet-agent check-config && sudo systemctl restart fleet-agent`.

```toml
[tasks]
enabled = ["refresh_reports", "apply_package_updates"]
```

After a minute, **Tasks > New task > Apply package updates** on A.

**See:** **Succeeded**, then `tar` under **Resolved**. **Evidence:** both.
**Otherwise:** if the VM's daily update got there first, start again. Else see [troubleshooting.md](troubleshooting.md#package-updates-succeed-but-vulnerabilities-stay-open).

Afterwards: `sudo apt-get purge -y --autoremove imagemagick`.

## A VM that deviates

### 12. Break B on purpose

```sh
sudo grep -rlF 'nrconf{restart}' /etc/needrestart/conf.d | xargs -r sudo rm      # needrestart's default mode
sudo systemctl disable --now apt-daily-upgrade.timer                             # automatic updates off
for suite in proposed backports; do
  echo "deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] http://archive.ubuntu.com/ubuntu resolute-$suite main"
done | sudo tee /etc/apt/sources.list.d/outside.list
sudo grep -rl snapd /etc/apt/preferences.d | xargs -r sudo rm                    # the pin that keeps snapd away
sudo apt-get update && sudo apt-get install -y snapd && sudo snap install hello-world
```

Ask for a config report. **See,** on the **Baseline** panel and in `compliance ID`:

| Text | Code |
|---|---|
| "needrestart is not in list mode (effective mode: ubuntu_auto)." | `needrestart_not_list` |
| "Automatic security updates are off." | `auto_updates_off` |
| "Package sources outside the baseline (2 entries)." | `apt_sources_outside_baseline` |
| "3 snaps installed." | `snaps_installed` |

The fleet list says "Deviates from the baseline". **Evidence:** the panel's text and the `compliance` output.
**Otherwise:** a snap that does not install means that B cannot reach the snap store. Allow it, or leave it out and say so.

### 13. Package updates, and the reboot notice

This uses the VM tests' small packages, since a real update seldom needs a reboot that day. On B, run `sudo -i`, then:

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
systemctl show -p MainPID fvt-loadlib; uptime -s
```

Allow the update task on B as in step 11 and run it.

**See,** on the task's page: **Succeeded**; "Reboot required."; `fvt-loadlib.service` under "Services using old libraries"; `fvt-held` and `fvt-phased (phased)` under "Held back". Run the block's last line again: it prints the same as before (a second's difference in the time is fine). **Work remaining** on **Vulnerabilities** lists a reboot. **Evidence:** those lines and both outputs.
**Otherwise:** if it failed at `apt-get update`, run that on B and fix what it names.

Run `reboot`. After the next package report, the reboot is gone, unless a new kernel needs one too.

### 14. An agent update, and a forced rollback

> **A rollout does not stop at the VM you picked.** 30 minutes after it confirms, every other host on an older version is updated too. Once your VM shows "Confirmed", choose **Halt** or **Cancel rollout** before then.

**Rehearsal, today, on D.** Install 0.1.1 on it: add `?version=0.1.1` to the install page's address, after importing 0.1.1 on **Agents** if needed. Run `sudo apt-get install -y nftables`. Then do both parts with D and 0.2.0. The warning above holds here too, but choose only **Cancel rollout**: a halted 0.2.0 rollout blocks the one for 0.2.1. This is no evidence for AC-4.5, which needs Ubuntu.

**For acceptance, on B:** import 0.2.1, before it goes to any other host. Agents before 0.2.0 refuse Ubuntu, so there is no earlier update to test.

**Part 1, the rollback.** On the VM as root. It waits, then cuts the VM off for 7 minutes as the new version starts:

```sh
grep -m1 'switched `current`' <(journalctl -fu fleet-agent-update -n0) &&
  nft -f - <<< 'table inet fvt_block { chain out { type filter hook output priority 0; tcp dport 443 drop; }; }' &&
  sleep 420; nft delete table inet fvt_block
```

On **Agents**, start a rollout with **only this VM** as the canary.

**See:** within 15 minutes, the rollout **halted**, the VM **Rolled back** with "no acknowledged heartbeat from the new version within 300 seconds of the switch", and `fleet-agent --version` with the old version. Choose **Cancel rollout**. **Evidence:** the reason and the version.
**Otherwise:** if it says "Confirmed", the block came too late. **Choose Cancel rollout within 30 minutes.** There is no newer release to try again with, so note it.

**Part 2, the update.** Start the same rollout without the block.

**See:** "Confirmed on" the new version. **Choose Halt within 30 minutes.** Later, **Resume** updates the other hosts ([upgrades.md](upgrades.md#rename-the-github-repository), item 8). **Evidence:** the "Confirmed" line.
**Otherwise:** [troubleshooting.md](troubleshooting.md#an-update-was-rolled-back).

### 15. Releases outside the profile

**E, a clean 26.10.** Follow the install page to the installer, then run `ls -d /etc/fleet-agent /usr/lib/fleet-agent /var/lib/fleet-agent`.

**See:** a refusal that names Ubuntu 26.10, and none of the three folders. **Evidence:** both outputs.

**B, upgraded in place.** This is B's last use.

```sh
sudo rm -f /etc/apt/sources.list.d/fvt.list /etc/apt/sources.list.d/outside.list
sudo apt-get update && sudo apt-get install -y ubuntu-release-upgrader-core && sudo apt-get full-upgrade -y
sudo sed -i 's/^Prompt=.*/Prompt=normal/' /etc/update-manager/release-upgrades
sudo reboot
```

Then `sudo do-release-upgrade`. On 26.10, add `"restart_service"` to `enabled` and the line `allowed_services = ["fvt-loadlib.service"]`, and restart the agent. Add that service under **Settings > Tasks**. Run **Apply package updates** and **Restart a service** on B.

**See:** both **Refused**, `not_in_fleet_profile`; "Ubuntu 26.10: not in the fleet profile" on the fleet list; reports still arriving; `"in_fleet_profile": false`. **Evidence:** those. Remove the service from **Settings > Tasks**.
**Otherwise:** if no new release is found, B cannot reach `changelogs.ubuntu.com`.

## Ubuntu Pro

### 16. The four Pro captures

Build and enroll C as in steps 6 and 7, and install `imagemagick`. It needs 443 to `contracts.canonical.com` and `esm.ubuntu.com`. Never paste the output of plain `pro attach` or `pro status`, `status.json` or the Pro client's log: they name your account.

1. Run `sudo -i`, and wait for the root prompt.
2. Then this line alone. Paste your token **only once you see `Token:`**.

   ```sh
   ( umask 077; read -rsp 'Token: ' T; printf 'token: %s\nenable_services: [esm-infra, esm-apps]\n' "$T" > /run/pro-attach.yaml )
   ```

3. Attach, and delete the file:

   ```sh
   pro attach --attach-config /run/pro-attach.yaml --format json 2> /dev/null |
     python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["result"], [e["message_code"] for e in d["errors"]])'
   rm -f /run/pro-attach.yaml; ls /run/pro-attach.yaml
   show() {
     pro status > /dev/null 2>&1
     python3 -c '
   import json
   s = json.load(open("/var/lib/ubuntu-advantage/status.json"))
   print("attached", s["attached"], "| expires", s.get("expires"))
   for v in s["services"]: print(v["name"], v.get("status"), v.get("entitled"), v.get("available"))'
   }
   ```

**See:** `success []`, and that the file is gone.
**Otherwise:** `attach-failure` is the network or the token. Start again at 2.

Take the captures in this order. After each, ask for a config report and read the **Baseline** panel:

| Run | See |
|---|---|
| `show` | "attached, esm-infra and esm-apps." and "Matches the op-works baseline". On **Vulnerabilities**, `imagemagick` fixes in **Fix available**, marked "(Pro)" |
| `pro disable esm-apps --assume-yes; show` | "attached, esm-infra only.", `pro_services_incomplete` |
| `pro disable esm-infra --assume-yes; show` | "attached, no ESM service.", `pro_services_incomplete` |
| `show`, on a VM whose contract has ended | `pro_contract_expired` |

**Evidence:** the outputs of `show`, on [#379](https://github.com/hostilecity/fleet-security/issues/379); the panel's text and `compliance ID` for the first two.
**Otherwise:** a state that differs is a finding: keep it. Without an ended contract, leave the last one open. Don't edit `status.json`.

Finally: `pro detach --assume-yes`.

## Both distributions

### 17. Vendor packages, and the running kernel

**Vendor packages,** on A and D:

```sh
. /etc/os-release
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt-get update && sudo apt-get install -y --no-install-recommends docker-ce-cli
```

Ask for both reports. **See:** "vendor, not tracked" on **Packages**, `vendor_packages_untracked` on the panel and in `compliance ID`, and A still matching. **Evidence:** those.

On D only, then a config report:

```sh
echo 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie-proposed-updates main' | sudo tee /etc/apt/sources.list.d/outside.list
```

**See:** `apt_sources_outside_baseline` on the panel and in `compliance ID`. **Evidence:** both.

**The kernel,** on A, once Ubuntu has a newer one than A runs:

1. **See** "Install the new kernel package" under **Work remaining**, as one item.
2. `sudo apt-get update && sudo apt-get full-upgrade -y`, then a package report. **See** "Reboot into the newer kernel", one item. Start here if A installed it by itself.
3. Reboot, then both reports. **See** the item gone.

**Evidence:** the three texts.
**Otherwise:** if the server does not recognise the kernel, report `uname -r`.

### 18. Compare, and clean up

1. Compare with what you saved in step 1. Debian hosts may differ only by new Debian advisories and by rules step 5 changed.
2. Delete B, C, D and E, and **Retire** their hosts.
3. On A, remove the `[tasks]` lines of step 11, restart the agent, and run:

   ```sh
   sudo apt-get purge -y --autoremove docker-ce-cli
   sudo rm /etc/apt/sources.list.d/docker.list /etc/apt/keyrings/docker.asc && sudo apt-get update
   ```

4. Revoke the credential of step 9.

## Which step shows what

| Criterion | Steps | Shown only by tests |
|---|---|---|
| **AC-4.1** | 7, 15 | The refusal on 24.04: `agent/src/install/tests.rs` |
| **AC-4.2** | 4, 10, 11 | |
| **AC-4.3** | 8, 10, 17 | Every status, K1 and K2: `ubuntu_triage_rules_spec.rb`, `host_ubuntu_kernel_spec.rb` |
| **AC-4.4** | 5, 10 | "Not readable", which a good image doesn't show: `ubuntu_2604_rules_spec.rb` |
| **AC-4.5** | 13, 14, 15 | More ways an update can fail: `agent/scripts/vm-test.sh`, scenarios 301 to 308 |
| **AC-4.6** | 10, 12, 16, 17 | HWE, an unknown kernel, Livepatch: `baseline_evaluation_spec.rb`, `host_baseline_spec.rb` |

Paste the evidence on #393, as text, with the names, addresses, machine IDs, links and codes taken out. **You** decide and tick each criterion. What you skipped stays open.
