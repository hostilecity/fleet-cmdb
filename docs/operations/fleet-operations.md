# Day-to-day fleet operations

Everything here is done in the dashboard, signed in as an operator, and every action is recorded in the audit log with your account as the actor. Server commands run on the server VM, as the deploy user, as `docker exec fleet-cmdb bin/rails …`.

## Revoke a host's credential

Use it when a VM may be compromised or its credential leaked. On the host's page, **Revoke credential**, and confirm.

The agent's next request is refused with `401` at once; the host shows as **Revoked**. The agent keeps running and logs that its credential was rejected, retrying about every 30 minutes. To let it back in, re-enroll it (below).

**Check:** the host's page shows the credential as revoked, and on the VM `journalctl -u fleet-agent` shows `the server rejected this agent's credential`.

## Re-enroll a host (new credential)

Use it after a revocation, when a VM lost `/etc/fleet-agent/config.toml`, or when it was rebuilt under the same name. On the host's page, **Re-enroll**, then either:

- **Approve from the VM (recommended):** on the VM, as root, `fleet-agent install --reenroll`. It prints a code; approve it on the approval page, choosing **Re-enroll** of this host. Nothing changes until you approve. For a host that has enrolled before, approving needs a code from your authenticator app, as the token does (#344).
- **One-time token:** **Issue one-time token**, then on the VM `fleet-agent install --token`. The host moves to **Pending**; its current credential keeps working until the token is used. Whoever uses the token becomes this host, so for a host that has enrolled before (active, revoked, or already pending a re-enrollment) the page asks for a code from your authenticator app, as tasks do ([the second factor](#the-second-factor-step-up)); a pre-registered host that never enrolled needs none (#344).

From the re-enrollment until the new machine's inventory, package and config reports are evaluated, the host reads as **Not evaluated** instead of showing the previous machine's results (#430); its findings are kept, and resolve then if they no longer apply. While its token is unused it is counted once, as **Pending enrollment**; then once, as an active host not evaluated, and the fleet list, the Compliance page and its own page say it was re-enrolled and has not reported yet. The agent sends those reports on its own schedule, or request them on the host's page.

The old credential stops working the moment the new one is issued. Until the agent on the new credential sends its first heartbeat, the host shows **Awaiting first contact**, so it is never flagged Likely terminated or offered for a bulk retire in that time (#343, review of #345). **Check:** the host returns to **Online**, and its page shows the new credential's key id.

**Recovering a lost credential** is the same thing: the server stores only a hash, so a lost credential cannot be shown again; re-enroll instead. If a VM was cloned from another enrolled VM, agent config included, both use one credential and the host page warns of a machine ID mismatch; on the clone run `fleet-agent install --reenroll` and approve it as a **new host**. Then re-enroll the original as the same host: its credential stays the original's, but only a re-enrollment clears the warning. For VMs cloned from one template before the agent was installed, see [troubleshooting.md](troubleshooting.md#vms-cloned-from-one-template).

## Retire a host

Use it when the VM is gone for good. Uninstall the agent first if the VM still exists ([install-agent.md](install-agent.md#uninstall)), then on the host's page, **Retire**, typing the hostname to confirm. Its credential is revoked, it leaves the fleet list and counts, and its history stays in the audit log. Hosts are never deleted.

### Retire likely terminated hosts (#343)

A terminated VM's agent just stops reporting, so its host stays **Offline**. An active host offline for longer than the **Likely terminated** setting (7 days by default) is flagged **Likely terminated** on the fleet list and its page, and the fleet list notes how many there are under the counts. It is a guess from silence: a VM that is powered off, paused, or cut off from the network looks the same. Nothing is retired automatically, and the flag clears with the host's next heartbeat.

1. On the fleet list, choose **Likely terminated** in the filters (or follow **Review them** under the counts).
2. Check each host: is its VM really gone? For a VM that still exists, start it or fix its network, or uninstall the agent first.
3. Tick the hosts that are gone (or **Select every host on this page**), then **Retire selected hosts**. At most 100 at a time, one page.
4. The confirmation page lists the count and every name. Type the count and press **Retire**. **Cancel** changes nothing.

If half or more of the active hosts are flagged at once, the fleet list, the filter, and the confirmation page say so in a warning: that many silent hosts usually means the server or the network could not be reached (an outage longer than the setting, or a fleet-wide partition), not that the VMs were deleted. Check the server, its network, the tunnel, and DNS before you retire any. The warning holds nothing back (owner decision 2026-12-04).

Each host is retired exactly as by its own **Retire**: its credential is revoked, its queued tasks are cancelled, and one `host.retired` audit entry is written for it with you as the actor. A host that sent a heartbeat after you selected it is left as it was, and the message names it.

**Check:** the hosts are gone from the fleet list and counts, and the audit log shows one `host.retired` entry per host. The flag is set from each host's summary row, so after restoring a database with triggers off, rebuild the summaries first ([compliance-summaries.md](compliance-summaries.md)).

## Change the liveness thresholds

A host is **Online** if it sent a heartbeat within 3 minutes, **Stale** within 15, otherwise **Offline**. Change these on **Settings**, or:

```sh
docker exec fleet-cmdb bin/rails settings:show
docker exec fleet-cmdb bin/rails settings:liveness ONLINE_MINUTES=3 STALE_MINUTES=15
```

The next evaluation, within a minute, applies them. The **Likely terminated** days (#343; 7 by default, 1 to 365, 0 turns the flag off) are on the same page, or `bin/rails settings:likely_terminated DAYS=7`; they apply to the next page shown. Data retention (90 days) is changed the same way: [health-and-jobs.md](health-and-jobs.md#retention). So are the vulnerability badge settings (#262): `bin/rails settings:vulnerability_badges REPORT_DAYS=3 GRACE_DAYS=7` sets how old a package report may be before a host's run badge and progress are withheld, and how long a run is kept through a new fixable critical ([configuration.md](configuration.md)).

## Manage operators

```sh
docker exec fleet-cmdb bin/rails operators:allow EMAIL=someone@example.com
docker exec fleet-cmdb bin/rails operators:list
docker exec fleet-cmdb bin/rails operators:disallow EMAIL=someone@example.com   # signed out on their next request
```

Also add or remove the address in the Cloudflare Access policy ([install-server.md](install-server.md#3-publish-the-dashboard-through-the-tunnel)): both must allow someone for them to sign in.

## Reset an operator's second factor

Each operator sets up their own authenticator app under **Settings > Your second factor**, and needs it to create or cancel tasks and change task settings (P3-S09). A lost phone with saved recovery codes needs nothing from you: a recovery code works anywhere a 6-digit code is asked for, including moving to a new phone. With neither phone nor recovery code, only the console can reset it, on purpose, so someone who took over an operator's Google session cannot reset it from the dashboard:

```sh
docker exec fleet-cmdb bin/rails second_factor:reset EMAIL=someone@example.com
```

It removes their authenticator and recovery codes, ends any step-up window, and records `second_factor.reset` in the audit log with the system as actor. Check that the request really comes from the operator (in person or on a channel other than the dashboard) before running it. They then set up a new one, which asks for a fresh Google sign-in first.

## Remote tasks

A task runs one action from a fixed catalog (`docs/api/tasks/task-catalog.json`) on a host: **Refresh reports**, **Restart a service**, or **Apply package updates**. The dashboard cannot send a command, a script, or a program name, and each VM decides for itself what it will run (ADR 0014). Three things must line up before a task runs: the VM turns the task type on, the server allows it (for restarts, the service is on its allowlist), and you pass the second factor. What each task type may do on the VM, and as whom, is in [agent-task-privileges.md](agent-task-privileges.md).

### Turn task types on for a VM

Only **Refresh reports** is on by default. **Restart a service** and **Apply package updates** stay off on every VM until you list them there. As root on the VM, in `/etc/fleet-agent/config.toml`:

```toml
[tasks]
enabled = ["refresh_reports", "restart_service", "apply_package_updates"]
allowed_services = ["nginx.service"]       # only for restart_service; full unit names, at most 64
```

Then check it and restart the agent:

```sh
fleet-agent check-config      # exit 0, or exit 78 and the mistake
systemctl restart fleet-agent
```

- `enabled` lists the task types this VM runs. Leave the key out for the default (`refresh_reports` alone); `enabled = []` turns every task off.
- `allowed_services` is this VM's own restart allowlist: exact unit names such as `nginx.service`. A template instance (`postgresql@17-main.service`) must be listed by its full name, but the server's list takes no `@` instances (below), so such a restart cannot be created yet. Empty by default, so every restart is refused here even when the server allows it (AC-3.9).
- Never restarted, even when listed: the agent's own units (`fleet-agent*`), `ssh`, `sshd` and `sshd-*`, `systemd` and `systemd-*`, `networking`, `NetworkManager*`, `ifup@*`, `dbus` and `dbus-broker`, template instances included, and any name that is a symbolic-link alias of one of them. Listing one of these names is a mistake in the section, which turns every task off (below); `sshd-*` is new with #452, so [check for such entries before you update agents](install-agent.md#before-the-first-release-that-protects-sshd--units-452).
- `apply_package_updates` has no settings: its policy is fixed (ADR 0016).
- **A mistake turns every task type off** on that VM (fail safe): an unknown type, a malformed, protected, or repeated service, an unknown key. Heartbeats and reports carry on, the agent logs the error at start, and `check-config` names the mistake (it never repeats a service name). A misspelt section name (`[task]`) is a mistake of the whole file and stops the agent, as any unknown key does.
- How often the agent polls is `[task_poll]` (300 s by default, see [agent/README.md](../../agent/README.md#tasks)); a heartbeat tells it at once when a task is waiting, so you rarely need to change it.

**Check:** within a minute the host's **Tasks** tab, under what the agent will run, lists the types and the services as the VM reported them. A host whose agent does not report a type is left out of every task of that type, with the reason shown when you choose targets.

To turn a type off again, remove it from `enabled` and restart the agent. Tasks of that type already queued for the VM are refused by the agent (`not_enabled_locally`) when they arrive, with nothing run.

### Task settings (the server's side)

**Settings > Tasks** holds the server's side of what tasks may do (P3-S06). Every change asks for a code from your authenticator app and is recorded in the audit log with the values before and after.

- **Services that can be restarted:** empty at first, so the "Restart a service" task cannot be created (ADR 0015). Add a full unit name such as `nginx.service` (lower case, ending in `.service`, no `@` instances, at most 64 entries), for every host or for the hosts with one tag. A restart needs the service on this list (for that host's tags) **and** in the VM's `allowed_services`. The protected units above are refused here too; restart them from the console.
- **Limits:** the most hosts in one batch (1 to 25, default 25), the output kept per task (4 KiB to 1 MiB, default 64 KiB), the poll interval agents are asked to use (10 to 300 s, default 300; a heartbeat tells an agent at once when a task is waiting, so this only bounds how late a task starts if that is missed), and how long each task type may wait before it expires (1 hour to 7 days, 24 hours by default). Changes apply to what happens next; tasks already queued keep their expiry.

Removing a service, revoking a host's credential, re-enrolling it, or retiring it never runs anything: queued restarts of a removed service are refused when their agent picks them up (`not_allowed_on_server`, by the server), and a host's queued tasks are cancelled when it is revoked, re-enrolled, or retired.

### The second factor (step-up)

Creating a task, cancelling one, changing **Settings > Tasks**, and re-enrolling a host that has enrolled before, by one-time token or by approval ([Re-enroll a host](#re-enroll-a-host-new-credential)), each need a 6-digit code from the authenticator app you set up under **Settings > Your second factor** (P3-S09). The server checks it on every one of those requests, however it was sent.

- The code box is on the confirmation page itself: one submit checks the code and does the action.
- After an accepted code, the same browser session needs no new code for 5 minutes (the page says "Checked" and until when). The window is fixed from that code and is not extended by use; another browser or session needs its own code. The window counts for every one of these actions, whichever one asked for the code: a code typed to record a finding decision also lets a re-enrollment through for the rest of its 5 minutes, and the audit log then has only that first entry. Moving to a new phone, making new recovery codes, and a decision on a KEV-listed advisory always ask for a new code.
- Each code is accepted once. 5 wrong codes in 15 minutes lock the step-up for that operator for 15 minutes, in every browser; the refusal and the lock are in the audit log.
- A recovery code works wherever a code is asked for. With neither phone nor recovery code, see [Reset an operator's second factor](#reset-an-operators-second-factor).
- Without a second factor set up, **New task** and the cancel buttons are replaced by an explanation.

### Run a task

**Tasks > New task**, or **Run a task on this host** on a host's page:

1. **Type.** Each type says in plain words what it runs, its time limit, whether it can be stopped once running, and how many hosts will run it. A type is drawn unavailable, with why, when no host runs it or (restarts) the allowlist is empty.
2. **Parameters.** Only **Restart a service** has one: the service, chosen from the server's allowlist. There is no text box.
3. **Targets.** A tag, or hosts picked by name or hostname. The page lists the hosts that get the task and the hosts left out with the reason (not active, agent does not support or enable the type, service not on this host's list). Offline and stale hosts stay in, with a warning: their task waits until they poll, or until it expires.
4. **Confirm.** The steps the agent will take, and folded, the exact programs and the payload the server sends. Above 3 hosts, type the number of hosts. Enter your code, then **Create N tasks**.

One task is created per host, each independent. The batch page (several hosts) and each task's page update live. A host runs one task at a time; the next waits in the queue.

### Cancel a task

On a task's page, the button says what it can do; it opens a confirmation page, whose button asks for the code:

| The task is | Button | What happens |
|---|---|---|
| **Queued** (not delivered yet) | **Cancel task** | Cancelled at once. The agent never receives it (AC-3.6) |
| **Claimed** (delivered, not started) | **Cancel task** | Cancelled at once. If the agent tries to start it, the server answers "do not run", and it drops it |
| **Running**, and it can be stopped (**Refresh reports**) | **Stop task** | The agent hears it with its next progress report (about every 15 s), stops, and the task ends **Cancelled**. Reports already sent stay |
| **Running**, and it cannot be stopped (**Restart a service**, **Apply package updates**) | **Request cancel**, then **Cancel what has not started** (or **Record a cancel request anyway** when nothing else waits) | The task runs to the end and keeps its real result, with "cancel requested" beside it. Every task of its batch that has not started is cancelled |

On a batch page, **Cancel the rest of this batch** does the same for every task of the batch and says how many it will and will not change. Finished tasks never change. If the task started or went back to the queue while you were on the confirmation page, nothing is done and the page is drawn again with its new state.

### What each result means

The task page shows the state and the reason in words, the reason code beside them, what the agent reported (`reboot_required`, services using old libraries, whether the unit is active, reports sent), the timeline, and the output (escaped text; **Download as a text file** gives it as a file). The reason codes:

| The task ends as | Reason | What it means, and what to do |
|---|---|---|
| **Succeeded** | — | Nothing to do. For package updates the page says if the VM needs a reboot; the task never reboots, so reboot when it suits you |
| **Refused** (nothing ran) | `not_enabled_locally` | The VM has not turned this type on: add it to `[tasks] enabled` (above) |
| | `not_allowed_locally` | The service is not in the VM's `allowed_services` (AC-3.9) |
| | `protected_service` | This unit, or the one it is an alias of, is never restarted remotely, by design. Use the console. Rarely, the agent could not follow the unit's links or read systemd's unit directories, so it could not rule that out; if it could not read them, its log on the VM says so |
| | `not_allowed_on_server` | The service left the server's allowlist (or this host's tag left its entry) after the task was created; refused by the server when the agent claimed it |
| | `unknown_type`, `invalid_params` | The type or the parameters fail the catalog. The dashboard never creates these; they mean a task reached the database another way, or a server and an agent with different catalogs. Refused by whichever side checked first: the line under the heading says which (the heading currently words both as the agent's) |
| | `not_supported` | The agent cannot run this type here: it is too old ([update it](install-agent.md#update-agents)), or, for package updates, the VM has no `apt` and `dpkg` |
| **Failed** | `nonzero_exit` | The program failed: a service that did not come back (`systemctl status` is in the output), or apt-get failing. Read the output. After a failed upgrade, see [the package database needs repair](troubleshooting.md#the-package-database-needs-repair) |
| | `lock_timeout` | Another program held apt's or dpkg's lock for more than 5 minutes (often `unattended-upgrades`). Nothing was upgraded. Run it again later |
| | `interrupted` | The agent stopped mid-task (a restart, a VM reboot, an update) and said so when it started again. It never runs the task again. Check the VM, then create a new task if still needed |
| | `not_run` | The agent received the task but the server took it back before it started (the claim lapsed). Nothing ran |
| | `lease_expired` | The agent said it started, then stopped reporting until the deadline passed. Set by the server. Look at the VM: the agent's journal says what happened |
| | `agent_error` | The agent could not run it for a reason of its own (for example its task ledger is damaged and on hold). The agent's journal says why |
| **Timed out** | — | The agent stopped the task at its time limit (or, if no result came, the server marked it). For package updates, see [the package database needs repair](troubleshooting.md#the-package-database-needs-repair) |
| **Expired** | — | The host did not poll before the expiry, usually because it was offline. It is never delivered later. Create the task again when the host is back |
| **Cancelled** | — | See [Cancel a task](#cancel-a-task) |

On the VM, `journalctl -u fleet-agent` logs every task decision with the task's id: `task received`, `task not run: nothing was started` (with the reason), `task recorded as started`, `task program starting`, `task result accepted by the server`.

## Service credentials

A provisioning tool (a VM console) uses a **service credential** to pre-register, read, re-enroll, and retire the hosts it creates, and to read any host's CIS-aligned summary and vulnerability bucket counts, through the operator API, on the agent hostname only ([ADR 0033](../decisions/0033-operator-api.md), [docs/api/operator](../api/operator/README.md)). It never reaches tasks, rules, releases, settings, or agents, and its writes act only on hosts it created.

The API refuses to pre-register a hostname that a host in the fleet already has (`409 host_exists`, with that host's id), even though the dashboard allows it. When a VM is rebuilt under the same name, the tool either re-enrolls its own host (`hosts:reenroll`) or retires it first (`hosts:retire`); a host the tool did not create is retired in the dashboard first.

A tool that gates a new VM image on its compliance (`compliance:read`, `GET /hosts/:id/compliance`) gets the counts the host's Configuration tab and the fleet pages show, with a list of `caveats`: each state the server detects in which the counts may be behind (an old report, stale advisory or exploitation data, a re-triage or recount that has not reached the host), each marked `host` or `fleet`. A part the server has not evaluated has `"evaluated": false` and no counts. Gate on `evaluated` and the caveats the tool accepts, and treat any code the tool does not recognise as not accepted. Accepting no caveat at all rarely passes: with a Debian tracker feed, the fleet-wide `retriage_pending` holds most of the day. The README's "Not covered" lists what no caveat reports.

Every host read and the compliance read carry the host's **`distribution`** (UB-API, owner decision 9 of [ADR 0036](../decisions/0036-ubuntu-2604-lts.md), 2026-12-07): the os-release `ID` and `VERSION_ID` from its latest inventory and `in_fleet_profile`, or `null` when nothing is known of the host's current machine. A provisioning tool can compare it with the image it built, to see a VM that was upgraded in place or drifted from it. Add to the gate above:

- Refuse `in_fleet_profile: false` and a `null` `distribution`. The compliance read marks both with the host caveat `distribution_not_in_profile` on both parts, so a gate that accepts no unknown host code refuses them anyway. Such a host is not evaluated for vulnerabilities, and its agent refuses update and restart tasks once UB-TASKS is deployed (owner decision 16, 2026-12-07).
- Decide which **baseline** codes the gate accepts (UB-DEVIATIONS, #388). They are host caveats of the vulnerabilities part: `kernel_not_matched`, `snaps_installed`, `apt_sources_outside_baseline`, `security_source_missing`, `vendor_packages_untracked`, `pro_services_incomplete`, `pro_contract_expired`, `livepatch_active`, `auto_updates_off`, `needrestart_not_list`, `kernel_track_hwe` and `baseline_unknown`. For an op-works image, accept `vendor_packages_untracked` where the image installs Docker or PostgreSQL's packages, and no other. A new VM carries `baseline_unknown` until its first config report has arrived and, on Ubuntu, its first package report has been matched, so a gate waits for that rather than failing on it. The host page's Baseline panel says what is behind each code.
- Refuse a CIS part whose `score` is `null`: no rule passed, failed or was unreadable, so it checked nothing. That is every Ubuntu 26.04 host until UB-CIS (#395), although it is in the fleet profile.
- After a re-enrollment, `distribution` is `null` until the rebuilt VM sends its first inventory: wait for it before comparing with the image.

The values are what the host reports about itself (a compromised VM can claim another release), so drift detection is not a control against a compromised host. They say nothing about Ubuntu Pro: a Pro host reads as any Ubuntu 26.04 host. The field and the caveat are present from the server release that contains UB-API.

Each refused pre-registration is in the audit log as **Pre-registration refused**, on the credential. One that names the tool's own host is a retry after a timeout, as the API documents. Many that name other hosts, or a stream of them from an address in "last used from" you do not expect, mean the credential is probing hostnames: revoke it.

### Create one and give it to the tool

1. **Settings > Service credentials > New service credential.** Name it after the tool. Tick only the scopes it needs: a tool that only adds VMs needs `hosts:preregister` and `hosts:read`. Leave `hosts:reenroll` unticked unless the tool rebuilds VMs under the same name: it is high risk, because whoever holds the credential could take over the identity of the active hosts it created.
2. **Choose the expiry:** 90 days (the default), 1 year, or Never. Never means it stays valid until revoked; the list shows it as "Never expires". Expiry and scopes cannot be changed later.
3. Type a code from your authenticator app (each create asks for a new one). The secret is shown **once**, on the page that answers the form: copy it into the tool's secret store. Only a fingerprint is kept; it cannot be shown again.

The first credential, or one made when the dashboard cannot be reached, comes from a shell on the server; it prints the secret once and its creator shows as "command line":

```sh
docker exec fleet-cmdb bin/rails service_credentials:create NAME="VM console" SCOPES=hosts:preregister,hosts:read EXPIRES_IN=90d
```

### Rotate (replace)

Before a credential expires (the row and a notice warn 14 days ahead), or whenever you want a new secret: **Replace** on its row. An expired credential can be replaced too, and the notice keeps naming it until you do: replacing it brings the tool's hosts back under the API. Revoking an expired credential instead leaves its hosts to the dashboard for good. Choose the new expiry, type a code, and copy the new secret. The new credential keeps the name and scopes, and manages every host the old one did at once (it inherits their lineage; the hosts do not change), so the tool keeps managing them. **The old secret stops working at once**, so give the tool the new one straight away. From a shell on the server:

```sh
docker exec fleet-cmdb bin/rails service_credentials:replace KEY_ID=svc_... EXPIRES_IN=90d
```

A different set of scopes means a new credential instead, which starts a lineage of its own: hosts made by the old one stay with its lineage, which no credential can act for once the old one is revoked, and are retired in the dashboard or with **Retire likely terminated hosts** once their VMs are gone.

### Revoke a leaked one

**Revoke** on its row, with a code: it stops working on the next request, whatever its expiry, including one that never expires. When the dashboard or Cloudflare Access cannot be reached, from a shell on the server (no code needed):

```sh
docker exec fleet-cmdb bin/rails service_credentials:revoke KEY_ID=svc_...
```

If the tool must keep its hosts, **Replace** works too: it revokes the leaked secret in the same step. Then check the audit log (filter **Actor type: Service credential**) for what it did. A credential with `hosts:reenroll` may have taken over a host: re-enroll that host's real VM with `fleet-agent install --reenroll` ([Re-enroll a host](#re-enroll-a-host-new-credential)).

### Read its last use

The list shows when and from which address each credential was last used. It is written at most every 5 minutes, and at once when the address changes, so use from an unexpected address shows straight away. Reads through the API are not in the audit log; every write and every credential change is, with the credential as actor and the operator who created it.

## Read the audit log

**Audit log** in the top bar lists every entry, newest first: who (an operator, a host, a service credential, or the system), what, on which host or object, and when (UTC), with the before and after values of edits. Filter by actor, action, host, and date range, or hide sign-ins; the filters are in the URL, so a filtered view can be bookmarked. A host's page shows its own entries, with **All entries for this host**.

Entries are never edited or deleted, by the dashboard or in the database (a trigger refuses it), and are kept regardless of the retention setting.
