# CIS-aligned rules: the starter set, adding, and tuning

The server checks each host's configuration against rules that are data, not code ([DEC-12](../decisions/0012-rule-condition-format.md)). The rule format is in [docs/api/rules](../api/rules/README.md). This guide covers the starter set that ships with the server, how to add or tune a rule, and the licensing rules every change must follow ([DEC-10](../decisions/0010-cis-rules.md)).

Passing the rules makes a host **CIS-aligned**. The product never says "CIS compliant": say "passes N of M checks".

## The starter sets

There is one file per distribution and release, and each carries `platforms` (see "Several distributions" below):

| File | For | Rules | Keys | References |
|---|---|---|---|---|
| `server/config/rules/debian-13.yml` | Debian 13 (DEC-01) | 71 | as below, such as `ssh-root-login-off` | CIS Debian Linux 13 Benchmark v1.0.0 |
| `server/config/rules/ubuntu-26.04.yml` | Ubuntu 26.04 LTS (DEC-36) | 73 | `ubuntu-2604-` and the Debian key, such as `ubuntu-2604-ssh-root-login-off` | CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0 |

Each rule applies to its own release only, so a Debian host shows every Ubuntu rule as not applicable, and the reverse; not applicable rules are left out of the pass rate, which therefore does not change when the other file is imported.

`debian-13.yml`'s 71 rules for Debian 13 (DEC-01). They cover the fact areas in the fact manifest:

- **SSH server**: root login, empty and password logins, host-based trust, `.rhosts`, user environment, PAM, attempt and session limits, login grace time, log level, banner, keep-alives, weak ciphers, key exchange methods, and MACs, forwarding, and access to `sshd_config`.
- **Login and password policy**: password age limits and warning, the hashing method in `login.defs`, locking inactive accounts, default umask, and `pwquality` length, credits, character classes, and repeats.
- **Local users**: only root has user id 0.
- **Firewall and automatic updates**: a host firewall is enabled, and security updates install automatically.
- **File permissions**: `passwd`, `group`, `shadow`, and `gshadow` and their backups, `sudoers`, `grub.cfg`, `crontab` and the cron directories, and the login banners.
- **Services**: cron, auditd, AppArmor, and the journal run; mDNS, printing, SNMP, DHCP, NFS, rpcbind, Samba, FTP, web servers, telnet, and rsh do not.

Import them on a running server. Importing the Ubuntu file on a Debian-only fleet costs almost nothing (below):

```sh
bin/rails rules:import FILE=config/rules/debian-13.yml
bin/rails rules:import FILE=config/rules/ubuntu-26.04.yml
bin/rails rules:list
```

**What a release file costs on the hosts it is not for** (#406, [UB-CIS-SKIP](../backlog/specs/ub-cis-skip.md), ADR 0036 section 7). The evaluator stores no result where a rule cannot apply to the host's operating system (its `applies_to` names another distribution or release), and writes no history for it. Every page and the operator API work those results out from the host's os instead, so a Debian host still shows each Ubuntu rule as not applicable, and every count and pass rate is what it was. So each release file costs, on the hosts of other releases:

- no `cis_results` or `cis_result_changes` rows, and no evaluation work beyond reading the host's os;
- a chunk is sized by the rules one platform can have (73 with both starter files, so 13 hosts a chunk), not by every rule.

On a Debian host's Configuration tab, the rules for other systems are neither counted in the result chips nor listed unless asked for: the note beside the chips says how many there are, with a link to show them ("Show the 73 rules for other systems"), and a filter that only they match offers them.

On the rules list, a rule's hosts are counted from their platform: Not applicable only where the host's os cannot match the rule. A host the rule can apply to that has not been evaluated for it yet (a new rule, a widened `applies_to`, a run not finished or failed) is "Not evaluated yet", and while any are left the list never says the rule passes on all hosts.

When a host's os changes (or a rule's `applies_to` is edited), the rows that no longer apply are deleted, and the history keeps a change to not applicable only where the host had a real result (pass, fail, or not readable). The figures, measured at 100,000 hosts, are in #412 and ADR 0036 (`script/benchmark/ub_cis_skip.rb` reproduces them).

Or, in the dashboard, open **Rules**, then **Import rules file**: the file is checked as a whole and previewed (what it would add, change, enable or disable, leave unchanged, and the rules it does not list) before anything is written. The server keeps the uploaded file for 15 minutes so **Apply import** applies exactly what was previewed; if any rule changed in the meantime, nothing is applied and the file is previewed again.

Every rule in the file omits `enabled`, so new rules start enabled and a re-import never re-enables a rule you disabled. **It does replace an edit you made in the dashboard** to a rule the file lists: the file's version becomes a new version, and yours stays in the rule's history. The preview shows such rules under **Changed**, so look there first. Importing re-evaluates every host's latest config snapshot; no agent is contacted (P2-S06).

The DHCP rule reads one systemd unit, `isc-dhcp-server.service`, and its title names it (another DHCP server, such as Kea or dnsmasq, is not seen). The two SSH forwarding rules read `X11Forwarding` and `AllowTcpForwarding` as `sshd -T` reports them. `DisableForwarding yes` also stops forwarding, but `sshd -T` still reports those two settings, so set them as well. These rules' titles and remediations were made precise in DEB-CIS-WORDING (#397): importing the updated file gives each of them a new version and re-evaluates only them.

The FTP, print and SNMP rules likewise read one unit each, `vsftpd.service`, `cups.service` and `snmpd.service`, and since DEB-CIS-SERVICE-TITLES (#411) their titles name it and their remediations say what is not seen (another FTP or print server or SNMP agent, and `cups.socket`). Importing the updated file gives those three rules a new version and re-evaluates only them.

### Telnet and rsh servers

The telnet and rsh rules of both files read `services.telnet_rsh_servers`: which of five server packages dpkg has on the host, and whether `telnet.socket` or `rsh.socket` is active or enabled (#496). Until then they read the two units only, which no package of either system has, so they passed on a host that ran such a server under an inetd.

| Package | Debian 13 | Ubuntu 26.04 LTS |
|---|---|---|
| `inetutils-telnetd` | in 13 | in 26.04 (universe) |
| `telnetd` | in 13, a transitional package for the one above | the same |
| `telnetd-ssl` | in 13 | in 26.04 (universe) |
| `rsh-server` | not in 13; in 12 | not in 26.04; in 22.04 |
| `rsh-redone-server` | not in 13; in 12 | not in 26.04; in 22.04 and 24.04 |

**What this rests on.** Each distribution's own indexes, read on 2026-12-22: `Packages` (names, `Provides: telnet-server` and `rsh-server`) and `Contents` (every path that ends in `telnetd`, `rshd`, `rlogind` or `rexecd`, and every telnet, rsh or rlogin unit). Debian's were read by apt and apt-file in the `debian:13` (13.8) and `debian:12` images on a CI runner, with security and updates; Ubuntu's from archive.ubuntu.com, with updates and security. The rsh rules name packages of earlier releases because an upgraded host can still have one.

The two units still count because somebody can have made one for a server from elsewhere, and the rules caught that before.

**Not seen:** a server from anywhere else that no such unit starts, and `mactelnet-server` (in both systems), which serves MikroTik's MAC-Telnet, another protocol. Nor is `busybox-static`, whose one program includes a telnet server among its tools on both systems (`busybox` itself does not): having it does not mean that anything runs it.

**To apply the new rules:**

1. Deploy the server, then update the agents. An agent from before this fact reports it as `unsupported`.
2. Import both files again (`bin/rails rules:import`, or **Rules**, **Import rules file**). Until then the old versions stay in force and keep passing.

The import gives these rules a new version under the same keys, so a disabled rule stays disabled and history is kept. The hosts are evaluated again at once. A host whose last report does not have the fact goes from pass to **not readable**, which lowers its pass rate, until its updated agent reports (at startup, then every 6 hours). Then the rule passes or fails.

Some rules depend on what a host is for. A web server runs Apache or nginx, and a file server runs NFS or Samba. On such hosts, disable the rule rather than editing it to pass. (Disabling one rule for some hosts only is not supported yet; disabling is fleet-wide.)

Two areas have no rule yet, because a rule inspects one fact and these need two:

- **Time synchronisation**: chrony or systemd-timesyncd, whichever the host uses.
- **The firewall in use**: ufw, nftables, or firewalld.

`firewall.enabled` covers the second in part.

### Ubuntu 26.04 LTS

`ubuntu-26.04.yml` has a rule for each Debian rule, on the same fact, with the section the Ubuntu benchmark gives it (UB-CIS, UB-S19). Where the two benchmarks agree, the condition is the same. What differs:

- **ufw.** The Ubuntu benchmark's firewall section covers ufw only, so two more rules check that the firewall the agent finds is ufw (`firewall.backend`) and that `ufw.service` is enabled and running. Ubuntu runs that unit with ufw off too, so `ubuntu-2604-ufw-service` reads less than the recommendation for the service asks and cites section 4.1. ufw is on when `ubuntu-2604-firewall-ufw` and `ubuntu-2604-firewall-enabled` both pass. `firewall-enabled` still passes for any enabled firewall. A host that uses nftables on purpose fails the two ufw rules: disable them.
- **MACs.** The benchmark also counts `umac-128-etm@openssh.com` as weak, so the MAC rule lists it, and a host on OpenSSH's stock MAC list fails until `MACs` is set.
- **Forwarding.** The benchmark asks for `DisableForwarding yes`, which the manifest does not report. The X11 and TCP forwarding rules read `X11Forwarding` and `AllowTcpForwarding`, which `sshd -T` reports as set even when `DisableForwarding` is on, so the remediation says to set both.
- **sudo-rs**, the default `sudo`, reads `/etc/sudoers` as classic sudo does, so the sudoers permission rule applies as it is.
- **SSH socket activation.** `ssh.service` can read `disabled` while `ssh.socket` starts SSH. No rule reads an SSH unit's state; the `sshd.*` facts are what sshd's configuration gives, the same either way, before the first connection too (UB-FACTS). On both systems, options outside that configuration make them not readable, and so does an sshd that another unit starts; one started by hand is not seen: [Options outside sshd's configuration](agent-config-facts.md#what-each-fact-is-read-from).
- **Wording that names a unit.** The DHCP rule says exactly what it reads (the ISC server's unit), because a Kea server is not seen. It therefore cites section 2.1, not the recommendation for Kea, whose check it does not make. The telnet rule cited 2.1 for the same reason until it read packages (#496); it now cites 2.1.16. It is stricter than that recommendation, which lets the package stay where another one needs it.
- **Password complexity.** `ubuntu-2604-password-complexity` requires `minclass` 4, as the Debian set does. The benchmark leaves the number of character classes to site policy, so this rule is stricter than it.

**On a stock server** (Ubuntu's cloud image, measured by UB-SPIKE and checked in `spec/rules/ubuntu_2604_stock_host_spec.rb`), 45 rules pass, 20 fail and 8 are not readable. Two results need reading with care:

- `ubuntu-2604-ufw-service` **passes while ufw is off**: 26.04 enables `ufw.service` whether or not ufw is. `ubuntu-2604-firewall-enabled` reads ufw's own setting and fails on the same host, so keep both on. The rule's title says so, and it counts as partial (below).
- `ubuntu-2604-default-umask` and the seven `pwquality` rules are **not readable** until the image sets `UMASK` in `/etc/login.defs` and installs and configures `libpam-pwquality`: the stock system states neither.

**Profile.** 64 of the 73 rules map to a Level 1 Server recommendation, `ubuntu-2604-firewall-ufw` among them. The other nine are marked with a comment in the file:

- **Level 2 Server:** `ubuntu-2604-auditd-running` and `ubuntu-2604-password-min-age`.
- **Ours, beyond the benchmark:** `ubuntu-2604-ssh-password-login-off`, `ubuntu-2604-firewall-enabled`, `ubuntu-2604-automatic-updates`, `ubuntu-2604-sudoers-access`, and `ubuntu-2604-rsh-not-in-use`. No recommendation makes these checks, so each cites the section it belongs to (5.1, 4, 1.2.2, 5.2, 2.1). They are our requirements, not CIS's.
- **Partial:** `ubuntu-2604-ufw-service`, which cites 4.1, and `ubuntu-2604-dhcp-server-not-in-use`, which cites 2.1 (above).

The Level 2 and our own rules are kept because `debian-13.yml` has the same rules. Disable them for a set limited to the benchmark's Level 1 Server recommendations.

**Not yet covered.** Recommendations that need a fact the manifest does not have are listed in the pull request that added the file (#390's), as candidates for new facts ([config-facts.md](config-facts.md)).

## Adding a rule

1. **Pick the fact** from the manifest (`GET /api/v1/manifest/config`, or `server/config/fact_manifest.yml`). If the fact you need is not there, add it first: see [config-facts.md](config-facts.md).
2. **Give it a key** that is lower case with hyphens, such as `ssh-max-auth-tries`. Never reuse a key for another rule, because results and history are kept by key.
3. **Write the condition** with the operators in [docs/api/rules](../api/rules/README.md#a-rule). Quote `yes`, `no`, `on`, and `off`, because YAML reads them as booleans. For a file or unit that may not exist, wrap the condition in `any: [{ absent: true }, ...]` if a missing file is fine.
4. **Write the title and remediation in your own words** (see "Licensing" below). The title is a short statement of the good state ("SSH does not accept logins as root"), not an instruction. The remediation says what to change and how to apply it.
   - A rule inspects one fact, so the title claims only what that fact shows. For example, "SSH password authentication is off", not "SSH accepts keys only", which also depends on keyboard-interactive and public key settings.
   - When the setting is only part of the story, the remediation says what else to check. For example, `ENCRYPT_METHOD` in `login.defs` is not what PAM uses for passwords changed with `passwd`.
5. **Set `reference`** to the benchmark section as a pointer only: `CIS Debian Linux 13 v1.0.0 5.1.21`, or `CIS Ubuntu Linux 26.04 LTS v1.0.0 5.1.22`. If no single section matches, name the section the rule belongs to, such as `CIS Debian Linux 13 v1.0.0 2.1`.
6. **Add fixtures**: give the rule a passing and a failing value in the fixtures file of the same name under `server/spec/fixtures/cis_rules/`, plus edge cases under `also_pass` and `also_fail`. Choose the values by hand, as a host would report them, so a wrong condition fails its own test.
7. **Run the specs**: `bundle exec rspec spec/rules`. The spec checks four things:
   - the file validates and imports;
   - every rule has fixtures that are valid values for its fact;
   - every rule passes and fails as its fixtures say;
   - the wording rules below are followed.

## Tuning a rule

Edit the rule in the file and import it again, or edit it on its page in the dashboard (**Edit**, then **Preview the effect**, which lists the hosts whose result would change, then **Save**). A rule with one comparison is edited as an operator and an expected value; any other condition is edited as YAML or JSON text, with the same checks as an import. A changed condition, title, severity, or remediation becomes a new version of the rule: old versions stay readable, results name the version that produced them, and the change is audited with before and after values. Then every host is re-evaluated. Change the fixtures with the rule.

To keep your own thresholds without editing the shipped file, keep a copy of the file and import that instead. Keys that the copy no longer lists stay as they are unless you import with `DISABLE_MISSING=1`.

## Several distributions: `platforms` and `DISABLE_MISSING`

A rule file's `platforms` header says which systems it covers ([format](../api/rules/README.md#platforms)). With `DISABLE_MISSING=1` (or "Disable rules this file does not list" in the dashboard), an import disables only missing rules that lie entirely within the file's platforms (UB-S20):

- importing `ubuntu-26.04.yml` this way never disables a Debian rule, and importing `debian-13.yml` never disables an Ubuntu one;
- a rule whose `applies_to` has an entry with no `versions` ("every release"), or names another distribution, is never disabled by such an import; the preview lists it as outside the file's platforms, left enabled;
- a file's own rules must all lie within its `platforms`, or the file is refused as a whole (a problem at `/platforms`), whatever the option: a header copied from another file must not let it disable that file's rules;
- with `debian-13.yml`'s header, `DISABLE_MISSING=1` no longer disables your own Debian rules that apply to every release or to another release (Debian 12): they are outside its platforms and are left enabled. Disable them by hand, or import a file whose `platforms` covers them;
- a file without `platforms` keeps the old behaviour (every missing rule) while all stored rules and the file name one distribution. That includes disabling across releases of that distribution, since only scoped files are limited to their releases. Once there are rules for more than one, that import is refused, with the reason in the preview, and nothing is written. Add `platforms` to your copy, or import it without `DISABLE_MISSING`.

## The rules list's fleet counts

The rules list and a rule version's page read each rule's counts across the fleet from tables the database keeps as results change ([ADR 0037](../decisions/0037-per-rule-fleet-counts.md), #415): triggers append plus-or-minus counts whenever a result is written or a host joins or leaves the fleet, changes operating system, or sends its first config report, and `CisRuleCountsFoldJob` adds them up every minute. The pages add the ones not folded yet, so they are never behind the results.

**Every day at 5:23** `CisRuleCountsReconcileJob` heals the counts in either direction (review of #424):
- it syncs any host whose key is out of date;
- in one snapshot, it adds what the counts lack or takes away what they have too much of, compared with a count from every result;
- it reports any correction to the log and Sentry (`source: cis_rule_counts`).

So drift, from a write the triggers did not see, lasts at most a day. It reads every result once: about 6 to 8 s at 100,000 hosts on an idle server (12 s under load), and about a minute at a million. Out-of-date hosts that stay locked past 2 s are left for the next night. If a backfill is still pending, it enqueues the backfill job again instead, and logs a warning.

```sh
bin/rails rules:check_counts      # compares the counts with a count from every CIS result, in one snapshot; exits 1 and lists any that differ
bin/rails rules:reconcile_counts  # heals them now, as the daily job does
bin/rails rules:rebuild_counts    # forgets the counts and counts every host again from its results
bin/rails rules:backfill_counts   # finishes counting the hosts the upgrade's backfill (or a rebuild) has not reached
```

**When to reconcile or rebuild.**
- After anything that wrote results, hosts, inventories or config reports with triggers off (`session_replication_role = replica`, `pg_restore --disable-triggers`, rows copied by hand), or when `check_counts` finds a difference, reconcile, or wait for the night's run.
- Rebuild only after a load that rewrote much of the fleet.
- A count below zero is drift too. The pages then count from the results on their own until it is healed, and it is reported, at most once every 15 minutes per process.

**While a rebuild or the upgrade's backfill runs**, the pages count from the results as before (seconds at 100,000 hosts). Two backfills, or a rebuild and a running backfill, share one cursor, so neither ends the other early.

**A rebuild locks the count tables while it empties them.** The nightly reconcile holds the backfill's cursor table for its whole recount, so a rebuild started then gives up after its tries, and says so; run it again afterwards. It waits at most 2 s for them and tries 5 times, so evaluations and agent reports never queue behind it for longer. If they stay busy it changes nothing and says so. Once it has the lock, evaluations and agent reports wait about a second at 100,000 hosts. The counting itself is in batches of 200 hosts.

**Bulk SQL writes of results must not run during a backfill or rebuild** (they can only be counted once their host has a key row; app writers are safe). The reconcile heals one that did. A backup restored with `ops/backup/restore.sh` holds the counts as they were, matching the rest of the dump, so it needs no rebuild; `check_counts` confirms it. `TRUNCATE` of the tables they are built from or kept in is refused.

## Licensing (DEC-10)

CIS Benchmarks are licensed CC BY-NC-SA 4.0, and CIS's terms for non-members restrict derivative works, reposting, and claiming a compliance level. The repository is public. So, for every rule:

- **Write everything in your own words.** Nothing is copied from a CIS document: not titles ("Ensure ..."), audit steps, rationale, impact, or remediation text. Describe the setting and how to fix it as you would to a colleague.
- **Section numbers are pointers only.** A reference names the benchmark and section, nothing more.
- **Facts, not text.** Configuration values (`PermitRootLogin no`, a file mode, a list of weak algorithm names) are technical facts about the software, not CIS text.
- **Say "CIS-aligned"**, never "CIS compliant", in the rules, the dashboard, and the docs. A spec checks the repository for the claim.
- **Review it in the PR**: each pull request that adds or changes rules records the review against DEC-10. If there is any doubt about a rule, keep it out of the repository and import it at runtime instead.

This is not legal advice; DEC-10 records the decision and its open question.
