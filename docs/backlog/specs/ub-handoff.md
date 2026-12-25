# UB-HANDOFF: The op-works image hand-off for Ubuntu 26.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

Added by the plan once-over (2026-12-07, refs #378). Blocked by UB-AGENT-EVIDENCE and UB-DEVIATIONS (review of #394), so the facts, codes and panels it documents are final. The owner decided that op-works builds the hardened Ubuntu images ("We can be opinionated as we will be building the hardened images in opworks"). The image is op-works' work, tracked in that repository; this issue writes down, in Fleet Security, what Fleet Security needs from it, so op-works can build to it and UB-ACCEPT can run on it. Documentation only.

## UB-S37: `docs/operations/ubuntu-image.md`

One page, linked from `docs/operations/README.md` and ADR 0036 section 9. For each baseline item B1 to B10 (ADR 0036 section 9), a row with:

- what op-works sets in the image (the kernel metapackage, the needrestart drop-in's path, which must end in `.conf`, and its content, the apt sources files, cloud-init's `preserve_sources_list`, purging snapd, unattended-upgrades left on), or at provision time for B4;
- the evidence Fleet Security reads (config fact or inventory field);
- the deviation code a host built otherwise shows.

*As built (#497, #498, #499; written with #404):* the codes are the ones `BaselineEvaluation::CODES` has, so B3 also has `security_source_missing` and the note `vendor_packages_untracked`, and B4 also has `pro_contract_expired`. B5 is judged on `auto_updates.enabled` alone: neither `auto_updates.installed`, nor the origins, nor `Automatic-Reboot` is part of the baseline's evidence. The page says so, and lists the other things the panel does not see.

It also says:

- **Ubuntu Pro is optional, ESM only** (B4 as amended by the owner on 2026-12-08, ADR 0036 [Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08)): "Ubuntu Pro allowed, ESM only: esm-infra and esm-apps both enabled; no Livepatch." op-works may attach Pro when it configures a VM, at provision time and never in the image, and then enables both `esm-infra` and `esm-apps`, with a root-only attach config file that lists the two and is deleted afterwards, never with the token on a command line (review of #516). It does not enable Livepatch: Livepatch ships only as a snap, and B7 purges snapd. A Pro VM with one ESM service shows `pro_services_incomplete`, naming the missing one, and its fixes from that pocket stay Needs attention; a VM with Livepatch shows `livepatch_active` (and `snaps_installed`). A VM without Pro matches the baseline too. How many VMs op-works attaches, and the free tier's machine limit, are op-works' concern.

- **Agent prerequisites.** The installer needs `curl` and `minisign` (install page). `minisign` is only in universe on 26.04 (UB-SPIKE), and the page says so: universe packages get security fixes only through Ubuntu Pro (ADR 0036 section 5), so op-works either keeps it, and its flaws show as Pro-only fixes, or removes it after the install, which the agent does not need again (self-updates verify signatures themselves, ADR 0018).
- **The agent's opt-in** through the operator API (pre-registration and the token, ADR 0033), as today for Debian.
- **Egress:** the VM and op-works reach the server's private agent hostname, never the dashboard's public name. The VM also reaches the Ubuntu archive or mirror, `raw.githubusercontent.com` during the agent's install (the release key and the certificate authority, ADR 0018 and 0024), an allow-listed vendor repository where a role uses one, and `contracts.canonical.com` and `esm.ubuntu.com` where Pro is attached. A mirror is named in `FLEET_UBUNTU_APT_HOSTS` (#499). The Fleet Security server, not the VM, reaches `security-metadata.canonical.com` (owner decision 4).
- **No secrets in the image:** no Pro token (U4), no agent credential. op-works attaches Pro at provision time from its own secret store; the token never appears in the image, a Fleet Security file, a log or an issue, and Fleet Security only reads the Pro client's public status file. **No copy of the attach token stays on the VM or in its VM metadata after attaching** (threat model U4): none in cloud-init user-data or vendor-data on disk (`/var/lib/cloud/`), in guestinfo or other hypervisor properties, in an attach-config file, or in shell history. The machine token the Pro client keeps under its `private/` directory is the only token left, and Fleet Security never reads it.
- **Debian images too** (owner decision 10): a Debian VM's package sources are checked against `server/config/baselines/debian-13.yml` (Debian's archive and the vendor repositories allow-listed for Debian), so op-works' Debian image and service roles keep to that list, or their hosts show `apt_sources_outside_baseline`.
- **The baseline files** `server/config/baselines/ubuntu-26.04.yml` and `debian-13.yml` are Fleet Security's (ADR 0036, decided here 11). A change op-works makes to the image's baseline changes that file in the same release, or every new host shows a deviation. **Whoever changes the op-works image opens the matching Fleet Security baseline PR, linked from the op-works PR** (owner, 2026-12-07, second round on #394). The vendor allow-list is Docker (`download.docker.com`) and PGDG (`apt.postgresql.org`) only, on both distributions (owner, the same day).
- **Checking a new image:** build one VM, enroll it, and read its Baseline panel and its compliance read (`GET /hosts/:id/compliance`): "Matches the op-works baseline", no deviation code, no `baseline_unknown` once the first config report and the first match are in (the match needs Ubuntu's advisory data on the server). If op-works attaches Pro, check one Pro VM too: the panel's Pro line starts "Ubuntu Pro: attached, esm-infra and esm-apps.", with no `pro_services_incomplete` and no `livepatch_active`; and op-works searches that VM's disk and its VM metadata for the attach token's value, printing only the names of matching files, and finds none.

No real hostnames or addresses: `vm-01.example.lan`, `mirror.example.lan`, 192.0.2.0/24.

## Test notes

`LANG=C.UTF-8 ruby docs/backlog/import.rb check` passes; every link resolves.

## Open questions

None for this document. Whether op-works opens its own issue for the image is the owner's call in that repository.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 5 (HWE kernels are a deviation) and 11 (the baseline file lives in Fleet Security).
