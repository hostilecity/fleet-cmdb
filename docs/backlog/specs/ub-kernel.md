# UB-KERNEL: Triage Ubuntu kernels, their module packages and headers

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Decided by the owner 2026-12-07; design accepted** in [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md) (DEC-36, [FR-S.7](../../requirements.md#fr-s7-supported-distributions-and-the-op-works-baseline-dec-36)). Milestone "Ubuntu 26.04 LTS", no gate. The owner took ADR 0036's decisions 1 to 16 and approved its 11 defaults and the plan once-over's on 2026-12-07, so nothing in it awaits the owner's OK.

## UB-S10: The `Ubuntu` applicability family

`config/triage_applicability.yml` gains `Ubuntu:` (the loader is keyed by family already, VT-S05):

- `kernel.source: linux`.
- `kernel.image`: `linux-image-<release>`, `linux-image-unsigned-<release>` and `linux-image-uc-<release>` (a second signed image, UB-SPIKE). The release is what `uname -r` prints (`7.0.0-22-generic`), and the flavour is its last part (`generic`). The exact pattern is written from UB-SPIKE's listing, with the release group **starting with a digit**, as Debian's `KERNEL_IMAGE = /\Alinux-image-\d/` does: otherwise `linux-image-uc-7.0.0-48-generic` would parse as release `uc-7.0.0-48-generic`, which never equals `uname -r`, and I1 would make its findings Ignorable. A spec pins it.
- `kernel.compare: dpkg`.
- **`kernel.companions` (new, optional per family):** patterns with a `release` group for packages that carry the code of one kernel release besides its image: `linux-modules-<release>`. UB-SPIKE found no `linux-modules-extra-*` for 26.04 amd64 (2026-12-08, `cmdb/spec/fixtures/ubuntu/kernel/archive-binaries.tsv`); the companions of a running kernel as installed are confirmed on a VM (UB-SPIKE's VM half). Debian's family has none. The loader checks the column like the others.
- `no_runtime_code.linux`:
  - `linux-libc-dev`;
  - `linux-headers-*`;
  - the flavour metapackages, which have no version in their names;
  - debug symbols;
  - nothing else without a reason in the file's comment. `linux-tools-*` and `linux-cloud-tools-*` hold userspace programs and are **not** listed, so their findings are triaged as ordinary packages.
- **The classification of every binary** in UB-SPIKE's `linux` and `linux-signed` listing (`cmdb/spec/fixtures/ubuntu/kernel/archive-binaries.tsv`; it includes a second signed image, `linux-image-uc-<release>`, `linux-lib-rust-<release>`, and `bpftool`, whose version `7.7.0+7.0.0-48.48` is not its source's) goes in the PR as a table: image, companion, no runtime code, or ordinary package, each with its reason. The owner gives an OK, as for #270's Debian list.

**Done in UB-MATCH (#383), which adds Ubuntu's `linux-signed` row** ([ub-match.md](ub-match.md), "Re-match supersession"): the note below is kept as the requirement it met. **Must fix with Ubuntu's `signed_sources.yml` rows: re-match supersession** (review of #420). A re-match after a `signed_sources.yml` change (`EvaluationRun::Advisories.matching_scope`, `bin/rails vulnerabilities:rematch`) is keyed by ecosystem, and `covers?` needs one run's keys to cover every key of the other. Imports are per feed, so a scope naming both `Debian:13` and `Ubuntu:26.04:LTS` is never superseded by one feed's import: a failed one stays failed on Data sources until someone re-runs it. UB-PROFILE limits the scope to profiles whose family has any row in the table, which is only `Debian:13` today. Once this issue adds Ubuntu's `linux-signed` row, that coarse rule makes every re-match span both families, even `SOURCES=shim`, which only Debian maps. This issue must:
- narrow the scope to the profiles whose family's table maps something to the given sources (`SignedSources.sources(profile).intersect?(sources)`), with a fallback for a source no row maps (a row just removed), since `matching_scope` returning nil would make the rake task call `start!` with nil;
- state, in the spec and the run's code comment, that a scope spanning both families is superseded only by a later re-match, never by an import;
- add specs for a Debian-only, a Ubuntu-only and a two-family re-match, each superseded as stated.

## UB-S11: Rules

- **I1** covers a companion whose release is installed but not running, as it covers an image.
- **K1 and K2** for a companion of the running release take the image's fix and **the image's work item**. VT-M4 counts "install the new kernel" and "reboot" once per kernel, so module packages add no work. Their findings show the same reason as the image's.
- **An unknown running kernel:** a `kernel_version` that matches no installed image of a known source (an HWE series not yet in the tables, a cloud flavour, a source `signed_sources.yml` does not map) gives no kernel rule. Those packages are triaged as ordinary, never Ignorable, and the host gets `kernel_not_matched`. It is a column of the host's evaluation, shown on the Vulnerabilities tab ("This host runs a kernel this server does not recognise; its kernel findings may be incomplete") and returned as a host caveat by the compliance read (UB-DEVIATIONS adds it to the contract).
- Livepatch is not credited (ADR 0036, decided here 3), also on a Pro host: Ubuntu Pro is allowed since 2026-12-08, ESM only, and Livepatch stays outside the baseline ([Amendment 1](../../decisions/0036-ubuntu-2604-lts.md#amendment-1-ubuntu-pro-allowed-esm-only-owner-2026-12-08)). Kernel findings and reboot-needed stay until the new kernel boots.
- **The kernel fix note** (review of #394). `HostVulnerabilitiesHelper#kernel_fix_note` decides which package rows get "a kernel fix comes in a new package … then remove this old image" from a hard-coded `KERNEL_IMAGE = /\Alinux-image-\d/`, on the host tab and the package page. It reads the applicability table instead: the host's family's `kernel.image` and `kernel.companions` patterns, so a Ubuntu `linux-modules-<release>` companion, which keeps its findings until removed as an old image does, gets the note (worded for a module package), and a metapackage never does. Debian's rows are unchanged (spec).
- **The views** (`kernel_not_matched` on the Vulnerabilities tab, the note's words) follow the approved mockups (UB-MOCKUP, which blocks this issue).

## Test notes

- Specs over UB-SPIKE's listing:
  - a host running 7.0.0-22 with 7.0.0-28 installed (K1 on the image and its modules; one reboot work item);
  - no newer image installed (K2);
  - a companion of 7.0.0-28 while 7.0.0-22 runs (I1);
  - headers (I2);
  - tools (ordinary);
  - an unknown flavour (no kernel rule, `kernel_not_matched`).
- Debian's kernel specs pass unchanged.

## Open questions

- **The owner's OK on the classification table** in the PR: every 26.04 binary built by `linux` and `linux-signed`, as image, companion, no runtime code, or ordinary package, each with its reason, as #270's Debian list had ([ADR 0036 section 6](../../decisions/0036-ubuntu-2604-lts.md#6-kernel)). The issue is not done without it.

ADR 0036 defaults this issue builds on (decided by the owner 2026-12-07): decided here 3 (Livepatch is not credited: K1 and K2 still ask for the reboot) and 5 (an HWE kernel the tables do not know gets `kernel_not_matched`).
