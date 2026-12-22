# Ubuntu 26.04 LTS fixtures (UB-SPIKE)

Collected on 2026-12-08 by `script/ub-spike/collect.sh` and the UB-SPIKE pull request. What each file is, how it was measured and what it is valid for: [`docs/operations/ub-spike-results.md`](../../../../docs/operations/ub-spike-results.md).

## Canonical's data: `osv/` and `vex/`

These files are adapted from Canonical's Ubuntu Security Notices data, as published at <https://security-metadata.canonical.com/osv/osv-all.tar.xz> and <https://security-metadata.canonical.com/vex/vex-all.tar.xz> on 2026-12-08 (`Last-Modified: Tue, 08 Dec 2026 06:58:36 GMT`), the same data as <https://github.com/canonical/ubuntu-security-notices>.

- **Copyright** Canonical Ltd.
- **Licence:** [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/) (CC BY-SA 4.0), as that repository's `README.md` and `LICENSE` state. The tarballs have no `LICENSE` of their own.
- **Changes made:** in `osv/`, `UBUNTU-CVE-2015-7837`, `UBUNTU-CVE-2016-9843` and `LSN-0122-1` keep only their `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` entries, and the two CVE records also their first `Ubuntu:24.04:LTS` entry (`LSN-0122-1` has none); the other five records are unchanged. `UBUNTU-CVE-2026-106571` (`imagemagick` named only under `Ubuntu:Pro:26.04:LTS`, fixed in `esm-apps`) and `UBUNTU-CVE-2009-3560` (`swish-e` named only under Pro with no fix, beside three standard sources) were added for UB-MATCH on 2026-12-14, from the same repository's `osv/cve/` at commit `3d5ca8f9` (both last modified before 2026-12-08, so as in the archive above), keeping only their `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` entries. In `vex/`, each document keeps only the statements that name 26.04 (purl `distro` `resolute` or `esm-apps/resolute`), and in them only the `arch=source` and `arch=amd64` products of 26.04 and of 24.04 (`noble`). The JSON was re-indented. No text was changed.
- These adapted files are shared under the same licence, CC BY-SA 4.0, not under the repository's MIT licence (see the repository's `NOTICE`). The owner approved committing them on 2026-12-08.
- The vulnerability descriptions inside them come from the CVE List (and, for kernel CVEs, kernel commit messages), which Canonical redistributes; CVE List text is used under the [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse).

## Our own captures

`kernel/archive-binaries.tsv` (from the apt index files of an `ubuntu:26.04` container) and the Ubuntu version pairs (from the OSV data and the container's packages, ordered by 26.04's `dpkg --compare-versions`; UB-PROFILE moved them into the dpkg corpus, [`../dpkg/compare-versions.tsv`](../dpkg/compare-versions.tsv)) are facts we gathered, under the repository's licence.
