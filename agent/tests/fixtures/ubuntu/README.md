# Ubuntu 26.04 LTS agent fixtures (UB-SPIKE)

Captured on 2026-12-08 by `script/ub-spike/collect.sh` in an `ubuntu:26.04` container (Ubuntu 26.04.1 LTS). Hostnames, addresses and user names were scrubbed and none remain. How each was measured and what still needs a real VM: [`docs/operations/ub-spike-results.md`](../../../../docs/operations/ub-spike-results.md).

| File | What it is | Valid for |
|---|---|---|
| `collect/etc/os-release` | `/etc/os-release` (identical to `/usr/lib/os-release`) | `ID=ubuntu`, `VERSION_ID="26.04"`: the install preflight and `Ecosystems` mapping |
| `packages/dpkg-query-show` | The agent's `dpkg-query` format, 128 installed packages | Parsing Ubuntu version strings. It is a minimal container image's set, **not** a server VM's: no kernel, no systemd, no openssh, no needrestart |
| `evidence/apt/sources.list`, `evidence/apt/sources.list.d/ubuntu.sources` | The image's stock apt sources: the one-line file holds only comments, and the deb822 file enables `resolute`, `-updates`, `-backports` and `-security` with `main universe restricted multiverse` | The deb822 and one-line readers. Stock sources enable `-backports` and `multiverse`, which B3 does not allow |
| `facts/login.defs`, `facts/common-password` | Stock package files (`login.defs`, `libpam-runtime`) | The existing login and PAM readers (UB-FACTS). The other config facts' sources need a VM |

The kernel in the container was the Debian 13 host's, so no `uname -r` or kernel fixture is committed here.
