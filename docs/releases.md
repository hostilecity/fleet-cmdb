# Agent releases

How agent releases are built, signed, published, and verified, and how the release key is handled ([P1-PACKAGING](backlog/specs/p1-packaging.md), [ADR 0018](decisions/0018-signed-agent-updates.md), signature format in [ADR 0021](decisions/0021-release-signature-format.md)). The workflow is `.github/workflows/agent-release.yml`.

## What a release is

A release is a GitHub release for a tag `agent-v<version>`, for example `agent-v1.2.0`, with four assets:

| Asset | What it is |
|---|---|
| `fleet-agent-<version>-x86_64-unknown-linux-musl` | The static binary ([DEC-01](decisions/0001-fleet-profile.md)) |
| `fleet-agent-<version>-x86_64-unknown-linux-musl.manifest.json` | The manifest: what the binary is |
| `fleet-agent-<version>-x86_64-unknown-linux-musl.manifest.json.minisig` | The manifest's signature |
| `SHA256SUMS` | `sha256sum` lines for the binary and the manifest |

`<version>` is strict [SemVer](https://semver.org/) without build metadata (`1.2.0`, `1.3.0-rc.1`), chosen when the release is started and compiled into the binary, so it is what `fleet-agent --version` prints. `version` in `agent/Cargo.toml` is only what development builds report; a release does not change it. A version with a pre-release part is published as a GitHub pre-release.

### The manifest

One line of JSON, written by `agent/scripts/release-manifest.sh`:

```json
{"format":"fleet-agent-release-manifest/1","version":"1.2.0","target":"x86_64-unknown-linux-musl","sha256":"<64 lowercase hex digits>","size":3357672}
```

| Field | Rule |
|---|---|
| `format` | Exactly `fleet-agent-release-manifest/1`. A change to the fields means a new format, which older agents refuse |
| `version` | Strict SemVer, no build metadata, at most 64 characters |
| `target` | `x86_64-unknown-linux-musl`, the only target |
| `sha256` | SHA-256 of the binary, 64 lowercase hexadecimal digits |
| `size` | Size of the binary in bytes, 1 to 64 MiB |

No other field is allowed. The signature covers the exact bytes of the file, so the manifest is never re-serialised: agents verify the bytes they downloaded, then parse them.

### The signature

The manifest is signed with [minisign](https://jedisct1.github.io/minisign/): Ed25519 over the BLAKE2b-512 hash of the file (minisign's default, pre-hashed mode), plus a second Ed25519 signature over the first one and the *trusted comment*, so the comment (`fleet-agent <version> <target> release manifest`) cannot be altered either. The `.minisig` file is minisign's standard four-line format, and the public keys are minisign's standard `.pub` files. minisign's legacy, not pre-hashed, mode is refused, and so is every algorithm but Ed25519, such as minisign 2's post-quantum SLH-DSA; the agent's refusal names the algorithm. Why minisign rather than another format: [ADR 0021](decisions/0021-release-signature-format.md).

### What an agent accepts

The agent code is `agent/src/release/`; the updater (`agent/src/update/`, P1-AGENT-UPDATE) and `fleet-agent verify-release` both use it. A release is accepted only if, in this order:

1. the signature file is at most 4 KiB, and the signature verifies against one of the release public keys built into the agent (below), each of which is tried;
2. the manifest then parses and follows every rule in the table above;
3. the binary has exactly the manifest's size and SHA-256.

Nothing in the manifest is used before its signature has verified. The updater also refuses any version not newer than the running one ([ADR 0018](decisions/0018-signed-agent-updates.md)).

**Freshness is not covered (known limit).** A signed manifest never expires. The no-downgrade rule stops an older release being pushed, but nothing in the release stops someone who controls what an agent is offered from holding back a newer release (a freeze), or from offering a release that has since been withdrawn. A signature cannot be revoked, so a bad release is withdrawn by publishing a higher version. This is acceptable while the server that chooses rollouts is trusted (ADR 0018). Expiring, signed release metadata, as in TUF, is the fix to revisit before agents trust more than one operator's servers.

## Verifying a download by hand

**Where it was built:** every release binary has GitHub build provenance (SLSA), showing the workflow run and commit that built it:

```sh
gh attestation verify fleet-agent-1.2.0-x86_64-unknown-linux-musl --repo hostilecity/fleet-cmdb
```

The provenance names the repository as it was called when the release was built, and `gh` compares the names. So releases built before the repository is renamed to `fleet-security` ([ADR 0038](decisions/0038-fleet-security.md)), 0.2.0 and older among them, always verify with `--repo hostilecity/fleet-cmdb`; releases built after it verify only with `--repo hostilecity/fleet-security`.


With an agent you already trust (it checks against the keys built into it, and changes nothing):

```sh
fleet-agent verify-release \
  --manifest fleet-agent-1.2.0-x86_64-unknown-linux-musl.manifest.json \
  --signature fleet-agent-1.2.0-x86_64-unknown-linux-musl.manifest.json.minisig \
  --binary fleet-agent-1.2.0-x86_64-unknown-linux-musl
```

It exits `0` and prints the version, the key that signed it (`current` or `next`), and the binary's SHA-256; `1` with the reason if anything does not match; `2` on a usage error. Without an agent, use minisign and the public key from `agent/release-keys/current.pub` in this repository, at the release's tag, then the checksum in the manifest minisign has verified:

```sh
curl -fsSL -o fleet-release-key.pub https://raw.githubusercontent.com/hostilecity/fleet-cmdb/refs/tags/agent-v1.2.0/agent/release-keys/current.pub
minisign -V -p fleet-release-key.pub -m fleet-agent-1.2.0-x86_64-unknown-linux-musl.manifest.json -o \
  | sed -n 's/^{"format":"fleet-agent-release-manifest\/1","version":"1\.2\.0","target":"x86_64-unknown-linux-musl","sha256":"\([0-9a-f]\{64\}\)","size":[0-9]*}$/\1  fleet-agent-1.2.0-x86_64-unknown-linux-musl/p' | sha256sum -c
```

This is the check the install page's commands make on a new VM ([install-agent.md](operations/install-agent.md#install-one-vm-approved-in-the-dashboard), #181), with the files under their release names. `SHA256SUMS` alone only shows the download is complete; the signature shows it is a release. `fleet-agent verify-release` cannot vouch for itself: it runs the binary it checks, so use it only from an agent you already trust.

## Release keys

### Where they are

| What | Where | Who can read it |
|---|---|---|
| Current public key | `agent/release-keys/current.pub`, compiled into the agent | Everyone |
| Next public key | `agent/release-keys/next.pub`, compiled into the agent | Everyone |
| Current private key (encrypted) and its password | The `release` environment's secrets `AGENT_RELEASE_SIGNING_KEY` and `AGENT_RELEASE_SIGNING_KEY_PASSWORD` | Only the `sign` job, after the owner approves the run |
| Backups of both private keys (encrypted) and their passwords | Offline, with the owner (for example a password manager plus an offline copy) | The owner |

The keys in the repository today, to compare by hand (a key ID is chosen when the key is made, so compare the whole public key, not only the ID). IDs are written as minisign 0.12 and later print them, and as the install page shows them: 16 uppercase hexadecimal digits. minisign 0.11 drops leading zeros, so it prints an ID that starts with `0` with fewer digits:

| Key | ID | Public key |
|---|---|---|
| current | `7E51EF010B459985` | `RWSFmUULAe9RfnlQTNeEW6nsdcGfhgNJPuipo3oDnhdS+7UrsuOUg1WL` |
| next | `E23D49AE6F91A17B` | `RWR7oZFvrkk94qBZYEVnm1cgefAWGIpPGSGyzROt/C6FqaiaBCXIMEEU` |

The same table is in [install-agent.md](operations/install-agent.md#install-one-vm-approved-in-the-dashboard). Server CI fails if either differs from the files (`server/spec/services/releases/repository_keys_spec.rb`), so a rotation updates them in the same pull request.

Each `.pub` file is either exactly the two lines minisign writes, or only `#` comment lines, meaning no key. The agent accepts only Ed25519 keys here, and the two keys must have different key IDs; the server applies the same rules to its own two keys and does not start otherwise. Until the owner generates the first key the files hold no key: then the agent accepts no release, the release workflow refuses to run, and Agent CI still passes (its dry run uses a throwaway key).

A private key is never committed, never printed in CI, and never used in tests: the tests and the CI dry run generate throwaway keys and discard them. The next private key is not stored in GitHub at all until a rotation makes it current, so a compromise of GitHub cannot reach it.

### Generating the keys (once, by the owner)

On a trusted machine with minisign 0.12 or later (`apt install minisign` on Debian 13), so the `.pub` file names the key with all 16 digits, as the install page does (0.11 drops leading zeros). minisign asks for a password for each key; use a different strong password for each and keep them with the backups.

```sh
umask 077
minisign -G -p current.pub -s current.key -c "fleet-agent release key 1"
minisign -G -p next.pub -s next.key -c "fleet-agent release key 2"
```

1. Copy `current.pub` over `agent/release-keys/current.pub` and `next.pub` over `agent/release-keys/next.pub`, in a pull request. Both are public. The tests check that the files parse and differ.
2. In **Settings > Environments > release > Environment secrets**, add `AGENT_RELEASE_SIGNING_KEY` with the **second line only** of `current.key` (the base64 line; the workflow adds the comment line back), and `AGENT_RELEASE_SIGNING_KEY_PASSWORD` with its password. A single-line secret is masked reliably in logs. Never add them as repository secrets.
3. Back up `current.key`, `next.key`, and both passwords offline, then delete the key files from the machine.

The server checks imported releases against the same public keys, from its own configuration ([P1-RELEASES](backlog/specs/p1-releases.md)): set the GitHub **variables** (not secrets) `FLEET_RELEASE_KEY_CURRENT` and `FLEET_RELEASE_KEY_NEXT` of the `production` environment to the second line of `current.pub` and `next.pub`, then run the Deploy workflow ([install-server.md](operations/install-server.md#2-create-the-github-environment), [configuration.md](operations/configuration.md#agent-releases)). After a rotation (below), update the server's keys (the GitHub variables of the same names, then deploy) when `current.pub` changes. The server's image also holds a copy of `agent/release-keys/` from the commit it was built from; the dashboard's **Install an agent** page warns when the configured keys differ from that copy, because the install check on the VM uses the repository's key, not the server's (#181).

### Rotation

An agent trusts only the keys it was built with, so a new key must ship in a release before any release is signed with it ([ADR 0018](decisions/0018-signed-agent-updates.md)):

1. **Ship the next key.** It is already in `next.pub` from the start; after a rotation, generate a new next key as above and put its `.pub` in `next.pub`. Release as usual (signed with the current key).
2. **Wait** until every host runs a release that contains it (the dashboard's agent versions). A host that misses this keeps working but can no longer be updated remotely; re-running `fleet-agent install` with a new binary upgrades it by hand (NFR-4).
3. **Switch.** In one pull request, move the next key's `.pub` into `current.pub` and the following key into `next.pub` (or leave it empty). Put the next private key and its password into the `release` environment's secrets, replacing the old ones. The next release is signed with the new key; agents accept it because it was their `next` key.
4. Destroy the old private key and its backups.

Releases are always signed with the key in `current.pub`: the workflow verifies with exactly that key, so a mistake in step 3 stops the release instead of publishing one that agents refuse.

**First installs need nothing for a rotation.** The install commands fetch `current.pub` at the release's own tag (`agent-v<version>`), which is by the rule above the key that signed that release: a release from before the switch is checked with the old key, one from after with the new key, and both work. What a rotation changes for people is the key table above and in [install-agent.md](operations/install-agent.md#install-one-vm-approved-in-the-dashboard), for checking by hand or on a VM without GitHub: update both in the step 3 pull request (Server CI checks they match the files), and update the server's `FLEET_RELEASE_KEY_CURRENT` and `FLEET_RELEASE_KEY_NEXT`, or the install page warns.

**If the current private key leaks:** remove the environment secrets at once (no release can be signed meanwhile), then do step 3 straight away with the uncompromised next key, and release. Agents that trusted the leaked key keep trusting it until they run that release, so roll it out with priority. The no-downgrade rule stops a leaked key from being used to push an old release, but not a malicious new one; that window is why the next key is kept offline. First installs check a release with `current.pub` at that release's tag, so every tag of a release signed with the leaked key still vouches for it: anyone holding the key and the server could serve a hostile manifest under such a version. Once the new release is out, delete the GitHub releases and `agent-v*` tags signed with the leaked key (the owner can, as the tag ruleset's bypass); the install check then fails for those versions, because their key address answers 404. **If both keys leak**, the remote update path cannot be trusted: stop rollouts and reinstall agents by hand with a release built with new keys.

## Making a release

Nothing is committed and nothing needs building locally: a release is started from GitHub and released from the newest commit on `main`.

1. In **Actions**, choose **Agent release**, then **Run workflow**. Leave the branch on `main`, enter the version (for example `1.2.0`, or `1.3.0-rc.1` for a pre-release), and run it.
2. **Test, build, and rebuild** run in parallel, without secrets:
   - **Test** runs the test suite in its own job, so test code never runs where the release binary is built.
   - **Build** refuses the run unless it is on `main`, the version is SemVer, `agent-v<version>` does not exist yet, the version is newer than every earlier release (SemVer order, `agent/scripts/check-release-version.py`), and `current.pub` holds a key. It builds the static binary reproducibly with the version compiled in (`FLEET_AGENT_VERSION`; `agent/scripts/build-release.sh` remaps build paths out of the binary), checks `--version` prints it, writes the manifest and `SHA256SUMS`, and puts both in the run's summary.
   - **Rebuild** builds the same commit, with the same version, again on a separate runner, and writes the manifest it expects for its own binary. Its summary shows that manifest.
3. **Sign** first requires the build and the rebuild to have produced byte-identical binaries, and the manifest to sign to be byte for byte the one the rebuild expects, so a tampered build would have to compromise two runners identically. The build job's own outputs are not enough for this: a tampered build job could report the honest SHA-256 and still upload a manifest naming another binary. It then waits for approval: in **Actions**, open the run, compare the summary (version, size, SHA-256) with what you meant to release, and approve the `release` environment. The job sees only the manifest, writes the key to a private temporary file for the one `minisign -S` command, and deletes it.
4. **Publish** first checks that the binary is the one the rebuild made, before it runs anything from the build job's files, and writes `SHA256SUMS` itself. It then verifies the signature twice, with the new binary's own `verify-release` and with minisign against `current.pub`, checks the manifest names the release's version and the binary both builds made, and records build provenance for the binary. Only then does it create the tag `agent-v<version>` on the run's commit and the GitHub release, so every `agent-v*` tag names a published, signed release.

A failed run publishes nothing and creates no tag; fix the cause and run the workflow again, or re-run the failed jobs (a re-run releases the same commit as before, even if `main` has moved on). If publishing stopped part way, after the release was created, delete that release and its tag before running again. A published release is never replaced: release a new version instead.

## Getting a release to the fleet

Once the release is published, an operator imports it on the dashboard's **Agents** page, by version from GitHub, or by uploading the binary, the manifest, and the `.minisig` for a server without internet access. The server verifies it as an agent would, refuses it with the reason if anything does not match, and audits either outcome. It then serves the three files on the agent hostname (`/api/v1/releases/<version>/...`), and **Install an agent** shows the commands for it: download the three files from the server, then check the signature with the release public key from this repository on GitHub, so the server is not trusted for a first install either (#181). To update running agents, start a rollout on the same page ([install-agent.md](operations/install-agent.md#remotely-in-a-rollout)).

## Repository settings the release relies on

ADR 0018 makes the owner's GitHub account and the `release` environment the trust anchor. The owner sets these once; they are not in the repository, so they are listed here and checked on each release:

- **Account:** two-factor authentication on the owner's account (ideally a security key).
- **Environment `release`** (Settings > Environments):
  - Required reviewers: the owner. (Leave "Prevent self-review" off while the owner is the only reviewer, or the owner cannot approve a release they started.)
  - Deployment branches and tags: **Selected branches and tags**, with only the branch `main`, so a run on any other branch or tag cannot use the key.
  - Environment secrets: `AGENT_RELEASE_SIGNING_KEY` and `AGENT_RELEASE_SIGNING_KEY_PASSWORD`, and no others.
- **Tag ruleset** (Settings > Rules > Rulesets > New tag ruleset): target `agent-v*`; restrict updates, restrict deletions, and block force pushes; bypass list: the owner only. Leave **restrict creations off**: the release workflow creates the tag itself, as GitHub Actions. A published tag then cannot be moved to other code or deleted, except by the owner. A tag someone else creates by hand only uses up that version number: it has no signed release, so nothing imports it.

  **First installs rely on this ruleset (#181).** They take the release public key from `agent/release-keys/current.pub`, and the server's certificate authority from `agent/trust/`, at the release's tag `refs/tags/agent-v<version>`. Exactly these settings of the ruleset are what that relies on; check each in **Settings > Rules > Rulesets** (an owner's view: a token without admin rights may see no rulesets at all):

  | Setting | Value | What it protects for a first install |
  |---|---|---|
  | Enforcement status | Active | Nothing below applies while it is Disabled or Evaluate |
  | Target | Tags, include by pattern `agent-v*` | Every release tag, and only those |
  | Restrict updates | On | A published tag cannot be moved to a commit with another `current.pub` |
  | Restrict deletions | On | A published tag cannot be deleted and pushed again elsewhere |
  | Block force pushes | On | The same, by force push |
  | Bypass list | The owner only | Only the owner can move or delete one (as after a key leak, above) |

  **Restrict creations** stays off, so a *new* tag can name any commit, including one on an unmerged branch with another `current.pub`: whoever can push tags here could, together with a hostile server, get a first install to trust their key. Only people with write access to the repository can push tags, which is already trust in them (threat model C16). Until the owner has confirmed the ruleset as above, a published tag can be moved or deleted by anyone with write access too, so the same is true of every existing release.
- **Branch protection on `main`:** pull requests required, Agent CI and Server CI required, no force pushes, so "released from `main`" means "reviewed and tested".
- **Actions:** default workflow permissions read-only (each job asks for what it needs); fork pull requests never get secrets (GitHub's default).

## What CI does outside a release

Agent CI (`.github/workflows/agent-ci.yml`) runs on every pull request and push to `main`. It builds the static musl binary, checks it is static and reports the `Cargo.toml` (development) version, and uploads it as an unsigned workflow artefact on `main`. It then runs the whole release pipeline as a dry run with a key pair it generates and discards: embed the throwaway public key, build with a release version compiled in (and check `--version` prints it), write the manifest, sign it with minisign, verify it with `verify-release`, and check a changed manifest is refused. It never sees the release key, so a build outside a release is never signed. It builds the binary a second time in another directory and fails if the two differ, so a change that breaks reproducible builds is caught before a release needs one. It also checks the systemd unit with `systemd-analyze` (`agent/scripts/check-unit.sh`), and runs the musl binary under the unit's sandbox on the runner's systemd against a local stand-in for the agent API (`agent/scripts/sandbox-smoke.sh`): the sandboxed run must report every fact an unsandboxed run does, with no new warning.
