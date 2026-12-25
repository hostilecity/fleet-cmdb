# Configuration reference

Every setting of the server, with its default. The deploy workflow (`.github/workflows/cd.yml`, [install-server.md](install-server.md)) passes them to the `fleet-cmdb` container from the GitHub environment `production`: the settings in the [install guide's table](install-server.md#2-create-the-github-environment) have a secret or variable of the same name, and any other non-secret setting below goes into the variable `FLEET_EXTRA_SETTINGS`, one `NAME=value` per line. A setting that is not set is not passed, so the default applies (an empty value is passed as empty, and a number setting then stops the boot). Change a setting in GitHub and run the workflow again.

Settings marked *fixed* are set by the workflow or the image and are listed so the reference is complete.

## Hostnames

| Setting | Default | |
|---|---|---|
| `FLEET_DASHBOARD_HOST` | required | Public dashboard hostname, published through the Cloudflare tunnel. The app serves the dashboard, sign-in, and the OAuth callback only on this name |
| `FLEET_AGENT_HOST` | required | The server VM's internal hostname, resolving only on your network: agents and the tunnel connect to it over HTTPS (ADR 0024). The app serves `/api/v1`, `/up`, and `/health` only on this name. Must differ from the dashboard hostname, and the server's certificate must cover it; the boot stops otherwise |
| `FLEET_DASHBOARD_URL` | `https://$FLEET_DASHBOARD_HOST` | Base of the approval link the agent installer prints, if the dashboard is on another scheme or port |
| `FLEET_TRUSTED_PROXIES` | none (loopback only) | Addresses or CIDRs (comma-separated) allowed to set `X-Forwarded-Host`, `X-Forwarded-For`, `Client-IP`, and `Forwarded`; loopback is always trusted. **Leave it unset in this deployment**: the tunnel connector reaches the app directly and passes on headers a browser sent, so trusting it would let a client claim the agent hostname with `X-Forwarded-Host`. For a TLS proxy in front of the app, if a deployment adds one. **Behind a load balancer or proxy in front of the agent hostname it is required** (review of #211): name the load balancer here, and have it overwrite `X-Forwarded-For` with the client's address. Otherwise every agent arrives from the load balancer's address, and the failed-authentication limit (`FLEET_API_FAILED_AUTH_LIMIT_PER_MINUTE`) counts the whole fleet as one client. The same holds when Docker's userland proxy carries IPv6 connections to an IPv4-only container: every such agent arrives from the bridge gateway's address. Publish the port without the userland proxy (`"userland-proxy": false` in Docker's `daemon.json`), or give the container IPv6 |

## Secrets

Keep a copy of each with your other secrets (GitHub never shows a secret again), never in git.

| Setting | Default | |
|---|---|---|
| `SECRET_KEY_BASE` | required | Signs and encrypts the session cookie. `openssl rand -hex 64`. Changing it signs every operator out |
| `FLEET_ENCRYPTION_KEY` | required | Encrypts each operator's second-factor key in the database (Active Record encryption) and keys the HMACs of their recovery codes (P3-S09), so a database dump or backup alone reveals neither. At least 32 characters: `openssl rand -hex 32`. Not `SECRET_KEY_BASE`, so signing everyone out does not touch second factors. Back it up with the other secrets ([backup-and-restore.md](backup-and-restore.md)): a lost or changed key makes every stored second factor unusable, and each operator is then reset with `bin/rails second_factor:reset EMAIL=…` and sets up again |
| `RAILS_MASTER_KEY` | not used | The repository's `server/config/credentials.yml.enc` belongs to its owner and holds nothing a deployment needs; `SECRET_KEY_BASE` replaces it. Not passed by the workflow |
| `DATABASE_PASSWORD` | required | Password of the existing PostgreSQL role `cmdb`. To change it, change it in PostgreSQL (`ALTER ROLE cmdb PASSWORD '…'`) and in GitHub, then deploy |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | required | Google OAuth web client for operator sign-in. Redirect URI `https://$FLEET_DASHBOARD_HOST/auth/google_oauth2/callback` |
| `FLEET_TLS_CERT_BASE64`, `FLEET_TLS_KEY_BASE64` | none (no HTTPS) | The server's certificate and its private key (ADR 0024): each PEM file base64-encoded onto one line. The deploy workflow encodes them from the secrets `FLEET_TLS_CERT` and `FLEET_TLS_KEY`. Puma then serves HTTPS on port 3443 in the container (published as 443), TLS 1.2 and later. Set both or neither; a key that does not match, or a certificate that does not cover `FLEET_AGENT_HOST`, stops the server at boot. The Settings page shows the certificate's expiry |

## Agent releases

| Setting | Default | |
|---|---|---|
| `FLEET_RELEASE_KEY_CURRENT`, `FLEET_RELEASE_KEY_NEXT` | none | The release public keys: the second (base64) line of `agent/release-keys/current.pub` and `next.pub`, or both lines. A malformed key, or a next key without a current one, stops the boot. With no current key every import is refused, so no agent can be installed. The server never holds a private key. After a key rotation, update these with `current.pub` ([docs/releases.md](../releases.md#rotation)) |
| `FLEET_RELEASE_REPOSITORY` | `hostilecity/fleet-security` | GitHub repository releases are imported from (tag `agent-v<version>`). Not where the install commands take the release public key and certificate authority from: that is always `hostilecity/fleet-security`, fixed in code (`Releases::SOURCE_REPOSITORY`), so no setting can change it (#181) |
| `FLEET_RELEASES_DIR` | `/rails/storage/releases`, in the Docker volume `fleet-cmdb_storage` | Release binaries. Uploaded releases exist only here |
| `FLEET_RELEASE_DOWNLOAD_RATE_LIMIT_PER_MINUTE` | `60` | Release downloads per client address |
| `FLEET_ROLLOUT_SPREAD_SECONDS` | `300` | Window over which opening a rollout stage spreads the update directive, so VMs behind one address do not hit the download limit together |
| `FLEET_ROLLOUT_DOWNLOADS_PER_SECOND` | `10` | A large rollout stage spreads its offers so that its hosts download about this many releases a second on average: the window is the larger of `FLEET_ROLLOUT_SPREAD_SECONDS` and the stage's hosts divided by this (#199). A homelab keeps the 300 seconds. A whole number from 1 to 100,000; anything else, an empty value included, stops the server from starting |
| `FLEET_ROLLOUT_LARGE_FLEET_HOSTS` | `1000` | From this many active hosts, a rollout's default stages are 1, 10, 50, and 100% instead of 25 and 100% (#199). The start form fills them in; an operator can still type others. A whole number from 1 to 100,000,000; anything else, an empty value included, stops the server from starting |
| `FLEET_UPDATE_CONFIRMATION_TIMEOUT_MINUTES` | `30` | A host sent the update directive that has not reported by then is `unconfirmed`, which halts the rollout |
| `FLEET_ROLLOUT_STAGE_OBSERVE_MINUTES` | `30` | Once every host of a rollout stage has confirmed, the stage stays open this long before the next one opens, or the last one completes the rollout (#251). Restarts keep counting meanwhile, so a release that leaks slowly halts at the canaries. An operator's Advance does not wait. A whole number from 0 (no observation) to 10,080; anything else, an empty value included, stops the server from starting |
| `FLEET_RESTART_LOOP_RESTARTS` | `3` | A restart loop is more than this many restarts of the agent by systemd within `FLEET_RESTART_LOOP_WINDOW_HOURS` (#251). A host the open rollout updated that does so after its offer counts as failed and halts the rollout, unless it was already looping before the offer; the fleet list's "Restarted" filter and the host page use the same rule. A whole number from 1 to 31; anything else, an empty value included, stops the server from starting. After lowering it, run `bin/rails restart_loops:refresh` once (`docker exec fleet-cmdb bin/rails restart_loops:refresh`), so the filter finds the hosts the lower limit takes in |
| `FLEET_RESTART_LOOP_WINDOW_HOURS` | `24` | The window for `FLEET_RESTART_LOOP_RESTARTS`. A whole number from 1 to 168; anything else, an empty value included, stops the server from starting |
| `FLEET_MINIMUM_AGENT_VERSION` | `0.1.0` | Older agents get `426 agent_version_unsupported` on reports, but can still heartbeat, download releases, and update |

### Outbound access

Importing a release **from GitHub** needs outbound HTTPS from the server to `github.com` (`https://github.com/$FLEET_RELEASE_REPOSITORY/releases/download/agent-v<version>/…`) and to the host GitHub redirects release downloads to, currently `release-assets.githubusercontent.com` (formerly `objects.githubusercontent.com`). The GitHub API (`api.github.com`) is not used, and no token is needed. **Uploading** a release from the Agents page needs no outbound access at all. **Advisory data** needs outbound HTTPS to `storage.googleapis.com` (the default `FLEET_ADVISORY_FEED_URL`), or to your mirror; with the setting empty the server needs none, and archives are imported with `bin/rails advisories:import`. **Ubuntu's advisory data and Ubuntu's triage** (ADR 0036, UB-OSV, UB-TRIAGE-SOURCE) need outbound HTTPS to `security-metadata.canonical.com` (the default `FLEET_UBUNTU_ADVISORY_FEED_URL` and `FLEET_UBUNTU_TRIAGE_URL`); neither follows a redirect to another host. The default URL ships set, so until the egress allowlist (OPNsense alias) allows that host the Ubuntu refresh fails visibly on the failed-jobs page and Data sources, never silently. **Debian triage** needs `security-tracker.debian.org`. **Exploitation signals** (ADR 0032) need `raw.githubusercontent.com` for KEV (or `www.cisa.gov` with CISA's own URL; KEV follows no redirect to another host) and `epss.empiricalsecurity.com` for EPSS, plus the host its download redirects to. EPSS follows redirects only to the hosts in `FLEET_EPSS_REDIRECT_HOSTS`, so an allowlisted egress needs exactly these. **The current EPSS redirect target is not yet recorded**: it could not be checked from the build environment (VT-SIGNALS, #257). If the first EPSS refresh fails with "redirected to `<host>`, and FLEET_EPSS_REDIRECT_HOSTS does not list it", check that host belongs to EPSS's publisher, add it to `FLEET_EPSS_REDIRECT_HOSTS` and to the egress allowlist, and record it here. Besides that, building the image on the server needs Docker Hub and the Ruby gem sources.

## Advisory data

The server downloads vulnerability advisories itself and matches them against the packages agents report; agents never fetch advisories. How the refresh, imports, and the withdrawal guard work: [server/README.md](../../server/README.md#advisory-data) and [health-and-jobs.md](health-and-jobs.md).

| Setting | Default | |
|---|---|---|
| `FLEET_ADVISORY_FEED_URL` | `https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip` | The OSV archive the refresh downloads (Debian's covers every release; `Debian:13` is kept, and `Debian:14` and `Debian:15` for matching trixie's backports and backports-sloppy builds, #274, #304). HTTPS only, or empty to turn the refresh off |
| `FLEET_ADVISORY_FEED_TOKEN` | none | Sent as a bearer token, for a mirror that needs one; also read from credentials (`advisories.feed_token`). Never logged or shown |
| `FLEET_ADVISORY_MAX_DOWNLOAD_MB` | `512` | The largest archive downloaded or imported |
| `FLEET_UBUNTU_ADVISORY_FEED_URL` | `https://security-metadata.canonical.com/osv/osv-all.tar.xz` | Canonical's Ubuntu OSV archive (UB-OSV, ADR 0036 decision 8), the second advisory feed, refreshed every 6 hours, 10 minutes after Debian's, under the same import lock. Every Ubuntu release is in it; `Ubuntu:26.04:LTS` and `Ubuntu:Pro:26.04:LTS` are kept, and `LSN-…` Livepatch notices are skipped and counted. HTTPS only, no redirect to another host; empty turns the refresh off (`bin/rails advisories:import FEED=ubuntu FILE=…` imports it by hand). Data sources shows "Ubuntu Security Notices data © Canonical Ltd., CC BY-SA 4.0" |
| `FLEET_UBUNTU_ADVISORY_MAX_DOWNLOAD_MB` | `256` | The largest Ubuntu archive downloaded or imported, also the tar.xz reader's compressed cap. Measured by UB-SPIKE on 2026-12-08: 66.8 MiB |
| `FLEET_ADVISORY_MAX_AGE_HOURS` | `48` | Older data shows a warning on the dashboard |
| `FLEET_ADVISORY_WITHDRAW_SHARE` | `0.10` | A full import that would mark more than this share of an ecosystem's current advisories withdrawn is refused with the counts until an operator allows them. A decimal from 0 to 1; anything else stops the server at boot |
| `FLEET_ADVISORY_WITHDRAW_MIN_RECORDS` | `1000` | A full import with fewer records than this for an ecosystem is refused if it would withdraw any of its advisories, until an operator allows them. A whole number, 0 or more |
| `FLEET_ADVISORY_REFRESH_COOLDOWN` | `300` | Seconds after a refresh starts before the dashboard's "Refresh now" may start another. A whole number, at least 1: any other value stops the server at boot with an error naming the setting |
| `FLEET_UBUNTU_TRIAGE_URL` | `https://security-metadata.canonical.com/vex/vex-all.tar.xz` | Ubuntu's triage beside each Ubuntu finding (UB-TRIAGE-SOURCE, ADR 0036 section 4): Canonical's VEX archive, refreshed every 6 hours, 15 minutes after the Ubuntu advisory refresh, and right after the Ubuntu feed's **Refresh now**. HTTPS only, no redirect to another host; empty turns the refresh off (`bin/rails advisories:triage_import TRACKER=ubuntu FILE=…` imports it by hand). Read by the bounded tar.xz reader: 96 GiB decompressed, 300,000 entries, 64 MiB an entry, 30 minutes. Staleness uses `FLEET_ADVISORY_MAX_AGE_HOURS`, and the truncation guard `FLEET_ADVISORY_WITHDRAW_SHARE` per pocket |
| `FLEET_UBUNTU_TRIAGE_MAX_DOWNLOAD_MB` | `256` | The largest VEX archive downloaded or imported, also the tar.xz reader's compressed cap. Measured by UB-SPIKE on 2026-12-08: 81.8 MiB. A whole number, at least 1 |
| `FLEET_DEBIAN_TRACKER_URL` | `https://security-tracker.debian.org/tracker/data/json` | Debian's triage beside each finding (ADR 0022): the one JSON document the scheduled refresh downloads, 15 minutes after the OSV refresh. HTTPS only, or empty to turn the refresh off (import the file with `bin/rails advisories:triage_import FILE=...` instead). Its staleness warning uses `FLEET_ADVISORY_MAX_AGE_HOURS`, and its truncation guard `FLEET_ADVISORY_WITHDRAW_SHARE` per release |
| `FLEET_DEBIAN_TRACKER_MAX_DOWNLOAD_MB` | `512` | The largest tracker document downloaded or imported. A whole number, at least 1 |
| `FLEET_KEV_URL` | `https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json` | CISA's Known Exploited Vulnerabilities catalog (ADR 0032), from CISA's GitHub mirror, every 6 hours after the advisory refresh. CISA's own `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` is the alternative. HTTPS only, and no redirect to another host. Empty turns the refresh off and keeps the last data (import a file with `bin/rails signals:kev_import FILE=...`) |
| `FLEET_KEV_MAX_DOWNLOAD_MB` | `16` | The largest KEV catalog downloaded or imported. A whole number, at least 1 |
| `FLEET_EPSS_URL` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | FIRST's daily EPSS scores, at 14:30 UTC. HTTPS only. Empty turns the refresh off and keeps the last data (`bin/rails signals:epss_import FILE=...`). Limits, fixed: 64 MiB compressed, 512 MiB uncompressed, 2 million rows |
| `FLEET_EPSS_REDIRECT_HOSTS` | none | Host names, separated by commas, that the EPSS download may redirect to besides its own host. A redirect to any other host is refused, and the refresh fails naming it. Anything but host names stops the boot |
| `FLEET_EPSS_ENTER`, `FLEET_EPSS_LEAVE` | `0.10`, `0.07` | A CVE's EPSS band is high from a score of at least `ENTER` until it falls below `LEAVE` (owner decision 6), so a score near the line does not move findings every day. Decimals from 0 to 1, `LEAVE` not above `ENTER`; anything else stops the boot |
| `FLEET_SIGNAL_MAX_AGE_HOURS` | `168` (shown as 7 days) | KEV and EPSS data older than this is shown as out of date. It is still used: nothing is rewritten when a source goes stale. Out-of-date or never-imported KEV data withholds the host tab's "No known exploited exposure" badge until it is refreshed (#300). A whole number, at least 1 |
| `FLEET_DECISION_MAX_DAYS`, `FLEET_DECISION_MAX_DAYS_KEV` | `90`, `30` | The longest a finding decision (a recorded control or an accepted risk) may last, and the shorter limit for an advisory on CISA's KEV list (epic decision 15). Counted from the day it is recorded; a change cannot go past it. Whole numbers of days from 1 to 366, `KEV` not above the other; anything else stops the boot |
| `FLEET_DAILY_TOTALS_DAYS` | `400` | How many days of the Risk page's daily vulnerability totals (its burn-down) are kept (epic decision 25). The daily job deletes older rows. A whole number of days from 90 to 3,660; anything else stops the boot |

The real OSV Debian archive measured 77.4 MiB zipped, 73,658 records, and 260.9 MiB of JSON (largest record 34.1 KiB) on 2026-11-07, well inside these limits; check again when another distribution's feed is added. The Debian Security Tracker's document measured 84.2 MiB (4,180 source packages, 79,646 entries) the same day.

**Ubuntu's archive** (UB-OSV, measured by UB-SPIKE on 2026-12-08, [results](ub-spike-results.md)): 66.8 MiB of `tar.xz`, 13.5 GiB decompressed, 78,914 members, largest record 13.1 MiB (`USN-8961-1`), most JSON values in one record 581,088 counting object keys (338,266 without them); 24,251 records name `Ubuntu:26.04:LTS` or `Ubuntu:Pro:26.04:LTS`. The bounded `tar.xz` reader (`Advisories::TarXzReader`, decompressing with the system's `xz -dc` in a child process) has caps of its own, sized from those, which are not settings: **48 GiB decompressed** (every byte xz writes counts, tar headers, padding and skipped members included), **300,000 entries** (skipped ones included), **48 MiB and 1,000,000 JSON values an entry** (values estimated before parsing as one per `{`, `[` or `,` and two per object member, since the bytes cap alone does not bound `JSON.parse`'s memory), **no number longer than 1,000 digits** (Ruby parses a huge integer in superlinear time; the real archive's longest is 64), and a **30-minute** import time limit once the import lock is held. An archive over a cap stores nothing and fails with the cap's name; an entry over the per-entry caps is refused and counted per ecosystem it names, which Data sources shows as an error ("N records could not be read; findings may be missing") and the host tier as "not fully checked". Entries are streamed from the decompressor and never written to disk; links, devices, other files, and absolute or `..` paths are skipped and counted. The reader reads to the end of xz's output and refuses the archive unless `xz` exits 0 with nothing on stderr, so its integrity check, index and footer are verified: a truncated archive, a bad check, data after the tar archive or the stream, and a truncated second stream are refused. The `xz` child runs with `--memlimit-decompress=256MiB`, one thread, a 768 MiB address-space limit, a CPU-time limit equal to the import's, no shell and no inherited environment, and is killed on any cap, the time limit or a refusal. Parsed records are stored in batches of at most 500 records or 50,000 range events, whichever comes first, so a few heavy records never pile up. Debian's limits above are unchanged.

**Memory for the Ubuntu import** (reviews of #423; the real archive measured on 2026-12-12 on a quiet machine): the real archive's first import peaked at 291 MiB and an unchanged re-import at 370 MiB in the job process (111 MiB of it is the booted app). What could grow with an archive is bounded: parsed records are stored in batches of 500 records or 50,000 range events; the sources an import changed are kept up to 10,000 names per ecosystem (about four times the 2,369 the real first import changed), past which the ecosystem is marked all changed and every host on the profiles reading it is matched again (`Advisories::Import::Changed`), so a re-match run's scope stays under 2.6 MB; a record's summary from `details` reads only the first 2,048 characters of its first line; a long text field is cleaned 64 KiB at a time, only as far as it is kept; long times and CVSS vectors are refused or ignored before parsing; and numbers are checked without a regex. The worst archives found under every cap (third review, 2026-12-12, on a busier machine) peak at **402 MiB**: 20 records of 140,000 package names each (396 MiB for 8, so the peak does not grow with the number of records); 20 records of 46,000 entries with ranges 364 MiB; a 47 MiB summary or first line of `details` of white space about 333 MiB; and, from the second review, a 48 MiB entry of newlines 288 MiB and 48 MiB of 1,000-digit numbers 294 MiB in 1.4 s. By default jobs run inside the app container (`SOLID_QUEUE_IN_PUMA`), so an import that ran out of memory there would take the dashboard and the agent API down with it, and with no limit at all the host's OOM killer may choose PostgreSQL. So run jobs in their own container (`FLEET_JOBS_CONTAINER=true`, [scaling.md](scaling.md#solid-queue-in-its-own-container-fleet_jobs_container)), which every deploy holds to **1.5 GiB** (`FLEET_JOBS_MEMORY_MB`, owner decision 2026-12-24). That is sized by the largest import, Ubuntu's triage, and the other jobs that run at the same time.

**Memory for the other imports and jobs,** each the peak of the whole process, 111 MiB of it the booted app:

| | Real data | Worst under the caps |
|---|---|---|
| Ubuntu's triage, VEX (#460) | 351 MiB, and 66 MiB for its `xz` | 676 MiB |
| Ubuntu's advisories, OSV (#423) | 370 MiB | 402 MiB |
| Debian's tracker document (a generated copy of its shape) | 180 MiB | not measured |
| Debian's advisories, OSV | not measured | not measured |
| The hourly expiry of decisions, 500,000 due | about 470 MB | |

Matching a large fleet takes more than any of these: [scaling.md](scaling.md#its-memory-limit-fleet_jobs_memory_mb).

The KEV catalog measured 1 to 2 MB of JSON (1,748 entries in October 2026). The EPSS file is about 300,000 rows, under 10 MB uncompressed. Importing a 300,000-row file took about 4 seconds and kept the server process's memory flat (111 MiB before, 114 MiB at its peak: rows are streamed into the database in batches), far inside the limits above (`docs/backlog/specs/vt-signals.md`, "Measured").

The refreshes need outbound HTTPS from the server to `storage.googleapis.com` (OSV), `security-metadata.canonical.com` (Ubuntu's OSV archive and Ubuntu's triage) and `security-tracker.debian.org` (Debian triage), and for the exploitation signals to `raw.githubusercontent.com` (KEV; `www.cisa.gov` with the alternative URL) and `epss.empiricalsecurity.com` (EPSS) plus any host in `FLEET_EPSS_REDIRECT_HOSTS`. Without it, set the URLs empty and import the files by hand (`server/README.md`, [health-and-jobs.md](health-and-jobs.md#exploitation-signals)).

## The baseline

Each host is compared with its release's baseline file, `server/config/baselines/ubuntu-26.04.yml` or `debian-13.yml` (UB-DEVIATIONS, [ADR 0036](../decisions/0036-ubuntu-2604-lts.md) section 9). The files are part of the image and change by pull request; a malformed one stops the server from starting. They allow the distribution's own archive hosts: `archive.ubuntu.com`, `security.ubuntu.com` and `ports.ubuntu.com`; `deb.debian.org` and `security.debian.org`. The two settings add your mirrors, and are optional.

| Setting | Default | |
|---|---|---|
| `FLEET_UBUNTU_APT_HOSTS` | none | Mirrors of Ubuntu's archive that Ubuntu VMs may install from, besides Ubuntu's own hosts: host names separated by commas, with `:port` when the source has one. Exact names only, so a country mirror (`us.archive.ubuntu.com`) or a caching proxy is listed by its own name. A source from any other host is listed under "Package sources outside the baseline". Anything but host names stops the server at boot |
| `FLEET_DEBIAN_APT_HOSTS` | none | The same for mirrors of Debian's archive |

A host is compared with these hosts when its page is opened, so a change shows at once there and in the operator API. The fleet list's Baseline filter follows with each host's next config report.

## Agent API and enrollment

| Setting | Default | |
|---|---|---|
| `FLEET_API_RATE_LIMIT_PER_MINUTE` | `120` | Per credential, across authenticated endpoints, **per web process** (counted in memory, #191: with `WEB_CONCURRENCY` processes a credential can get up to that many times this); also per address for onboarding polls (shared by all processes) |
| `FLEET_API_RATE_LIMIT_MAX_CREDENTIALS` | `100000` | Credentials whose request counts each web process keeps (about 260 bytes each in memory, about 26 MB at the default), and the same number of recently authenticated key ids (another 26 MB at most); past it the least recently used is dropped and its count starts again. Raise it above the fleet size if each process serves the whole fleet |
| `FLEET_API_FAILED_AUTH_LIMIT_PER_MINUTE` | `60` | Failed authentications per client address, per web process, before its requests are refused for the rest of the minute (`429`), checked before authentication (#191, S-5). An IPv6 client counts per /64. A request whose key id authenticated in the same process in the last 15 minutes still goes on to authentication, so agents sharing an address with a hostile client keep working; that key id's own failures count, and past this limit it is refused too |
| `FLEET_ENROLL_RATE_LIMIT_PER_MINUTE` | `10` | Per client address, on `POST /api/v1/enroll` |
| `FLEET_REPORT_MAX_IN_FLIGHT` | `0` (off) | Report load shedding (#200): reports (inventory, config, packages) in flight at once per server process, beyond which a report gets `503 overloaded` with `Retry-After`. Heartbeats and tasks are never shed. Leave it off on a homelab. At scale, set it below `RAILS_MAX_THREADS` (for example threads minus one) so heartbeats always find a free thread. A whole number from 0 to 10,000; anything else stops the server from starting |
| `FLEET_REPORT_RETRY_AFTER_SECONDS` | `30` | The shortest `Retry-After` of a shed report; each answer picks a random value up to 1.5 times this, so agents turned away together come back apart. A whole number from 1 to 600 (the agent honours at most 15 minutes); anything else stops the server from starting |
| `FLEET_ENROLLMENT_TOKEN_TTL_HOURS` | `24` | Lifetime of a pre-registration one-time token |
| `FLEET_ONBOARDING_TTL_MINUTES` | `10` | How long an onboarding request waits for approval |
| `FLEET_ONBOARDING_POLL_SECONDS` | `5` | Minimum time between the installer's polls |
| `FLEET_ONBOARDING_MAX_OPEN` | `50` | Onboarding requests awaiting approval, in total |
| `FLEET_ONBOARDING_MAX_OPEN_PER_ADDRESS` | `5` | Onboarding requests awaiting approval, per client address |
| `FLEET_ONBOARDING_RATE_LIMIT_PER_MINUTE` | `10` | Onboarding starts per client address |
| `FLEET_API_SCHEMAS_DIR` | *fixed* by the image: `/rails/api-schemas` (`../docs/api/schemas` outside it) | The agent API JSON Schemas, read at runtime; the boot stops without them |
| `FLEET_AGENT_TRUST_DIR` | *fixed* by the image: `/rails/agent-trust` (`../agent/trust` outside it) | The certificate authorities compiled into the agent (ADR 0024). The install page gives curl the one that signed the server's certificate |
| `FLEET_AGENT_RELEASE_KEYS_DIR` | *fixed* by the image: `/rails/agent-release-keys` (`../agent/release-keys` outside it) | The release public keys compiled into the agent, from the commit the image was built from. The install page warns when `FLEET_RELEASE_KEY_CURRENT` or `FLEET_RELEASE_KEY_NEXT` differs from them, because the install check on a VM uses the repository's key (#181) |

## Operator API

The API that provisioning tools use with a service credential (`/api/operator/v1`, [ADR 0033](../decisions/0033-operator-api.md), [docs/api/operator](../api/operator/README.md)), on the agent hostname only. Each limit is per credential and **per web process**, counted in memory like the agent API's. The defaults are the owner's (2026-12-04). Each must be a whole number from 1 to 100,000; anything else stops the server from starting.

| Setting | Default | |
|---|---|---|
| `FLEET_OPERATOR_API_RATE_LIMIT_PER_MINUTE` | `120` | Reads per service credential per minute; past it, `429 rate_limited` with `Retry-After` |
| `FLEET_OPERATOR_API_WRITE_LIMIT_PER_MINUTE` | `10` | Writes (pre-register, new token, re-enroll, retire) per service credential per minute, counted apart from reads, so a leaked `hosts:preregister` credential cannot create hosts at the read rate |
| `FLEET_OPERATOR_API_MAX_PENDING_HOSTS` | `25` | Never-enrolled pending hosts one service credential may have pre-registered; past it, `409 too_many_pending_hosts` (OP-HOSTS) |
| `FLEET_OPERATOR_API_SCHEMAS_DIR` | *fixed* by the image: `/rails/api-operator-schemas` (`../docs/api/operator/schemas` outside it) | The operator API JSON Schemas, read at runtime; the boot stops without them |

`FLEET_API_FAILED_AUTH_LIMIT_PER_MINUTE` (above) also sets the operator API's failed-authentication lockout per client address, with counters of its own: failures on one API never lock a client out of the other.

## Operator sessions

| Setting | Default | |
|---|---|---|
| `FLEET_SESSION_IDLE_MINUTES` | `120` | Sign out after this long without a request |
| `FLEET_SESSION_ABSOLUTE_HOURS` | `12` | Sign out this long after signing in, however active |

The operator allowlist is not a setting: `bin/rails operators:allow EMAIL=…` ([install-server.md](install-server.md#5-add-the-first-operator)).

The second factor's numbers are fixed by the owner's decisions (P3-S09) and are not settings either: a step-up passed with a code lasts 5 minutes for that session; setting up needs a Google sign-in within the last 10 minutes; 5 wrong codes in 15 minutes lock the operator's step-up for 15 minutes. A lost authenticator without recovery codes is reset from the console ([fleet-operations.md](fleet-operations.md#reset-an-operators-second-factor)).

## Error reporting

Sentry (ADR 0035). Off when `SENTRY_DSN` is empty, as in development, test and CI.

| Setting | Default | |
|---|---|---|
| `SENTRY_DSN` | none | The Sentry project's DSN, set as a GitHub secret. Unhandled request and job errors and errors the app handles itself go to Sentry, with no personal data (no IP address, cookies, query string, request body or user details; credential headers filtered) and no exception messages, at most 10 of one kind an hour and 30 a day per process. Never logged or shown |
| `SENTRY_ENVIRONMENT` | the Rails environment | The environment the events are filed under |
| `APP_REVISION` | set by the deploy | The deployed commit, Sentry's release |

## Backups and health

The Deploy workflow installs a daily backup on the VM ([backup-and-restore.md](backup-and-restore.md)); until the first one has run, `/health` reports `503` with `"backup":"failing"`.

| Setting | Default | |
|---|---|---|
| `FLEET_BACKUP_MAX_AGE_HOURS` | `26` | `/health` fails its `backup` check when the last complete backup is older than this, or has never run |
| `FLEET_BACKUP_STATUS_FILE` | `/rails/storage/backup/last_success`, in the Docker volume | Touched by `ops/backup/backup.sh` after each complete backup; the app reads its time |
| `FLEET_BACKUP_DIR` | `/var/backups/fleet-cmdb` (workflow variable) | Where the backup sets are kept on the VM; must be a mount point that uid 1000 can write |
| `FLEET_BACKUP_ALLOW_LOCAL` | `false` (workflow variable) | `true` allows a backup directory that is not a mount point (the sets then share the VM's disk with the database) |
| `FLEET_BACKUP_RETENTION_DAYS` | `14` (workflow variable) | Days a backup set is kept, by the time in its name; the newest 3, and the newest set holding more hosts or audit entries than the newest one, are always kept |
| `FLEET_BACKUP_PG_IMAGE` | `postgres:17` (workflow variable) | The PostgreSQL client image the backup runs in; its major version must be the server's or newer. May be pinned by digest |
| `FLEET_BACKUP_DRILL_HOST` | unset (workflow variable) | Another PostgreSQL server on the database network for the restore drill's scratch databases; unset, they go to the live server |
| `FLEET_RESTORE_DRILL` | unset; *fixed* to `1` by the restore drill | Makes the drill's boot use an in-memory cache, so it never writes to the live cache database |

**Data retention** (snapshots and status history kept for at least 90 days by default, report ids for at least 7) is a setting in the database, changed with `bin/rails settings:retention DAYS=…` ([health-and-jobs.md](health-and-jobs.md#retention)). Findings of removed packages follow `retention.days` too, unless `vulnerabilities.removed_retention_days` is set (7 to 3650; unset by default; `bin/rails settings:removed_findings_retention DAYS=…`, and `DAYS=` to follow `retention.days` again; #320). A resolved finding an operator decision names is kept while the decision is active, and once it ended for the same period, counted from the later of its resolution and the decision's end. History is kept in time partitions that are dropped whole once all of a partition is past the window, so rows stay up to one partition longer: a day for report ids, a week for the rest (30 days when the window is over 180 days). There is no setting for the partitions themselves, and nothing to install in PostgreSQL ([ADR 0027](../decisions/0027-time-partitioned-history.md)); the superuser's one-time audit guard step is in [install-server.md](install-server.md). Every database connection looks only in the `public` schema (`schema_search_path: public` in `server/config/database.yml`, over any role or database default), so no other schema's tables can stand in for the app's (review of #239); `/health`'s `audit_guard` check verifies it. The liveness thresholds are database settings too ([fleet-operations.md](fleet-operations.md#change-the-liveness-thresholds)), and so is `liveness.likely_terminated_days` (#343, owner decision 2026-12-04: 7 by default, 1 to 365, or 0 to turn the flag off; on **Settings** or `bin/rails settings:likely_terminated DAYS=7`; audited): an active host offline with no heartbeat for longer is flagged **Likely terminated**, a guess for the operator, who may retire such hosts in bulk; nothing is retired automatically ([fleet-operations.md](fleet-operations.md#retire-likely-terminated-hosts-343)). So are the vulnerability badge settings (#262, owner decision 7): `vulnerabilities.badge_report_max_age_days` (3: a run badge, the "No known exploited exposure" badge (#300), progress, or "Nothing to install" is withheld on a host whose last package report is older, and a count of 0 then reads "Not known") and `vulnerabilities.run_grace_days` (7: a run is kept through a new fixable critical for this long), each 1 to 30, changed with `bin/rails settings:vulnerability_badges REPORT_DAYS=3 GRACE_DAYS=7` (either may be left out; audited). The database reads the grace when it recounts a host, so it is not an environment variable.

## Database

| Setting | Default | |
|---|---|---|
| `FLEET_DB_NETWORK` | required (workflow variable) | Docker network of the existing PostgreSQL container; the app container joins it. The deploy stops if it does not exist |
| `FLEET_DB_HOST` | `postgres` (workflow variable) | The PostgreSQL container's name on that network, passed to the app as `PGHOST` |

## App process

| Setting | Default | |
|---|---|---|
| `RAILS_LOG_LEVEL` | `info` | `debug` logs much more, including values that may be personal; use it briefly |
| `RAILS_MAX_THREADS` | `3` | Puma threads in each Puma process. More threads do not serve more agents; add processes instead ([scaling.md](scaling.md)) |
| `WEB_CONCURRENCY` | unset: one Puma process | Puma processes. One serves about 2,100 agents on the default intervals; how to size it, and the connections it needs: [scaling.md](scaling.md#step-1-up-to-about-10000-agents) |
| `JOB_THREADS` | `3` | Threads in each Solid Queue worker process for the default queue (which also takes realtime jobs when a thread is free) |
| `JOB_CONCURRENCY` | `1` | How many of those worker processes |
| `JOB_REALTIME_THREADS` | `1` | Threads of the worker that serves only the realtime queue: the every-minute jobs (liveness, task leases and expiry, rollout timeouts, report request expiry) and the dashboard's live refreshes, so long jobs never delay them |
| `EVALUATION_THREADS` | `2` | Threads of the worker that serves only the `evaluation` queue: fleet-wide CIS evaluation after a rule change and re-matching after an advisory import, in batches (#197). More threads finish a fleet-wide run sooner, at the cost of database load; the database pool follows it |
| `FLEET_LIVE_REFRESH_SECONDS` | `2` | Open dashboard pages refresh at most once in this many seconds per stream: a burst of host or task changes is sent as one refresh, one job, at the end of the window (#194). A whole number from 1 to 15; any other value stops the boot. Raise it (for example to 10) for a large fleet with many open browsers, where each fleet-list refresh is expensive |
| `FLEET_JOBS_CONTAINER` | `false` (workflow variable) | `true`: background jobs run in a second container, `fleet-cmdb-jobs`, from the same image and settings, instead of inside the app container ([scaling.md](scaling.md#solid-queue-in-its-own-container-fleet_jobs_container)). The deploy stops on any other value |
| `FLEET_JOBS_MEMORY_MB` | `1536` (workflow variable) | The memory the jobs container may use, in MiB, with no swap on top; not used without `FLEET_JOBS_CONTAINER=true` ([what happens at the limit](scaling.md#its-memory-limit-fleet_jobs_memory_mb)). A whole number, at least 1024; the deploy stops on any other value |
| `RAILS_ENV` | *fixed* by the image: `production` | |
| `PORT` | *fixed* by the image: `3000` | Puma's plain-HTTP port inside the container, for its health checks; not published |
| `SOLID_QUEUE_IN_PUMA` | *fixed* by the workflow: `1`, or unset with `FLEET_JOBS_CONTAINER=true` | Background jobs and the recurring schedule run inside the app container |
| `PGHOST` | *fixed* by the workflow: `$FLEET_DB_HOST` | The PostgreSQL server, for all four databases (role `cmdb`, set in `config/database.yml`) |
| `DATABASE_URL`, `CACHE_DATABASE_URL`, `QUEUE_DATABASE_URL`, `CABLE_DATABASE_URL` | not set | Override a database's connection (the restore drill sets `DATABASE_URL` to its scratch database). Not used by the homelab deployment; behind PgBouncer they name its pools ([scaling.md](scaling.md#pgbouncer-in-transaction-mode-fleet_db_pooler-direct_database_url)) |

### Scale settings (#198, steps 2 and 3)

All off by default; the homelab sets none of them. What each is for, and the connection budget: [scaling.md](scaling.md#step-2-up-to-about-100000-agents), ADR 0031. Each is checked at boot, and a bad value stops it with a message naming the setting.

| Setting | Default | |
|---|---|---|
| `FLEET_DB_POOLER` | unset: no pooler | `transaction` when the four database URLs go through a transaction-mode pooler such as PgBouncer: prepared statements and Rails' migration advisory lock are off on the pooled databases (and the replica). Needs `DIRECT_DATABASE_URL`, and `FLEET_DB_PREPARE=false`: no migration runs through the pooler (every migrating task stops), and migrations run once per deploy in a one-off container on direct connections ([scaling.md](scaling.md#pgbouncer-in-transaction-mode-fleet_db_pooler-direct_database_url)). Any other value stops the boot |
| `DIRECT_DATABASE_URL` | unset: the primary's own connection | The primary database without the pooler. The session-level advisory locks of the liveness evaluation, a rollout stage prepare, partition maintenance, the package backfill, the retention of removed packages' findings (#320), and the kernels' recount after the #263 upgrade (`ComplianceKernelRecountJob` and `bin/rails compliance_summaries:recount_kernels`, which also opens it) are taken on it, and the work still runs through the pooler; each batch first checks the lock is still held. Opened by the jobs and by dashboard processes (rollout start and Advance), never by agent API requests. Add TCP keepalives (`?keepalives_idle=60&keepalives_interval=10&keepalives_count=3`), and no `idle_session_timeout` for the role: the connection sits idle while a run works, and losing it stops the run. Never migrated on its own. Required with `FLEET_DB_POOLER=transaction`. Without a user or password in the URL, it keeps the role `cmdb` and `DATABASE_PASSWORD` |
| `REPLICA_DATABASE_URL` | unset: every page reads the primary | A streaming replica of the primary. The fleet list, compliance, the audit log, and a host's Configuration, Packages, Vulnerabilities, and Tasks tabs read it, on GET, once it has replayed what the primary had written when the page started. Nothing else does: no agent API path, write, or second-factor check. A server that is not in recovery (promoted, or the wrong one) is never read; it is skipped like a failing one. A page whose replica fails while it loads shows a plain error page asking to try again. Never migrated |
| `FLEET_REPLICA_MAX_WAIT_MS` | `100` | How long such a page waits for the replica to catch up before it reads the primary (and logs `[replica] not caught up`). A whole number from 0 to 2000 |
| `FLEET_REPLICA_SKIP_SECONDS` | `30` | How long a replica is skipped after it failed its check (unreachable, or not in recovery), or failed while a page read it (a lost connection, a recovery conflict, or a cancelled query such as a `statement_timeout` on the replica): pages read the primary meanwhile, and the log names the error. Kept per process: with several processes or nodes, each skips it once it has seen a failure itself. A whole number from 1 to 3600 |
| `FLEET_REPLICA_CONNECT_TIMEOUT_SECONDS` | `2` | The replica's connect timeout: the longest an unreachable replica holds up a page before it reads the primary. A whole number from 1 to 60 |
| `FLEET_NODE_ROLE` | `all` | `agent_api`: serves only the agent hostname (the dashboard hostname gets an empty 404). `dashboard`: serves the dashboard hostname, and only `/up` and `/health` on the agent hostname. `all` serves both, as before. Anything else stops the boot |
| `FLEET_DB_PREPARE` | `true` | `false`: the container starts without running `bin/rails db:prepare` (create and migrate). Set it on every node when migrations run in a one-off container: always behind a transaction pooler, where the entrypoint refuses to start a server without it, and with several nodes. Any other value stops the container |

`RAILS_MAX_THREADS`, `JOB_THREADS`, `JOB_CONCURRENCY`, and `JOB_REALTIME_THREADS` are whole numbers from 1 to 64; any other value, an empty one too, stops the boot with a message naming the setting. `WEB_CONCURRENCY` is read by Puma: a number, or `auto` for one process per core, which leaves no core for PostgreSQL on the same VM. Each process's database pool follows them: the largest of `RAILS_MAX_THREADS`, `JOB_THREADS`, and `JOB_REALTIME_THREADS`, plus 2 (5 with the defaults). Before raising any of them, check the connection budget against PostgreSQL's `max_connections` in [scaling.md](scaling.md#connection-budget).

Not settings: `SECRET_KEY_BASE_DUMMY` is used only while building the image, and `BUNDLE_GEMFILE`, `FLEET_API_SCHEMAS_DIR`, `FLEET_OPERATOR_API_SCHEMAS_DIR`, `FLEET_RULES_SCHEMA_DIR`, `FLEET_TASK_CATALOG_DIR` (the task catalog, `docs/api/tasks`), `FLEET_AGENT_TRUST_DIR` (the agent's compiled-in certificate authorities, `agent/trust`), and `FLEET_AGENT_RELEASE_KEYS_DIR` (its release public keys, `agent/release-keys`) are set by the image; `PIDFILE` (Puma) is not needed; `CI`, `GITHUB_ACTIONS`, `COVERAGE_MINIMUM`, `NO_COVERAGE`, and `SHOW_TIMINGS` affect only the test suite and CI; the `DEPLOY_*` variables, `SSH_PRIVATE_KEY`, and `FLEET_EXTRA_SETTINGS` belong to the deploy workflow; `BACKUP_*`, `FLEET_BACKUP_ENV`, and the libpq variables `PGUSER`, `PGPASSWORD`, `PGPORT` are read by the scripts in `ops/backup/` (in the deployment from `~/.config/fleet-cmdb/backup.env`, which the workflow writes and which holds no secret, and from the `fleet-cmdb` container's settings for the database host and password); and `EMAIL`, `DISPLAY_NAME`, `VM_HOSTNAME`, `TAGS`, `DESCRIPTION`, `HOST_ID`, `ONLINE_MINUTES`, `STALE_MINUTES`, `DAYS`, `REPORT_DAYS`, `GRACE_DAYS`, `COUNTS`, `FULL`, `ALLOW_WITHDRAWALS`, `DISABLE_MISSING`, and `NAME`, `SCOPES`, `EXPIRES_IN`, and `KEY_ID` (the `service_credentials:` tasks) are arguments of the `bin/rails` tasks named in these guides.
