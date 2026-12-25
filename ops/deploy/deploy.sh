#!/usr/bin/env bash
# Builds and runs the server on its VM (P1-O03): the "Build and run" step of .github/workflows/cd.yml, run there over
# SSH from the shipped code, and by Deploy CI in its recovery check (#138).
#
#   deploy.sh <dir> <sha> <database network> <jobs container: true|false> [<jobs container's memory in MiB, default 1536>]
#
# <dir> holds build-<sha>/ (server, docs/api, agent/trust, agent/release-keys) and the app's env file fleet-cmdb.env,
# which is deleted once the containers have started.
#
# The app's HTTPS listener is published on host port 443. DEPLOY_HTTPS_PORT changes that port, for Deploy CI only: a
# GitHub runner may have a program of its own on port 443 (#448). cd.yml does not set it.
#
# First it takes the backup lock (~/.local/state/fleet-cmdb/backup.lock, ops/backup/lock.sh), held through the build
# until the new app is up: it refuses at once while a restore runs, or while an unfinished restore left its marker
# (~/.local/state/fleet-cmdb/restore-incomplete), and waits up to 20 minutes for a running backup or restore drill,
# well inside cd.yml's 60-minute job timeout, so its own message is what fails the job. A running pg_dump holds a share lock on every table, so the new app's migrations would otherwise
# queue behind it, and every query on those tables behind the migrations (#138). The backup timer, in turn, waits for
# the deploy.
set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo "usage: deploy.sh <dir> <sha> <database network> <jobs container: true|false> [<jobs container's memory in MiB>]" >&2
  exit 2
fi
dir="$1" sha="$2" network="$3" jobs_container="$4" jobs_memory="${5:-1536}"
if ! [[ "$jobs_memory" =~ ^[1-9][0-9]{2,6}$ ]] || (( jobs_memory < 1024 )); then
  # An idle jobs container holds about 350 MiB and the largest real import adds about 310, so less would stop every import.
  echo "FLEET_JOBS_MEMORY_MB must be a whole number of MiB, at least 1024, not '$jobs_memory': the app was not replaced" >&2
  exit 2
fi
https_port="${DEPLOY_HTTPS_PORT:-443}"
if ! [[ "$https_port" =~ ^[1-9][0-9]{0,4}$ ]] || (( https_port > 65535 )); then
  echo "DEPLOY_HTTPS_PORT must be a port number from 1 to 65535, not '$https_port'" >&2
  exit 2
fi
cd "$dir"
echo "==> wait for any backup to finish (the backup lock)"
lock_file="$HOME/.local/state/fleet-cmdb/backup.lock"
mkdir -p "$(dirname "$lock_file")"
exec 9>> "$lock_file"
if ! flock -n 9; then
  holder="$(cat "$lock_file" 2> /dev/null || true)"
  if [[ "$holder" == restore* ]]; then
    echo "a restore is in progress ($holder): the app was not replaced. Deploy again when it has finished" >&2
    exit 1
  fi
  echo "waiting for: $holder"
  flock -w 1200 9 || { echo "still busy after 20 minutes: $holder. The app was not replaced; run the workflow again later" >&2; exit 1; }
fi
if [ -e "$HOME/.local/state/fleet-cmdb/restore-incomplete" ]; then
  echo "$(cat "$HOME/.local/state/fleet-cmdb/restore-incomplete"): the app was not replaced. Finish the restore first (docs/operations/backup-and-restore.md)" >&2
  exit 1
fi
printf 'deploy of %s since %s, pid %s\n' "$sha" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$$" > "$lock_file"
echo "==> database network $network"
docker network inspect "$network" >/dev/null \
  || { echo "the Docker network $network does not exist: start the PostgreSQL container first, or fix FLEET_DB_NETWORK" >&2; exit 1; }
echo "==> storage volume"
docker volume create fleet-cmdb_storage >/dev/null
echo "==> build fleet-cmdb:$sha"
docker build --pull -q --build-context api="build-$sha/docs/api" --build-context trust="build-$sha/agent/trust" --build-context release-keys="build-$sha/agent/release-keys" -t "fleet-cmdb:$sha" -t fleet-cmdb:latest "build-$sha/server"
echo "==> replace the container"
# The TCP listeners on the app's host port, on any address: "" when there are none (or no ss to ask).
port_listeners() {
  command -v ss >/dev/null 2>&1 || return 0
  ss -Hltn "sport = :$https_port" | awk '{print $4}' | xargs
}
# Whether the app container, running or not, is configured to publish its HTTPS listener on the port: its saved
# configuration (HostConfig.PortBindings), which does not change while it restarts, unlike `docker port`.
app_binds_port() {
  docker container inspect -f '{{range (index .HostConfig.PortBindings "3443/tcp")}}{{.HostPort}} {{end}}' fleet-cmdb 2>/dev/null \
    | tr ' ' '\n' | grep -qx "$https_port"
}
# A program other than the app on the port would make docker run fail once the old app is gone (#448). When no
# fleet-cmdb container is configured to publish the port, anything listening there is another program: refuse now,
# before anything is replaced. One that is configured to may own the listener (its docker-proxy), so it is left to
# the wait below and to docker run (review of #456).
if ! app_binds_port; then
  listeners="$(port_listeners)"
  if [ -n "$listeners" ]; then
    echo "port $https_port is in use by another program (listening on $listeners): the app was not replaced. Free the port (as root: ss -ltnp 'sport = :$https_port' names it), then deploy again" >&2
    exit 1
  fi
fi
# The jobs container goes first, so no job of the old commit runs against the new commit's migrations. It is
# removed when FLEET_JOBS_CONTAINER is off too, which goes back to one container. Stopped first (SIGTERM, up to
# 30 s), so Solid Queue releases the jobs it claimed instead of leaving them to fail as pruned.
docker stop -t 30 fleet-cmdb-jobs >/dev/null 2>&1 || true
docker rm -f fleet-cmdb-jobs >/dev/null 2>&1 || true
docker rm -f fleet-cmdb >/dev/null 2>&1 || true
# Waits up to 30 s for the old container to be gone and nothing to listen on the port (#448), then starts the new app
# whatever it found: the wait only adds time, and docker run decides, its own error printed below if it fails. A
# listener is not proof that Docker cannot bind (another address, or a daemon without userland proxies), so the wait
# must never end the service by itself (review of #456).
for _ in $(seq 1 30); do
  listeners="$(port_listeners)"
  if ! docker container inspect fleet-cmdb >/dev/null 2>&1 && [ -z "$listeners" ]; then released=yes; break; fi
  sleep 1
done
if [ -z "${released:-}" ]; then
  if docker container inspect fleet-cmdb >/dev/null 2>&1; then
    echo "warning: the old container fleet-cmdb is still there 30 s after docker rm -f; starting the new app anyway" >&2
  else
    echo "warning: port $https_port is still in use 30 s after the old container was removed (listening on $listeners); starting the new app anyway" >&2
  fi
fi
# No capabilities and no privilege gain (setuid): the app binds ports above 1024 and needs neither. --init: Docker's
# init is PID 1, forwards signals to the app and reaps orphans, such as an `xz -dc` child (UB-OSV) left by a worker
# that was killed outright (an OOM kill, or Solid Queue's exit! after its shutdown timeout). Docker's own error is
# printed with the step that failed, so the deploy's log says why (#448).
if ! err="$(docker run -d --init --name fleet-cmdb -p "$https_port:3443" --network "$network" --restart unless-stopped \
  --cap-drop ALL --security-opt no-new-privileges \
  -v fleet-cmdb_storage:/rails/storage --env-file fleet-cmdb.env "fleet-cmdb:$sha" 2>&1 >/dev/null)"; then
  echo "starting the app container failed (docker run): $err" >&2
  exit 1
fi
echo "==> wait for /up (the first start creates and migrates the databases)"
for _ in $(seq 1 60); do
  if docker exec fleet-cmdb curl -fsS -o /dev/null http://localhost:3000/up 2>/dev/null; then up=yes; break; fi
  sleep 5
done
if [ -z "${up:-}" ]; then docker logs --tail 100 fleet-cmdb; echo "the app did not answer /up" >&2; exit 1; fi
if [ "$jobs_container" = true ]; then
  # Started once the app has migrated the databases. No port; the same storage volume (job code writes release
  # files there); no capabilities and no privilege gain, which it never needs. Its settings are the app's
  # without the TLS certificate and key (FLEET_TLS_*): only Puma serves HTTPS, and this is the container that
  # parses downloaded feeds, uploads, and release archives. The env files are deleted below, and by the
  # clean-up step if this fails.
  # Its memory is limited (FLEET_JOBS_MEMORY_MB), with no swap on top (--memory-swap counts both), so a job that takes
  # too much is killed here, and not PostgreSQL or the app by the VM's own OOM killer (docs/operations/scaling.md).
  echo "==> start the jobs container"
  (umask 077 && grep -v '^FLEET_TLS_' fleet-cmdb.env > fleet-cmdb-jobs.env)
  if ! err="$(docker run -d --init --name fleet-cmdb-jobs --network "$network" --restart unless-stopped \
    --memory "${jobs_memory}m" --memory-swap "${jobs_memory}m" \
    --cap-drop ALL --security-opt no-new-privileges \
    -v fleet-cmdb_storage:/rails/storage --env-file fleet-cmdb-jobs.env "fleet-cmdb:$sha" ./bin/jobs 2>&1 >/dev/null)"; then
    rm -f fleet-cmdb-jobs.env
    echo "starting the jobs container failed (docker run): $err" >&2
    exit 1
  fi
  # A kernel that cannot limit memory, or swap, makes Docker drop the limit with a warning and start the container all the
  # same. The deploy goes on too, as it did before there was a limit, but says so (an annotation on the workflow run).
  if [ -n "$err" ]; then echo "::warning::Docker, starting the jobs container: ${err//$'\n'/ }"; fi
  limit=$(( jobs_memory * 1024 * 1024 ))
  has="$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' fleet-cmdb-jobs 2>/dev/null || true)"
  if [ "$has" != "$limit $limit" ]; then
    echo "::warning::the jobs container is not limited to $jobs_memory MiB of memory with no swap on top: Docker reports '${has:-nothing}' (memory, memory with swap), expected '$limit $limit'. Background jobs run, but a large one can take the server's memory (docs/operations/scaling.md)"
  fi
  rm -f fleet-cmdb-jobs.env
  # Up when its three workers (realtime, default, evaluation) have registered in the queue database.
  jobs_host="$(docker inspect -f '{{.Config.Hostname}}' fleet-cmdb-jobs)"
  for _ in $(seq 1 12); do
    workers="$(docker exec fleet-cmdb ./bin/rails runner 'print SolidQueue::Process.where(kind: "Worker", hostname: ARGV.first).count' "$jobs_host" 2>/dev/null || true)"
    [ "${workers:-0}" -ge 3 ] && break
    sleep 5
  done
  if [ "${workers:-0}" -lt 3 ]; then
    docker logs --tail 100 fleet-cmdb-jobs
    echo "the jobs container's workers did not start, so no background job runs: fix it, or set FLEET_JOBS_CONTAINER=false and run the workflow again" >&2
    exit 1
  fi
fi
rm -f fleet-cmdb.env
# The HTTPS listener agents and the tunnel use (inside the container; -k: this checks the listener, the deploy
# checked the certificate before shipping).
docker exec fleet-cmdb curl -fsSk -o /dev/null https://localhost:3443/up \
  || { docker logs --tail 100 fleet-cmdb; echo "the app does not answer HTTPS on 3443" >&2; exit 1; }
docker ps --filter name='^fleet-cmdb(-jobs)?$' --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
echo "/health: $(docker exec fleet-cmdb curl -s http://localhost:3000/health)"
docker images fleet-cmdb --format '{{.Tag}}' | grep -vx -e latest -e "$sha" | sed 's/^/fleet-cmdb:/' | xargs -r docker rmi >/dev/null || true
docker image prune -f >/dev/null
