#!/usr/bin/env bash
# Tests the jobs container's memory limit in ops/deploy/deploy.sh against a stub `docker`, for the servers Deploy CI does
# not have: a kernel that cannot limit memory, or only not swap, where Docker drops the limit, warns, and starts the
# container all the same. The deploy must say so and go on. Also that cd.yml hands the setting over. Deploy CI runs it;
# it needs bash and flock.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/home" "$root/deploy"
export HOME="$root/home" STUB_STATE="$root/state" PATH="$root/bin:$PATH" DEPLOY_HTTPS_PORT=9444
mkdir -p "$STUB_STATE"
printf '#!/bin/sh\n' > "$root/bin/ss"
cat > "$root/bin/docker" << 'EOF'
#!/usr/bin/env bash
s="$STUB_STATE"
echo "$*" >> "$s/calls"
case "$1" in
  container) exit 1 ;; # no app container yet
  run)
    case "$*" in *"--name fleet-cmdb-jobs"*)
      cat "$s/run_stderr" >&2
      exit "$(cat "$s/run_status")" ;;
    esac ;;
  inspect)
    case "$3" in
      *Hostname*) echo jobs ;;
      *HostConfig.Memory*) [ -s "$s/limits" ] || { echo "template parsing error" >&2; exit 1; }; cat "$s/limits" ;;
    esac ;;
  exec) case "$*" in *SolidQueue::Process*) echo 3 ;; esac ;;
esac
EOF
chmod +x "$root/bin/docker" "$root/bin/ss"

# deploy JOBS_CONTAINER [MEMORY]: runs deploy.sh, setting out, rc, and jobs_run (the jobs container's docker run).
deploy() {
  : > "$STUB_STATE/calls"
  echo PGHOST=postgres > "$root/deploy/fleet-cmdb.env"
  out="$(bash "$repo/ops/deploy/deploy.sh" "$root/deploy" abc fleet-db "$@" 2>&1)" && rc=0 || rc=$?
  jobs_run="$(grep -e '^run .*--name fleet-cmdb-jobs' "$STUB_STATE/calls" || true)"
}
# answers STDERR LIMITS [STATUS]: what docker prints for the jobs container's run, and reports of it afterwards.
answers() { printf '%s' "$1" > "$STUB_STATE/run_stderr"; printf '%s' "$2" > "$STUB_STATE/limits"; echo "${3:-0}" > "$STUB_STATE/run_status"; }
warnings() { grep -c '^::warning::' <<< "$out" || true; }

echo "== a server that applies the limit"
answers "" "1610612736 1610612736"
deploy true
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
contains "with 1536 MiB by default" "--memory 1536m --memory-swap 1536m" "$jobs_run"
answers "" "3221225472 3221225472"
deploy true 3072
expect "and with another value" "0 0" "$rc $(warnings)"
contains "which docker gets" "--memory 3072m --memory-swap 3072m" "$jobs_run"

echo "== one that cannot limit memory"
answers "WARNING: Your kernel does not support memory limit capabilities or the cgroup is not mounted. Limitation discarded." "0 -1"
deploy true
expect "the deploy succeeds and warns" "0 2" "$rc $(warnings)"
contains "with Docker's own words" "::warning::Docker, starting the jobs container: WARNING: Your kernel does not support memory limit" "$out"
contains "and what the container has" "not limited to 1536 MiB of memory with no swap on top: Docker reports '0 -1'" "$out"

echo "== one that cannot limit swap"
answers "WARNING: Your kernel does not support swap limit capabilities or the cgroup is not mounted. Memory limited without swap." "1610612736 -1"
deploy true
expect "the deploy succeeds and warns" "0 2" "$rc $(warnings)"
contains "with what the container has" "Docker reports '1610612736 -1'" "$out"

echo "== one whose Docker says nothing, or does not report the limit"
answers "" "0 0"
deploy true
expect "a limit dropped in silence is noticed" "0 1" "$rc $(warnings)"
answers "" ""
deploy true
expect "a limit that cannot be read back is a warning, not a failure" "0 1" "$rc $(warnings)"
contains "that says so" "Docker reports 'nothing'" "$out"

echo "== a jobs container that does not start still fails the deploy"
answers "no space left on device" "" 125
deploy true
expect "with Docker's error" "1 0" "$rc $(warnings)"
contains "as before" "starting the jobs container failed (docker run): no space left on device" "$out"

echo "== one container"
answers "" ""
deploy false
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
expect "and gives no container a limit" 0 "$(grep -c -e '--memory' "$STUB_STATE/calls" || true)"

echo "== cd.yml"
# shellcheck disable=SC2016 # the text of the workflow
expect "hands the setting to deploy.sh" 1 "$(grep -c "ops/deploy/deploy.sh' .* '\$JOBS_CONTAINER' '\$JOBS_MEMORY_MB'\"" "$repo/.github/workflows/cd.yml")"
# shellcheck disable=SC2016
expect "from FLEET_JOBS_MEMORY_MB, 1536 when it is unset" 1 "$(grep -cF "JOBS_MEMORY_MB: \${{ vars.FLEET_JOBS_MEMORY_MB || '1536' }}" "$repo/.github/workflows/cd.yml")"

exit "$failed"
