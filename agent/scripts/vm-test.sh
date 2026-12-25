#!/bin/bash
# Failure tests of agent updates on a disposable Debian 13 or Ubuntu 26.04 LTS VM (P1-AGENT-UPDATE, P1-A12,
# ADR 0018, UB-AGENT-INSTALL): the supervisor killed, and the VM restarted, in the middle of an update. Run by
# the CI workflow .github/workflows/agent-vm.yml on a GitHub-hosted runner:
#
#   scripts/vm-test.sh DIR IMAGE OUT [GROUP [DISTRO]]   (run from agent/, as the runner user; no sudo)
#
# DIR holds what the workflow prepared: test.key (a throwaway minisign key, never committed) and the
# musl agent builds that trust it (update-smoke-build.sh), fleet-agent-VERSION, as GROUP needs them.
# IMAGE is the distribution's official cloud image, already checked by the workflow: Debian's genericcloud
# image against Debian's SHA512SUMS, or Ubuntu's server cloud image against SHA256SUMS signed with Ubuntu's
# cloud image key. DISTRO says which it is: debian-13 (the default) or ubuntu-26.04. OUT receives the
# results: results.xml (JUnit), results.md, one log per scenario, and the VM's serial console.
#
# Both systems run the same scenarios. On Ubuntu the packages group also runs needrestart in Ubuntu's own
# default mode (its apt hook's `-m u`, no `$nrconf{restart}`), so the control under test is the agent's own
# NEEDRESTART_SUSPEND=1 on the upgrade step (UB-TASKS), with a positive control that the hook does restart
# without it, an update still being phased in (scenario 370), and a real upgrade from Ubuntu's archive whose
# results are recorded, not asserted (scenario 378). Ubuntu also runs scenario 312, the agent under Ubuntu's
# AppArmor defaults. On Ubuntu the agent is installed with the apt timers on, as on a real
# first boot, so the install page's apt-get may wait for unattended-upgrades' lock; only after the install are
# the timers switched off, and the test waits until nothing holds apt's or dpkg's locks, so unattended-upgrades
# cannot change the packages under a later check.
#
# GROUP picks the scenarios (#288). The groups are independent: each boots its own VM from the image
# and starts from the same fresh install, so CI runs them side by side, one VM each (agent-vm.yml).
#
#   all        every scenario below, in one VM, in the order below (the default)
#   install    290, 291, 300, 309 to 313: the install refusals, the tools line waiting out apt's lists
#              lock, the package report, what is in use, the config report, the inventory
#              against the VM's own tools, the units' sandbox exposure, and (Ubuntu) AppArmor (fleet-agent-1.0.0)
#   updates-a  301 to 304: the supervisor killed, a hard reset, a reboot after confirming (1.0.0, 1.0.1)
#   updates-b  305, 306, 308: a reboot before the switch, a crash loop, the units refresh (1.0.0, 1.0.1)
#   packages   370 to 373, 376, 377 (and 378 on Ubuntu): apply_package_updates, restart_service's refusals,
#              and the fleet profile's refusals (fleet-agent-1.0.0 is the fault build here, for the shorter
#              lock wait of scenario 371; see below)
#   recovery   375, a kill at the memory limit reported in the heartbeat, then 307, recovery mode (1.0.0,
#              1.1.0 the fault build, 1.1.1). 375 runs first: 307 leaves 1.1.1 with 1.1.0 as previous, so
#              1.0.0, which every scenario's reset starts from, is no longer installed after it.
#
# Every group ends with scenario 374, the memory and task limits, for the scenarios that ran in its VM. It
# does not count the one kill scenario 375 causes on purpose: it reads the journal only after the cursor 375
# leaves in $tmp/oom-expected-cursor once that kill is reported.
#
# The VM runs under QEMU with KVM when /dev/kvm is usable, and falls back to TCG (with longer
# timeouts) when not. It is configured by a cloud-init NoCloud seed with an SSH key generated here.
# scripts/update-stub.py runs on the runner as the agent API and release channel; the guest reaches it
# at QEMU's host address 10.0.2.2 under the name agent.example.lan. The agent is installed as the
# dashboard's install page says (#181): curl and minisign from Debian, the binary, manifest, and signature
# downloaded from the stub, the signature checked with minisign and the binary against the signed
# manifest, then the real installer (`fleet-agent install --token-stdin`), so the units, the layout, the
# config, and the credential are the ones a real install makes. The page fetches the release public key
# from the repository on GitHub; these releases are signed with a throwaway key, so the guest gets that
# key as the file the page's key command would write. Scenario 290 checks that the same commands refuse a
# tampered binary, a manifest signed by another key, and an older signed release, with nothing run.
#
# Every scenario starts from 1.0.0 installed and running, and ends by checking that exactly one working
# version runs: `current` and `previous` as expected, only those versions installed, the service
# active with that version's binary and no supervisor, a heartbeat the stub acknowledged (with the
# credential the installer received), the configuration unchanged, and the state still there. It also
# checks the update result the stub received.
#
#   kill before the switch   the supervisor is killed before it switches (it is held there by a
#                            drop-in for the test); the agent starts another, which installs 1.0.1
#   kill after the switch    the supervisor is killed after the switch; 1.0.1 still ends installed
#   hard reset unconfirmed   `reboot -ff` after the switch, before 1.0.1 confirms: rolled back at boot
#   reboot after confirming  1.0.1 is confirmed, then the VM restarts: 1.0.1 is kept
#   reboot before the switch the VM restarts while the supervisor is held before the switch: reported
#                            failed, 1.0.0 runs
#   crash loop and reboot    a release that crash-loops, switched to, then the VM restarts: rolled
#                            back (by the failure hook, as nothing else runs)
#   units refreshed          1.0.0 runs under units from before recovery mode (no recovery unit,
#                            OnFailure= names only the rollback unit); the confirmed update to 1.0.1
#                            writes the new version's units (`install --refresh-units`, #232), reloads
#                            systemd without restarting the service again, and 1.0.1's heartbeats
#                            report units.recovery true
#
# Every scenario also checks that recovery mode (fleet-agent-recovery.service, ADR 0030) is not running
# once it settles: OnFailure= starts it only once the service has given up (RestartMode=direct), and it exits
# at once when a rollback has restarted the service.
#
# Before them, one check of the package report (P2-AGENT-PACKAGES, AC-2.3): the report the agent sends
# at startup, under the real unit on the real image, lists exactly the VM's own dpkg listing, with the
# source package of each.
#
# Then what is in use (FR-2.6, VT-APPLICABILITY, scenario 309): test services listening on loopback and on
# the VM's LAN address named by package and class, sshd on every address, the reboot flag null without
# Debian's file and true with it, a socket-activated test service (systemd holds its socket) named, no
# address or port in the report, the agent's unit unchanged; then the
# library scan enabled in the local config, its transient unit carrying CAP_SYS_PTRACE alone with no
# network, the libraries listening test services map named with their class, a library no process
# maps not listed, and one upgraded under a running program stale.
#
# After them, the apply_package_updates task (P3-AGENT-UPDATES, AC-3.4, AC-3.5), delivered by the stub
# acting as the task API, against a local repository of tiny packages built in the guest
# (scripts/vm-test-packages.sh), with Debian's own sources set aside so the run is the same every time:
#
#   packages upgraded        a real apt-get upgrade: fvt-demo moves from 1.0 to 1.1, the held fvt-held
#                            and fvt-rm (whose upgrade would remove another package) stay and are
#                            reported held back, reboot_required is reported and the VM is
#                            not rebooted, needrestart names the service running the old executable and
#                            it is not restarted, and a package report with the new version follows.
#                            The library check (UB-TASKS, both systems): fvt-loadlib.service, whose own
#                            package is not upgraded, has fvt-lib's library loaded; fvt-lib moves to 1.1,
#                            the service keeps its main PID and needrestart's list names it. On Ubuntu,
#                            fvt-phased 1.1 is published with Phased-Update-Percentage 0: apt keeps it back
#                            and the result reports it held back and phased, while fvt-phsec 1.1, also at 0%
#                            but from a -security suite, is installed (apt's exemption). Then, on Ubuntu, the
#                            controls, each an fvt-lib upgrade in a unit with the task units' properties:
#                            with NEEDRESTART_SUSPEND alone the PID is kept, with neither the hook restarts it,
#                            and as the task runs but without the suspension what the hook does is recorded.
#   lock contention          another process holds the dpkg frontend lock: lock_timeout, nothing run.
#                            A release waits 300 s for the lock (LOCK_WAIT, D3). In the packages group
#                            fleet-agent-1.0.0 is the fault build (`--cfg fleet_vm_fault`), which reads
#                            a shorter wait from the state directory (src/vm_fault.rs, #288), so the
#                            scenario takes seconds; scenario 370 still checks apt's own
#                            DPkg::Lock::Timeout=300, and a unit test that a release waits 300 s. In
#                            the other groups fleet-agent-1.0.0 is a normal build, and "all" waits the
#                            full 300 s.
#   agent restarted          the agent restarts during the upgrade: the upgrade runs on in its unit, and
#                            the restarted agent reports it succeeded (threat model L8)
#   forced timeout           a maintainer script that hangs, with a 60 s deadline: timed_out, the whole
#                            process tree ended, the repair guidance in the output
#   restart refusals         restart_service on every SSH service the system ships, template instances
#                            included, and on aliases of them that the VM's allowlist names, is refused by
#                            the always-refused list (protected_service), and on every SSH socket by the name
#                            check (invalid_params); SSH is not restarted (DEC-15, #452)
#   outside the profile      /etc/os-release replaced by a release outside the fleet profile (Ubuntu 26.10,
#                            Debian 14): apply_package_updates and restart_service are refused with
#                            not_in_fleet_profile and the output names what the agent read, nothing runs;
#                            back in the profile, the restart runs (UB-TASKS, ADR 0036 decision 16)
#   Ubuntu's archive         (Ubuntu only; measured, recorded, not asserted) Ubuntu's own sources put back
#                            and the task run against the real archive: what it upgraded, what was
#                            phased, whether /run/reboot-required was written and for which packages, and
#                            needrestart's stock configuration. Only "no reboot" and "no task unit left"
#                            fail it. These are UB-SPIKE's VM questions (#379) as far as a cloud image
#                            answers them.
#   libc6 alone              the installed libc6 again with a higher version, its own files and maintainer scripts:
#                            its script does not write /run/reboot-required in the task's unit, and the task's
#                            result and the inventory still say that a reboot is required, until one (#487); then
#                            unpacked again before the agent runs in a boot: required too, unless the clock was set (#502)
#
# Last, recovery mode (#180, ADR 0030), with two more builds: fleet-agent-1.1.0, the VM fault build
# (src/vm_fault.rs; `VM_FAULT=1 update-smoke-build.sh`), and fleet-agent-1.1.1, a normal build:
#
#   crash loop on a confirmed version   tasks are enabled as the package scenarios enable them, with a
#                            10 s poll, and a refused task fills the ledger; 1.1.0 is installed and
#                            confirmed, and polls for tasks; then a file in the state
#                            directory makes its normal mode panic at every start. After exactly four
#                            failed starts systemd's start limit ends the restarts; only then does
#                            OnFailure= run (once), the rollback unit finds nothing to roll back, and
#                            recovery mode goes on: heartbeats that say why,
#                            from the same binary, with no
#                            capabilities, and no report or task poll. The server offers 1.1.1 (the
#                            "fixed release"): recovery mode installs it through the signed path, 1.1.1
#                            confirms in normal mode and polls for tasks, and recovery mode has stopped.
#                            The config (with [tasks]) and the ledger come through it all unchanged.
set -euo pipefail

dir=${1:?usage: scripts/vm-test.sh DIR IMAGE OUT [GROUP]}
image=${2:?usage: scripts/vm-test.sh DIR IMAGE OUT [GROUP]}
out=${3:?usage: scripts/vm-test.sh DIR IMAGE OUT [GROUP]}
group=${4:-all}
distro=${5:-debian-13}
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=update-test-lib.sh
. "$here/update-test-lib.sh"
# shellcheck source-path=SCRIPTDIR source=vm-test-record.sh
. "$here/vm-test-record.sh"

OLD=1.0.0
NEW=1.0.1
LOOPING=1.0.3
FAULTY=1.1.0
FIXED=1.1.1
# The file that makes the fault build's normal mode panic (src/vm_fault.rs).
POISON=vm-test-poison
# The VM fault build's one-shot leak (src/vm_fault.rs LEAK, #251).
LEAK=vm-test-leak
SERVER_NAME=agent.example.lan
PORT=8443
SSH_PORT=${VM_SSH_PORT:-2222}
# The local package repositories of scenario 313, served from the runner: one the test's manifest allows, one it does not.
REPO_PORT=8081
VENDOR_REPO=vendor.example.lan:$REPO_PORT
OTHER_REPO=other.example.lan:$REPO_PORT
CREDENTIAL="EXAMPLEkey01.EXAMPLE-secret-not-a-real-credential-0001"
ENROLL_TOKEN="EXAMPLE-enrollment-token-not-real-0001"
LIB=/usr/lib/fleet-agent
STATE=/var/lib/fleet-agent
HOLD=/run/fleet-agent-update-hold
DROPIN=/etc/systemd/system/fleet-agent-update.service.d
# A state record the agent never writes: the backup before a switch must carry it, and a rollback must
# put back exactly what it held, so a lost or skipped backup shows as a difference.
MARKER=vm-test-marker.json
# The fault build's lock wait (src/vm_fault.rs LOCK_WAIT_FILE), and the seconds the packages group sets.
LOCK_WAIT_FILE=vm-test-lock-wait-seconds
LOCK_WAIT_TEST=20

# The system the image runs: what os-release must say, and how the results name it.
case $distro in
    debian-13) os_id=debian os_version_id=13 os="Debian 13" ;;
    ubuntu-26.04) os_id=ubuntu os_version_id=26.04 os="Ubuntu 26.04 LTS" ;;
    *) echo "vm-test: unknown distro $distro (debian-13, ubuntu-26.04)" >&2; exit 2 ;;
esac

# The builds each group needs, and which of them are fault builds (the rest must not be).
case $group in
    all) builds=("$OLD" "$NEW" "$FAULTY" "$FIXED") faults=("$FAULTY") ;;
    install) builds=("$OLD") faults=() ;;
    updates-a | updates-b) builds=("$OLD" "$NEW") faults=() ;;
    packages) builds=("$OLD") faults=("$OLD") ;;
    recovery) builds=("$OLD" "$FAULTY" "$FIXED") faults=("$FAULTY") ;;
    *) echo "vm-test: unknown group $group (all, install, updates-a, updates-b, packages, recovery)" >&2; exit 2 ;;
esac
for file in test.key "${builds[@]/#/fleet-agent-}"; do
    [ -s "$dir/$file" ] || { echo "vm-test: missing $dir/$file" >&2; exit 2; }
done
[ -s "$image" ] || { echo "vm-test: missing image $image" >&2; exit 2; }
# Only a fault build has the fault (scripts/check-no-fault-hooks.sh proves a release has none).
fault_marker=$(sed -n 's/^pub const FAULT_HOOK_MARKER: &str = "\(.*\)";$/\1/p' src/test_support.rs)
[ -n "$fault_marker" ] || { echo "vm-test: FAULT_HOOK_MARKER not found in src/test_support.rs" >&2; exit 2; }
for version in "${builds[@]}"; do
    if [[ " ${faults[*]} " == *" $version "* ]]; then
        grep -aqF "$fault_marker" "$dir/fleet-agent-$version" || { echo "vm-test: fleet-agent-$version is not the fault build" >&2; exit 2; }
    elif grep -aqF "$fault_marker" "$dir/fleet-agent-$version"; then
        echo "vm-test: fleet-agent-$version contains the fault" >&2
        exit 2
    fi
done
old_is_fault_build=0
[[ " ${faults[*]} " != *" $OLD "* ]] || old_is_fault_build=1
image=$(cd "$(dirname "$image")" && pwd)/$(basename "$image")
mkdir -p "$out/logs"
out=$(cd "$out" && pwd)

if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    accel=kvm cpu=host slow=1
else
    accel=tcg cpu=max slow=4
    echo "vm-test: /dev/kvm is not usable; falling back to TCG (slower, timeouts x$slow)"
fi

tmp=$(mktemp -d)
stub=$tmp/stub
mkdir -p "$stub/releases"
events=$stub/events.jsonl
: > "$events"
stub_pid=
rollout=0
record_out=$out
record_tmp=$tmp

cleanup() {
    local status=$?
    set +e
    record_write "$status"
    [ ! -s "$out/results.md" ] || cat "$out/results.md"
    if [ -s "$tmp/qemu.pid" ]; then
        kill "$(cat "$tmp/qemu.pid")" 2> /dev/null || true
    fi
    [ -z "$stub_pid" ] || kill "$stub_pid" 2> /dev/null || true
    rm -rf "$tmp"
    exit "$status"
}
trap cleanup EXIT

# --- The VM -------------------------------------------------------------------------------------------

ssh-keygen -q -t ed25519 -N '' -C "vm-test throwaway" -f "$tmp/id"
ssh_opts=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes
    -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -i "$tmp/id")

# vm COMMAND: runs COMMAND as root in the guest, with bash.
vm() {
    ssh "${ssh_opts[@]}" -p "$SSH_PORT" tester@127.0.0.1 "sudo bash -c $(printf '%q' "$1")"
}
vm_ok() { vm "$1" > /dev/null 2>&1; }
put() { scp -q "${ssh_opts[@]}" -P "$SSH_PORT" "$1" "tester@127.0.0.1:$2"; }
boot_id() { vm 'cat /proc/sys/kernel/random/boot_id' 2> /dev/null; }

cat > "$tmp/user-data" << EOF
#cloud-config
hostname: vm-01
fqdn: vm-01.example.lan
manage_etc_hosts: false
ssh_pwauth: false
users:
  - name: tester
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $(cat "$tmp/id.pub")
write_files:
  - path: /etc/hosts
    content: |
      127.0.0.1 localhost
      127.0.1.1 vm-01.example.lan vm-01
      10.0.2.2 $SERVER_NAME ${VENDOR_REPO%:*} ${OTHER_REPO%:*}
EOF
printf 'instance-id: vm-test-01\nlocal-hostname: vm-01\n' > "$tmp/meta-data"
genisoimage -quiet -output "$tmp/seed.iso" -volid cidata -joliet -rock "$tmp/user-data" "$tmp/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$tmp/disk.qcow2" 8G

qemu-system-x86_64 -name vm-01 -machine "q35,accel=$accel" -cpu "$cpu" -m 2048 -smp 2 \
    -drive "file=$tmp/disk.qcow2,if=virtio,format=qcow2" \
    -drive "file=$tmp/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" -device virtio-net-pci,netdev=net0 \
    -display none -serial "file:$out/console.log" -daemonize -pidfile "$tmp/qemu.pid"

# --- Waiting, reporting -------------------------------------------------------------------------------

# wait_until WHAT SECONDS COMMAND...: runs COMMAND every second until it succeeds, for at most SECONDS
# (times the TCG factor). A wait of 5 s or more is logged, so the job log shows where a scenario's time goes.
wait_until() {
    local what=$1 seconds=$(($2 * slow)) end start=$SECONDS
    shift 2
    end=$((SECONDS + seconds))
    until "$@"; do
        ((SECONDS < end)) || fail "gave up after ${seconds}s waiting for $what"
        sleep 1
    done
    ((SECONDS - start < 5)) || echo "vm-test: waited $((SECONDS - start))s for $what"
}

ssh_up() { vm_ok true; }

# booted_since BOOT_ID: the VM answers, from a boot other than BOOT_ID.
booted_since() {
    local now
    now=$(boot_id) || return 1
    [ -n "$now" ] && [ "$now" != "$1" ]
}

# reboot_vm soft|hard: `systemctl reboot`, or `reboot -ff` (no sync, no unmount: a reset), then waits
# for SSH from the new boot.
reboot_vm() {
    local before
    before=$(boot_id)
    [ -n "$before" ] || fail "cannot read the boot id before the reboot"
    case $1 in
        soft) vm 'systemctl reboot' > /dev/null 2>&1 || true ;;
        hard) timeout 10 ssh "${ssh_opts[@]}" -p "$SSH_PORT" tester@127.0.0.1 'sudo reboot -ff' > /dev/null 2>&1 || true ;;
    esac
    wait_until "the VM to come back after a $1 reboot" 300 booted_since "$before"
    echo "rebooted ($1); boot id $(boot_id)"
}

event_exists() { jq -e -s "$1" "$events" > /dev/null 2>&1; }
heartbeat_from() {
    event_exists "[.[] | select(.kind == \"heartbeat\" and .agent_version == \"$1\" and .status == 200 and .at > $since)] | length > 0"
}
result_accepted() {
    event_exists "[.[] | select(.kind == \"result\" and .status == 200 and .body.rollout_id == $rollout)] | length > 0"
}
accepted_result() {
    jq -cs "[.[] | select(.kind == \"result\" and .status == 200 and .body.rollout_id == $rollout)] | last" "$events"
}

set_plan() {
    printf '%s' "$1" > "$stub/plan.json.new"
    mv "$stub/plan.json.new" "$stub/plan.json"
}

# offer RELEASE VERSION [EXTRA_PLAN_JSON]: the server starts offering a release for rollout $rollout.
offer() {
    local extra=${3:-}
    [ -n "$extra" ] || extra='{}'
    set_plan "$(jq -nc --argjson id "$rollout" --arg version "$2" --arg release "$1" --argjson extra "$extra" \
        '{directive: {rollout_id: $id, version: $version, release: $release}} + $extra')"
}

link_of() { vm "readlink $LIB/$1 || true" 2> /dev/null; }
current_is() { [ "$(link_of current)" = "versions/$1" ]; }

# hold_supervisor on|off: a drop-in that makes the supervisor's unit wait, before it does anything,
# while $HOLD exists. Test scaffolding only: it lets a scenario stop an update before the switch.
hold_supervisor() {
    case $1 in
        on)
            vm "mkdir -p $DROPIN && printf '%s\n' '[Service]' 'ExecStart=' \
'ExecStart=/bin/sh -c \"while [ -e $HOLD ]; do sleep 0.2; done; exec $LIB/versions/$OLD/fleet-agent update-supervise --config /etc/fleet-agent/config.toml\"' \
> $DROPIN/hold.conf && touch $HOLD && systemctl daemon-reload"
            ;;
        off) vm "rm -f $HOLD; rm -rf $DROPIN; systemctl daemon-reload" ;;
    esac
}

held_before_switch() {
    vm_ok "systemctl is-active --quiet fleet-agent-update && grep -Eq '\"phase\": ?\"staged\"' $STATE/update.json \
        && systemctl show -p ExecStart fleet-agent-update | grep -q fleet-agent-update-hold"
}

# reset: 1.0.0 installed and running, no update in progress, the stub offering nothing.
reset() {
    wait_until "SSH" 300 ssh_up
    set_plan '{}'
    vm "systemctl stop fleet-agent-update fleet-agent fleet-agent-rollback fleet-agent-recovery 2>/dev/null || true
        systemctl reset-failed fleet-agent fleet-agent-update fleet-agent-rollback fleet-agent-recovery 2>/dev/null || true
        rm -f $HOLD; rm -rf $DROPIN; systemctl daemon-reload
        find $LIB/versions -mindepth 1 -maxdepth 1 ! -name $OLD -exec rm -rf {} +
        rm -f $LIB/previous
        ln -sfn versions/$OLD $LIB/current
        rm -rf $STATE/update $STATE/update.json $STATE/update-confirmed.json $STATE/update-result.json $STATE/update.lock
        rm -f $STATE/$POISON $STATE/$LEAK $STATE/recovery.json $STATE/last-failure.json
        systemctl start fleet-agent"
    since=$(date +%s.%N)
    wait_until "a heartbeat from $OLD" 90 heartbeat_from "$OLD"
    marker_original="rollout $rollout: state $OLD wrote before the update ($(date +%s%N))"
    write_marker "$marker_original"
    marker_expected=$marker_original
}

write_marker() {
    vm "printf '%s' $(printf '%q' "$1") > $STATE/$MARKER && chmod 0600 $STATE/$MARKER && sync"
}

# change_state: the state changes while the new version runs (after the backup was taken). A rollback
# must undo this; a confirmed update must keep it.
change_state() {
    marker_changed="rollout $rollout: state changed while the new version ran"
    write_marker "$marker_changed"
}

# The update has settled: no update record, no outcome waiting to be posted, no supervisor or rollback
# unit running, and the service active. Prints what has not settled yet.
unsettled() {
    vm "s=''
        [ ! -e $STATE/update.json ] || s=\"\$s the update record $STATE/update.json is still there;\"
        [ ! -e $STATE/update-result.json ] || s=\"\$s the outcome in $STATE/update-result.json is not yet accepted;\"
        for u in fleet-agent-update fleet-agent-rollback fleet-agent-recovery; do
            a=\$(systemctl show -p ActiveState --value \$u)
            case \$a in inactive|failed|'') ;; *) s=\"\$s \$u is \$a;\" ;; esac
        done
        a=\$(systemctl show -p ActiveState --value fleet-agent)
        [ \"\$a\" = active ] || s=\"\$s fleet-agent is \$a;\"
        printf '%s' \"\$s\"" 2> /dev/null || echo " the VM does not answer;"
}


# wait_settled: an accepted result is published before the supervisor cleans up and restarts the service,
# so the final layout is inspected only once the update has settled.
wait_settled() {
    local seconds=$((180 * slow)) end left
    end=$((SECONDS + seconds))
    while true; do
        left=$(unsettled)
        [ -n "$left" ] || return 0
        ((SECONDS < end)) || fail "the update did not settle within ${seconds}s:$left"
        sleep 1
    done
}

# expect_result OUTCOME REPORTER [REASON_TEXT]: the update result the stub accepted for this rollout.
expect_result() {
    local result outcome reporter reason
    wait_until "the update result" 300 result_accepted
    result=$(accepted_result)
    outcome=$(jq -r '.body.outcome' <<< "$result")
    reporter=$(jq -r '.agent_version' <<< "$result")
    reason=$(jq -r '.body.reason // ""' <<< "$result")
    echo "result: $outcome, reported by $reporter${reason:+: $reason}"
    printf '%s' "$outcome${reason:+: $reason}" > "$tmp/last-result"
    [ "$outcome" = "$1" ] || fail "the result is $outcome, expected $1"
    [ "$reporter" = "$2" ] || fail "the result was reported by $reporter, expected $2"
    if [ -n "${3:-}" ]; then
        [[ $reason == *"$3"* ]] || fail "the reason does not mention \"$3\": $reason"
    fi
}

# expect_one_version VERSION PREVIOUS: exactly one working version runs (PREVIOUS "-" means no link).
expect_one_version() {
    local version=$1 previous=$2 installed expected pid exe runs t marker
    wait_settled
    [ "$(link_of current)" = "versions/$version" ] || fail "current is $(link_of current), expected versions/$version"
    if [ "$previous" = - ]; then
        [ -z "$(link_of previous)" ] || fail "previous is $(link_of previous), expected none"
        expected=$version
    else
        [ "$(link_of previous)" = "versions/$previous" ] || fail "previous is $(link_of previous), expected versions/$previous"
        expected=$(printf '%s\n' "$version" "$previous" | sort -u | tr '\n' ' ')
    fi
    installed=$(vm "ls $LIB/versions" | sort -u | tr '\n' ' ')
    expected=$(printf '%s\n' "$expected" | tr ' ' '\n' | sed '/^$/d' | sort -u | tr '\n' ' ')
    [ "$installed" = "$expected" ] || fail "installed versions are '$installed', expected '$expected'"
    pid=$(vm 'systemctl show -p MainPID --value fleet-agent')
    exe=$(vm "readlink /proc/$pid/exe")
    [ "$exe" = "$LIB/versions/$version/fleet-agent" ] || fail "the service runs $exe, expected version $version"
    runs=$(vm "pgrep -c -f '^$LIB/current/fleet-agent run' || true")
    [ "$runs" = 1 ] || fail "$runs agent processes run, expected 1"
    t=$(date +%s.%N)
    since=$t
    wait_until "a heartbeat from $version acknowledged by the server" 90 heartbeat_from "$version"
    [ "$(vm 'sha256sum /etc/fleet-agent/config.toml')" = "$config_sum" ] || fail "the configuration (and credential) changed"
    for file in $empty_state_files; do
        vm_ok "test -f $STATE/$file" || fail "$STATE/$file is gone"
    done
    for file in $state_files; do
        vm_ok "test -s $STATE/$file" || fail "$STATE/$file is gone"
    done
    marker=$(vm "cat $STATE/$MARKER" 2> /dev/null || echo "(missing)")
    [ "$marker" = "$marker_expected" ] \
        || fail "the state record $MARKER holds '$marker', expected '$marker_expected' (state lost, or not restored by the rollback)"
    event_exists '[.[] | select(.kind == "unauthorised")] | length == 0' || fail "the stub saw a request without the credential"
    echo "one version runs: $version (previous: $previous); heartbeat acknowledged; configuration and credential unchanged; state record as expected"
}

# --- The install page's commands (#181) ---------------------------------------------------------------

# Exactly the text of the dashboard's commands (server/app/helpers/agent_releases_helper.rb), for a server whose
# certificate authority curl must be given, as with Cloudflare's Origin CA; server/spec/requests/agent_installs_spec.rb
# fails if they drift apart. INSTALL_TOOLS is the scripted install's tools line (install_tools_script, as in the
# cloud-init snippet): as root, without sudo, waiting for dpkg's lock and trying apt-get update again, at most 10
# times 30 s apart, while another apt run holds the lists lock (scenario 291).
# shellcheck disable=SC2016 # expanded in the guest
INSTALL_TOOLS='i=0; until apt-get -o DPkg::Lock::Timeout=600 update; do i=$((i + 1)); [ "$i" -lt 10 ] || { echo "apt-get update failed 10 times; another apt run may hold /var/lib/apt/lists/lock, or the VM cannot reach its package mirror" >&2; exit 1; }; echo "apt-get update failed (apt may be busy); trying again in 30 s ($i of 10)" >&2; sleep 30; done && apt-get -o DPkg::Lock::Timeout=600 install -y curl minisign'
# install_commands NAME: the download and check commands for the stub's release NAME (in place of the version in the
# URLs), checking for release $OLD. The page's first two lines (a new private directory, and the CA certificate from
# GitHub) are replaced by run_install_commands: the test's CA is a throwaway one, not on GitHub.
install_commands() {
    local s="https://$SERVER_NAME:$PORT" n=$1 e=${OLD//./\\.}
    cat << EOF
curl -fL --cacert fleet-server-ca.pem -o fleet-agent $s/api/v1/releases/$n/binary
curl -fL --cacert fleet-server-ca.pem -o fleet-agent.manifest.json $s/api/v1/releases/$n/manifest
curl -fL --cacert fleet-server-ca.pem -o fleet-agent.manifest.json.minisig $s/api/v1/releases/$n/signature
minisign -V -p fleet-release-key.pub -m fleet-agent.manifest.json -o | sed -n 's/^{"format":"fleet-agent-release-manifest\/1","version":"$e","target":"x86_64-unknown-linux-musl","sha256":"\([0-9a-f]\{64\}\)","size":[0-9]*}$/\1  fleet-agent/p' | sha256sum -c
EOF
}

# install_release NAME BINARY KEY [VERSION]: release VERSION (default $OLD) signed with KEY as the release workflow
# signs it (its trusted comment), as the stub's release NAME.
install_release() {
    local d=$stub/releases/$1 version=${4:-$OLD}
    mkdir -p "$d"
    cp "$2" "$d/fleet-agent"
    "$here/release-manifest.sh" "$version" "$UPDATE_TEST_TARGET" "$d/fleet-agent" > "$d/manifest.json"
    minisign -S -s "$3" -m "$d/manifest.json" -x "$d/manifest.json.minisig" \
        -t "fleet-agent $version $UPDATE_TEST_TARGET release manifest" > /dev/null
}

# run_install_commands NAME: runs install_commands NAME as root in a new /root/install-NAME in the guest, with the
# CA file and the release key the page's commands would fetch from GitHub (/root is root-only, as the page's
# `mktemp -d` directory is private). The downloads' output
# (curl's progress) goes to stderr; the check's output, which the page says it must print, to stdout.
run_install_commands() {
    local d=/root/install-$1
    vm "rm -rf $d && mkdir $d && cp /tmp/ca.pem $d/fleet-server-ca.pem && cp /tmp/release-key.pub $d/fleet-release-key.pub"
    vm "set -e; cd $d; $(install_commands "$1" | sed '$d')" >&2 2>&1
    vm "cd $d && $(install_commands "$1" | tail -n 1)" 2>&1
}

# First install (#181): the commands refuse a binary that is not the signed one, a manifest signed by a key other
# than the repository's, and an older release signed with the right key but served under this release's URLs
# (review of #219), and nothing has run. Each refused binary would leave a marker if it ran.
install_refusals() {
    local name output expected
    for name in tampered other-key older; do
        if output=$(run_install_commands "$name-$OLD"); then
            fail "the install commands accepted the $name release: $output"
        fi
        echo "$name: refused:"
        printf '%s\n' "$output"
        [[ $output != *"fleet-agent: OK"* ]] || fail "the $name release printed fleet-agent: OK"
        case $name in
            tampered) expected="fleet-agent: FAILED" ;;
            other-key) expected="Signature key id in fleet-agent.manifest.json.minisig is" ;;
            older) expected="no properly formatted checksum lines found" ;;
        esac
        [[ $output == *"$expected"* ]] || fail "the $name release was not refused with: $expected"
        vm_ok "test ! -e /tmp/refused-ran" || fail "the refused $name binary ran"
    done
    printf '%s' "a tampered binary, another key's manifest, and an older release refused, nothing run" > "$tmp/last-result"
}

# 291: the scripted install's tools line (the cloud-init snippet's) waits out another apt run that holds the lists
# lock, as the system's own apt-daily may on a first boot: apt-get update fails at once on that lock, and the line
# tries it again 30 s later (review of #419). The tools are installed already, so the install is a no-op.
tools_wait_for_lists_lock() {
    local output started took
    vm "systemd-run --quiet --unit=fvt-listslock python3 -c 'import fcntl, os, time
fd = os.open(\"/var/lib/apt/lists/lock\", os.O_RDWR | os.O_CREAT, 0o640)
fcntl.lockf(fd, fcntl.LOCK_EX)
time.sleep(45)'"
    wait_until "the test to hold the apt lists lock" 30 vm_ok "systemctl is-active --quiet fvt-listslock && ! python3 -c 'import fcntl, os; fcntl.lockf(os.open(\"/var/lib/apt/lists/lock\", os.O_RDWR), fcntl.LOCK_EX | fcntl.LOCK_NB)' 2> /dev/null"
    started=$SECONDS
    output=$(vm "export DEBIAN_FRONTEND=noninteractive; $INSTALL_TOOLS > /dev/null" 2>&1) || {
        vm 'systemctl stop fvt-listslock 2> /dev/null' || true
        fail "the tools line failed while the lists lock was held: $output"
    }
    took=$((SECONDS - started))
    vm 'systemctl stop fvt-listslock 2> /dev/null; systemctl reset-failed fvt-listslock 2> /dev/null' || true
    printf '%s\n' "$output" | tail -n 5
    [[ $output == *"trying again in 30 s (1 of 10)"* ]] || fail "the tools line did not try apt-get update again: $output"
    ((took >= 30)) || fail "the tools line finished after ${took}s, before the held lock was let go"
    printf '%s' "apt-get update tried again while the lists lock was held, then succeeded after ${took}s" > "$tmp/last-result"
}

# --- Setup --------------------------------------------------------------------------------------------

make_certs "$tmp" "$SERVER_NAME"
install_release "$OLD" "$dir/fleet-agent-$OLD" "$dir/test.key"
# The refused releases: a script that would leave a marker if it ran, changed after it was signed, and signed with
# another throwaway key.
mkscript "$tmp/refused.sh" "$OLD" "touch /tmp/refused-ran"
install_release "tampered-$OLD" "$tmp/refused.sh" "$dir/test.key"
printf '# changed after signing\n' >> "$stub/releases/tampered-$OLD/fleet-agent"
minisign -G -W -p "$tmp/other.pub" -s "$tmp/other.key" > /dev/null
install_release "other-key-$OLD" "$tmp/refused.sh" "$tmp/other.key"
install_release "older-$OLD" "$tmp/refused.sh" "$dir/test.key" 0.9.0
# The update releases this group's builds allow.
if [ -s "$dir/fleet-agent-$NEW" ]; then
    mkrelease "$stub/releases" good "$NEW" "$dir/fleet-agent-$NEW" "$dir/test.key"
fi
mkscript "$tmp/loops.sh" "$LOOPING" "echo \"vm-test: release $LOOPING started\" >&2; sleep 2; exit 1"
mkrelease "$stub/releases" crash_loop "$LOOPING" "$tmp/loops.sh" "$dir/test.key"
if [ -s "$dir/fleet-agent-$FAULTY" ] && [ -s "$dir/fleet-agent-$FIXED" ]; then
    mkrelease "$stub/releases" faulty "$FAULTY" "$dir/fleet-agent-$FAULTY" "$dir/test.key"
    mkrelease "$stub/releases" fixed "$FIXED" "$dir/fleet-agent-$FIXED" "$dir/test.key"
fi

STUB_PUBLIC_URL="https://$SERVER_NAME:$PORT" STUB_CREDENTIAL="$CREDENTIAL" STUB_ENROLL_TOKEN="$ENROLL_TOKEN" \
    python3 "$here/update-stub.py" "$PORT" "$tmp/cert.pem" "$tmp/key.pem" "$stub" &
stub_pid=$!

echo "vm-test: booting $os ($accel)"
started=$SECONDS
since=0
wait_until "SSH on the first boot" 300 ssh_up
vm 'cloud-init status --wait > /dev/null || true'
# shellcheck disable=SC2016 # expanded in the guest
[ "$(vm '. /etc/os-release; echo "$ID $VERSION_ID"')" = "$os_id $os_version_id" ] \
    || fail "the image is not $os: $(vm 'cat /etc/os-release')"
# shellcheck disable=SC2016 # expanded in the guest
echo "vm-test: booted in $((SECONDS - started))s: $(vm '. /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"')"

# Journals from earlier boots are wanted when a scenario fails after a reboot.
vm 'mkdir -p /var/log/journal && systemd-tmpfiles --create --prefix /var/log/journal && systemctl restart systemd-journald'
put "$tmp/ca.pem" /tmp/ca.pem
put "$dir/test.pub" /tmp/release-key.pub
echo "vm-test: installing $OLD as the install page says"
vm "export DEBIAN_FRONTEND=noninteractive; $INSTALL_TOOLS > /dev/null"
check_output=$(run_install_commands "$OLD") || fail "the install commands refused release $OLD: $check_output"
expected_output="Signature and comment signature verified
Trusted comment: fleet-agent $OLD $UPDATE_TEST_TARGET release manifest
fleet-agent: OK"
[ "$check_output" = "$expected_output" ] || fail "the check printed '$check_output', expected '$expected_output'"
echo "vm-test: the check printed what the page says:"
printf '%s\n' "$check_output"
vm "cd /root/install-$OLD && chmod +x fleet-agent && printf '%s\n' '$ENROLL_TOKEN' | ./fleet-agent install --server https://$SERVER_NAME:$PORT --ca-file fleet-server-ca.pem --token-stdin"
# Shorter intervals than production, so the test takes minutes: a heartbeat every 10 s and a minute to
# confirm an update.
vm "printf '%s\n' '' 'update_confirm_seconds = 60' '' '[heartbeat]' 'interval_seconds = 10' 'min_seconds = 10' 'max_seconds = 60' \
    >> /etc/fleet-agent/config.toml && $LIB/current/fleet-agent check-config > /dev/null && systemctl restart fleet-agent"
config_sum=$(vm 'sha256sum /etc/fleet-agent/config.toml')
# Files with content must keep it; empty ones (the task ledger and its lock with no task yet, P3-A02)
# must still be there.
# A write in progress (src/fsx.rs TEMP_MARKER, renamed over its file a moment later) is not state: a snapshot taken
# during a heartbeat's write once listed one, and every later check failed on it (#419's run 48066811738).
# Nor is last-stop.json (src/process.rs LAST_STOP): the unit's ExecStopPost= writes it when the agent stops, and the
# next process deletes it once it has read it, so a snapshot taken just after the restart above could list it (#451).
# Nor are the other files the agent deletes by itself: write-probe (src/state.rs WRITE_PROBE), made and removed at every
# start; task-result.json (src/tasks/ledger.rs RESULT_FILE), until the server has the result; and recovery.json and
# last-failure.json (src/recovery.rs), until normal mode has run for a while. Whole names, so nothing else is skipped.
SNAPSHOT_SKIP="! -name 'update*' ! -name '*.fleet-agent-tmp-*' ! -name last-stop.json ! -name write-probe ! -name task-result.json ! -name recovery.json ! -name last-failure.json"
state_files=$(vm "cd $STATE && find . -maxdepth 1 -type f -size +0 $SNAPSHOT_SKIP -printf '%f '")
empty_state_files=$(vm "cd $STATE && find . -maxdepth 1 -type f -empty $SNAPSHOT_SKIP -printf '%f '")
echo "vm-test: installed; state files: $state_files; empty: $empty_state_files"
# The units this branch's installer writes, which every build here carries (#232).
UNIT_DIR=/etc/systemd/system
units_sum=$(vm "cd $UNIT_DIR && sha256sum fleet-agent.service fleet-agent-rollback.service fleet-agent-recovery.service")

# apt_idle: apt-daily and apt-daily-upgrade (which runs unattended-upgrades) are not running, and nothing holds
# apt's or dpkg's locks: each is taken and let go at once, with the same fcntl lock apt and dpkg take. Process
# names are not used: unattended-upgrades.service's idle shutdown helper, which runs all the time, has the same
# 15-character name as the upgrader (review of #419).
cat > "$tmp/apt-idle.py" << 'EOF'
import fcntl, os, sys
for path in ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock"):
    try:
        fd = os.open(path, os.O_RDWR)
    except FileNotFoundError:
        continue
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print(path, "is held")
        sys.exit(1)
    finally:
        os.close(fd)
EOF
apt_idle() {
    vm_ok '! systemctl is-active --quiet apt-daily.service apt-daily-upgrade.service && python3 /tmp/vm-test-apt-idle.py'
}
if [ "$distro" = ubuntu-26.04 ]; then
    # Test scaffolding (see the top). The install above ran with the apt timers on, as on a real first boot
    # (baseline B5), its apt-get waiting for dpkg's lock. From here on they are off, and apt must be idle, so
    # unattended-upgrades cannot change the packages under the dpkg-query check or a later scenario.
    put "$tmp/apt-idle.py" /tmp/vm-test-apt-idle.py
    vm 'systemctl disable --now apt-daily.timer apt-daily-upgrade.timer > /dev/null 2>&1 || true'
    idle_end=$((SECONDS + 600 * slow))
    until apt_idle; do
        if ((SECONDS >= idle_end)); then
            vm "python3 /tmp/vm-test-apt-idle.py; systemctl list-jobs --no-pager; systemctl status --no-pager apt-daily.service apt-daily-upgrade.service | head -n 20
                ps -eo pid,etimes,comm,args | grep -E 'apt|dpkg|unattended' | grep -v grep" 2>&1 || true
            fail "gave up after $((600 * slow))s waiting for apt to be idle after the install"
        fi
        sleep 2
    done
    echo "vm-test: apt is idle and its timers are off, $((SECONDS - started))s after the boot began"
fi

# --- Scenarios ----------------------------------------------------------------------------------------

kill_before_switch() {
    rollout=$1
    reset
    hold_supervisor on
    offer good "$NEW"
    wait_until "the supervisor to start and be held before the switch" 120 held_before_switch
    current_is "$OLD" || fail "switched while held"
    vm 'systemctl kill --signal=SIGKILL fleet-agent-update'
    wait_until "the killed supervisor to be gone" 30 vm_ok '! systemctl is-active --quiet fleet-agent-update'
    vm_ok "test -e $STATE/update.json" || fail "the update record is gone after the kill"
    current_is "$OLD" || fail "current changed by the kill"
    hold_supervisor off
    expect_result succeeded "$NEW"
    expect_one_version "$NEW" "$OLD"
}

kill_after_switch() {
    rollout=$1
    reset
    offer good "$NEW" "{\"slow_heartbeat\": {\"version\": \"$NEW\", \"seconds\": 8}}"
    wait_until "the switch to $NEW" 120 current_is "$NEW"
    vm 'systemctl kill --signal=SIGKILL fleet-agent-update' || fail "no supervisor to kill"
    change_state
    expect_result succeeded "$NEW"
    # A confirmed update keeps what the new version wrote.
    marker_expected=$marker_changed
    expect_one_version "$NEW" "$OLD"
}

reset_after_switch() {
    rollout=$1
    reset
    # The new version's heartbeats are answered late, so it cannot confirm before the reset.
    offer good "$NEW" "{\"slow_heartbeat\": {\"version\": \"$NEW\", \"seconds\": 20}}"
    wait_until "the switch to $NEW" 120 current_is "$NEW"
    change_state
    reboot_vm hard
    expect_result rolled_back "$OLD" "restarted"
    # The rollback restores the state backed up before the switch, and `previous` as it was (none).
    expect_one_version "$OLD" -
}

reboot_after_confirmation() {
    rollout=$1
    reset
    offer good "$NEW"
    expect_result succeeded "$NEW"
    wait_settled
    change_state
    marker_expected=$marker_changed
    reboot_vm soft
    expect_one_version "$NEW" "$OLD"
    local results
    results=$(jq -s "[.[] | select(.kind == \"result\" and .status == 200 and .body.rollout_id == $rollout) | .body.outcome] | unique | join(\",\")" "$events")
    [ "$results" = '"succeeded"' ] || fail "results for the rollout after the reboot: $results"
}

reboot_before_switch() {
    rollout=$1
    reset
    hold_supervisor on
    offer good "$NEW"
    wait_until "the supervisor to start and be held before the switch" 120 held_before_switch
    reboot_vm soft
    expect_result failed "$OLD" "restarted"
    hold_supervisor off
    expect_one_version "$OLD" -
}

crash_loop_and_reboot() {
    rollout=$1
    reset
    offer crash_loop "$LOOPING"
    wait_until "the switch to $LOOPING" 120 current_is "$LOOPING"
    change_state
    reboot_vm soft
    expect_result rolled_back "$OLD" "restarted"
    expect_one_version "$OLD" - # `previous` put back as it was before the update (none)
    vm "journalctl -b -u fleet-agent-rollback --no-pager -o cat" | grep -q "update supervisor finished" \
        || fail "the failure hook did not run after the reboot"
}

# heartbeat_units VERSION true|false: an acknowledged heartbeat from VERSION since $since whose units.recovery is that.
heartbeat_units() {
    event_exists "[.[] | select(.kind == \"heartbeat\" and .agent_version == \"$1\" and .status == 200 and .at > $since and .units.recovery == $2)] | length > 0"
}

# #232: an agent whose units are from before recovery mode gets this release's units from a confirmed update, without
# another restart, and its heartbeats then say recovery mode is set up.
units_refreshed() {
    rollout=$1
    reset
    vm "sed -i -e 's/^OnFailure=fleet-agent-rollback.service fleet-agent-recovery.service\$/OnFailure=fleet-agent-rollback.service/' \
            -e '/^RestartMode=direct\$/d' $UNIT_DIR/fleet-agent.service
        rm -f $UNIT_DIR/fleet-agent-recovery.service
        systemctl daemon-reload && systemctl restart fleet-agent"
    vm_ok "! systemctl show -p OnFailure --value fleet-agent | grep -q fleet-agent-recovery" || fail "the old units still name the recovery unit"
    since=$(date +%s.%N)
    wait_until "a heartbeat from $OLD saying recovery mode is not set up" 90 heartbeat_units "$OLD" false
    local cursor starts
    cursor=$(vm "journalctl -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p'")
    [ -n "$cursor" ] || fail "cannot read the journal's cursor"
    offer good "$NEW"
    expect_result succeeded "$NEW"
    [ "$(cat "$tmp/last-result")" = succeeded ] || fail "the result has a note: $(cat "$tmp/last-result")"
    expect_one_version "$NEW" "$OLD"
    [ "$(vm "cd $UNIT_DIR && sha256sum fleet-agent.service fleet-agent-rollback.service fleet-agent-recovery.service")" = "$units_sum" ] \
        || fail "the units are not the new version's after the update"
    vm_ok "systemctl show -p OnFailure --value fleet-agent | grep -q fleet-agent-recovery" || fail "systemd was not reloaded after the refresh"
    vm "journalctl --after-cursor='$cursor' -u fleet-agent-update --no-pager -o cat" | grep -q "refreshed the systemd units from the new version" \
        || fail "the supervisor did not log the refresh"
    # The supervisor's restart into the new version is the only start: the refresh restarts nothing.
    starts=$(vm "journalctl --after-cursor='$cursor' -u fleet-agent --no-pager -o cat" | grep -c "^Started fleet-agent.service" || true)
    [ "$starts" = 1 ] || fail "fleet-agent.service was started $starts times during the update, expected once"
    since=$(date +%s.%N)
    wait_until "a heartbeat from $NEW saying recovery mode is set up" 90 heartbeat_units "$NEW" true
    echo "the confirmed update wrote $NEW's units and reloaded systemd; one start; heartbeats say recovery mode is set up"
    printf '%s' "succeeded: units refreshed, units.recovery true" > "$tmp/last-result"
}

# heartbeat_process VERSION JQ: an acknowledged heartbeat from VERSION since $since whose `process` matches JQ.
heartbeat_process() {
    event_exists "[.[] | select(.kind == \"heartbeat\" and .agent_version == \"$1\" and .status == 200 and .at > $since and .process != null and ($2))] | length > 0"
}

# #251: a confirmed release that leaks is killed at the unit's MemoryMax and restarted by systemd, which is
# not a crash loop (no start limit, no recovery mode). The next process's heartbeat says so: systemd's restart
# count, and how the process before it stopped, from the record ExecStopPost= wrote.
memory_kill_reported() {
    rollout=$1
    reset
    offer faulty "$FAULTY"
    expect_result succeeded "$FAULTY"
    expect_one_version "$FAULTY" "$OLD"
    since=$(date +%s.%N)
    wait_until "a heartbeat from $FAULTY with its process" 90 heartbeat_process "$FAULTY" '.process.restarts == 0'
    local cursor
    cursor=$(vm "journalctl -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p'")
    [ -n "$cursor" ] || fail "cannot read the journal's cursor"
    # A restart by hand sets NRestarts to 0; the process it starts takes memory until the kernel kills it, once.
    vm "touch $STATE/$LEAK && chmod 0600 $STATE/$LEAK && systemctl restart fleet-agent"
    since=$(date +%s.%N)
    # systemd's result is oom-kill or signal (status KILL), as it sees the cgroup's OOM event or the exit
    # first (update-smoke.sh, oom_killed); either way the main process was killed by SIGKILL.
    local stopped='.process.restarts == 1 and (.process.last_stop.result == "oom-kill" or .process.last_stop.result == "signal")
        and .process.last_stop.exit_code == "killed" and .process.last_stop.exit_status == 9'
    wait_until "a heartbeat after the kill, saying how the agent stopped" $((120 * slow)) heartbeat_process "$FAULTY" "$stopped"
    vm_ok "journalctl -k --no-pager -o cat | grep -Fq 'oom_memcg=/system.slice/fleet-agent.service'" \
        || fail "the kernel logged no OOM kill in fleet-agent.service's cgroup"
    vm_ok "test ! -e $STATE/$LEAK" || fail "the leak's file is still there"
    [ "$(vm 'systemctl show -p NRestarts --value fleet-agent')" = 1 ] || fail "systemd restarted the agent $(vm 'systemctl show -p NRestarts --value fleet-agent') times, expected once"
    vm_ok 'systemctl is-active --quiet fleet-agent' || fail "fleet-agent.service is not active after the restart"
    vm_ok '! systemctl is-active --quiet fleet-agent-recovery' || fail "recovery mode runs after a single kill"
    local journal process
    journal=$(vm "journalctl --after-cursor='$cursor' -u fleet-agent --no-pager -o cat")
    ! grep -q "note-stop:" <<< "$journal" || fail "note-stop complained: $(grep 'note-stop:' <<< "$journal" | head -n 3)"
    process=$(jq -cs "[.[] | select(.kind == \"heartbeat\" and .agent_version == \"$FAULTY\" and .status == 200 and .at > $since)] | last | .process" "$events")
    echo "the restarted agent reports $process"
    # Scenario 374 counts only kills after this point (within_limits).
    vm "journalctl -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p'" > "$tmp/oom-expected-cursor"
    [ -s "$tmp/oom-expected-cursor" ] || fail "cannot read the journal's cursor after the kill"
    printf '%s' "killed at MemoryMax and restarted once; heartbeat: $(jq -r '"restarts \(.restarts), last stop \(.last_stop.result) \(.last_stop.exit_code) \(.last_stop.exit_status)"' <<< "$process")" > "$tmp/last-result"
}

# heartbeat_in_mode VERSION recovery|normal: an acknowledged heartbeat from VERSION since $since, in that mode.
heartbeat_in_mode() {
    local test='.recovery != null'
    [ "$2" = recovery ] || test='.recovery == null'
    event_exists "[.[] | select(.kind == \"heartbeat\" and .agent_version == \"$1\" and .status == 200 and .at > $since and $test)] | length > 0"
}
inventory_since() {
    event_exists "[.[] | select(.kind == \"inventory\" and .agent_version == \"$1\" and .status == 200 and .at > $since)] | length > 0"
}
task_poll_from() {
    event_exists "[.[] | select(.kind == \"task_poll\" and .agent_version == \"$1\" and .status == 200 and .at > $since)] | length > 0"
}

# #180, ADR 0030: a confirmed version that crash-loops, with nothing to roll back to, goes to recovery mode
# instead of stopping for good, and a fixed release reaches it through the signed update path.
recovery_mode() {
    rollout=$1
    reset
    # Tasks on, as the package scenarios set them (in "all" they already have, #288): apply_package_updates
    # enabled and a poll every 10 s, so normal mode polls and the check below that recovery mode does not
    # can fail.
    if ! vm_ok "grep -qx '\[tasks\]' /etc/fleet-agent/config.toml"; then
        vm "printf '%s\n' '' '[tasks]' 'enabled = [\"apply_package_updates\"]' '' '[task_poll]' 'interval_seconds = 10' 'min_seconds = 5' \
            >> /etc/fleet-agent/config.toml && $LIB/current/fleet-agent check-config > /dev/null \
            && systemctl reset-failed fleet-agent && systemctl restart fleet-agent"
    fi
    # A task in the ledger: refresh_reports is not enabled here, so it is refused (and recorded, nothing
    # run). The ledger with it and the [tasks] config must come through recovery mode and the fixed release.
    task_id=$(printf '00000000-0000-4000-8000-%012d' "$1")
    rm -f "$stub/task-result-$task_id.json"
    set_plan "$(jq -nc --arg id "$task_id" '{task: {id: $id, type: "refresh_reports", parameters: {}, timeout_seconds: 600, catalog_version: 1}}')"
    expect_task refused not_enabled_locally 120
    # The agent removes its copy of the result once the server has accepted it.
    wait_until "the agent to record the result as reported" 30 vm_ok "test ! -e $STATE/task-result.json"
    # What must stay unchanged is what is there now (in "all", with the package scenarios' task files too).
    config_sum=$(vm 'sha256sum /etc/fleet-agent/config.toml')
    state_files=$(vm "cd $STATE && find . -maxdepth 1 -type f -size +0 $SNAPSHOT_SKIP ! -name '$MARKER' -printf '%f '")
    empty_state_files=$(vm "cd $STATE && find . -maxdepth 1 -type f -empty $SNAPSHOT_SKIP -printf '%f '")
    [[ " $state_files " == *" task-ledger.jsonl "* ]] || fail "the task ledger is empty before the update: $state_files"
    vm_ok "grep -qx '\[tasks\]' /etc/fleet-agent/config.toml" || fail "the config has no [tasks] section"
    offer faulty "$FAULTY"
    expect_result succeeded "$FAULTY"
    expect_one_version "$FAULTY" "$OLD"
    # Positive control for the no-poll check below: in normal mode, this build polls for tasks.
    since=$(date +%s.%N)
    wait_until "a task poll from $FAULTY in normal mode" 60 task_poll_from "$FAULTY"
    echo "$FAULTY is installed and confirmed, and polls for tasks; now host state makes its normal mode fail at every start"
    since=$(date +%s.%N)
    # Everything the journal says from here on is this scenario's (the guest's clock is not the runner's).
    local cursor
    cursor=$(vm "journalctl -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p'")
    [ -n "$cursor" ] || fail "cannot read the journal's cursor"
    # reset-failed also resets the start counter, so the update's own start does not count towards the limit:
    # the crash loop is exactly StartLimitBurst=4 failed starts.
    vm "touch $STATE/$POISON && chmod 0600 $STATE/$POISON && systemctl reset-failed fleet-agent && systemctl restart fleet-agent"
    local end=$((SECONDS + 240 * slow))
    until heartbeat_in_mode "$FAULTY" recovery; do
        if ((SECONDS >= end)); then
            # In the job log, not only the artifact: what systemd and the units did.
            vm "systemctl show -p ActiveState -p SubState -p Result -p NRestarts fleet-agent fleet-agent-recovery fleet-agent-rollback
                journalctl -b --no-pager -o short-iso -u fleet-agent -u fleet-agent-rollback -u fleet-agent-recovery | grep -v 'DEBUG' | tail -n 120" 2>&1 || true
            fail "gave up after $((240 * slow))s waiting for a heartbeat in recovery mode from $FAULTY"
        fi
        sleep 2
    done
    vm_ok 'systemctl is-active --quiet fleet-agent-recovery' || fail "heartbeats in recovery mode, but fleet-agent-recovery.service is not active"
    vm_ok '! systemctl is-active --quiet fleet-agent' || fail "fleet-agent.service is active beside recovery mode"
    # Only this scenario's journal (after the cursor). With RestartMode=direct, OnFailure= starts the recovery
    # unit once, after systemd's start limit has ended the restarts: four failed starts, then the limit, then
    # recovery mode, in that order (review of #222).
    local panics journal limit_at recovery_at starts
    journal=$(vm "journalctl --after-cursor='$cursor' -u fleet-agent -u fleet-agent-recovery --no-pager -o cat")
    # The panic hook's own line: recovery mode's start line repeats the panic in its reason.
    panics=$(grep -c "panicked at src/vm_fault.rs" <<< "$journal" || true)
    starts=$(grep -c "Starting fleet-agent-recovery.service" <<< "$journal" || true)
    limit_at=$(grep -n -m1 "Start request repeated too quickly" <<< "$journal" | cut -d: -f1)
    recovery_at=$(grep -n -m1 "fleet-agent started in recovery mode" <<< "$journal" | cut -d: -f1)
    [ "$panics" -eq 4 ] || fail "$panics failed starts before recovery mode, expected StartLimitBurst=4"
    [ -n "$limit_at" ] || fail "systemd's start limit is not in the journal"
    [ -n "$recovery_at" ] || fail "recovery mode's start is not in the journal"
    [ "$limit_at" -lt "$recovery_at" ] || fail "recovery mode went on (line $recovery_at) before the start limit (line $limit_at)"
    [ "$starts" -eq 1 ] || fail "the recovery unit was started $starts times in the crash loop, expected once"
    ! grep -q "recovery mode is not needed" <<< "$journal" || fail "the recovery unit was started while systemd still restarted the service"
    echo "fleet-agent.service failed $panics times, then hit its start limit; recovery mode was started once, after it"
    local reason pid caps exe entered
    reason=$(jq -rs '[.[] | select(.kind == "heartbeat" and .recovery != null)] | last | .recovery.reason' "$events")
    entered=$(jq -rs '[.[] | select(.kind == "heartbeat" and .recovery != null)] | last | .recovery.entered_at' "$events")
    echo "recovery mode since $entered: $reason"
    [[ $reason == *"panicked"*"vm-test fault"* ]] || fail "the reason does not say what failed: $reason"
    pid=$(vm 'systemctl show -p MainPID --value fleet-agent-recovery')
    exe=$(vm "readlink /proc/$pid/exe")
    [ "$exe" = "$LIB/versions/$FAULTY/fleet-agent" ] || fail "recovery mode runs $exe, expected version $FAULTY"
    caps=$(vm "awk '/^CapBnd:/ { print \$2 }' /proc/$pid/status")
    [ "$caps" = 0000000000000000 ] || fail "recovery mode has capabilities (CapBnd $caps)"
    # Two more heartbeat intervals: recovery mode sends no report and polls for no task (the normal-mode starts
    # before it, which may have, are before this).
    since=$(date +%s.%N)
    sleep $((25 * slow))
    event_exists "[.[] | select((.kind == \"inventory\" or .kind == \"packages\" or .kind == \"task_poll\") and .at > $since and .agent_version == \"$FAULTY\")] | length == 0" \
        || fail "recovery mode sent a report or polled for a task"
    echo "recovery mode heartbeats as $FAULTY with no capabilities, and sends nothing else; now the server offers $FIXED"
    rollout=$(($1 + 1000))
    local offered
    offered=$(date +%s.%N)
    offer fixed "$FIXED"
    expect_result succeeded "$FIXED"
    # One version runs (recovery mode, `current/fleet-agent run --recovery`, would be a second process).
    expect_one_version "$FIXED" "$FAULTY"
    since=$(date +%s.%N)
    wait_until "a heartbeat in normal mode from $FIXED" 90 heartbeat_in_mode "$FIXED" normal
    # The cause is still there; the fixed release runs normally with it, reports included.
    vm_ok "test -e $STATE/$POISON" || fail "the poison file is gone"
    since=$(date +%s.%N)
    wait_until "a task poll from $FIXED" 60 task_poll_from "$FIXED"
    # Its startup report may come before the checks above end (a random splay of up to 60 s): count from
    # the offer.
    since=$offered
    wait_until "an inventory report from $FIXED" 150 inventory_since "$FIXED"
    vm "rm -f $STATE/$POISON"
    echo "recovery mode installed $FIXED, which confirmed and runs normally; recovery mode has stopped"
    printf '%s' "recovered: $FAULTY crash-looped, recovery mode installed $FIXED" > "$tmp/last-result"
}

# AC-2.3: the package report equals the installed packages of `dpkg-query --show` on the VM (status
# installed; removed config-files packages are left out, and interrupted installations are named in
# `skipped`, not listed): no package missing or invented, the same versions, and each source package,
# read here from the raw Source field (its version cut off, the package's own name when there is none).
package_report_matches_dpkg() {
    reset
    # Nothing installs or removes a package between the report and the listing it is compared with.
    vm 'systemctl stop apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service'
    rm -f "$stub/packages.json"
    # A first start (no inventory record), so the startup reports are not held back by the restart splay (#200).
    vm "systemctl stop fleet-agent && rm -f $STATE/inventory.json && systemctl start fleet-agent"
    wait_until "the startup package report" 90 test -s "$stub/packages.json"
    jq -e '.manager == "dpkg" and .unsupported_reason == null and .warnings == []' "$stub/packages.json" > /dev/null \
        || fail "the report is not a clean dpkg listing: $(jq -c '{manager, unsupported_reason, warnings}' "$stub/packages.json")"
    event_exists '[.[] | select(.kind == "packages" and .encoding == "gzip")] | length > 0' \
        || fail "the package report was not sent gzip-compressed"
    local format reference reported count interrupted skipped
    # shellcheck disable=SC2016 # dpkg-query's own field syntax, expanded by dpkg-query in the guest
    format='${db:Status-Abbrev}|${Package}:${Architecture} ${Version}|${Package}|${Source}\n'
    reference=$(vm "dpkg-query --show --showformat='$format'" \
        | awk -F'|' 'substr($1, 2, 1) ~ /[iWt]/ { s = $4; sub(/ .*/, "", s); if (s == "") s = $3; print $2 " " s }' | sort)
    # The second letter of the abbreviation: i installed, W triggers-awaited, t triggers-pending (all
    # installed and configured); H half-installed, U unpacked, F half-configured (interrupted, skipped).
    interrupted=$(vm "dpkg-query --show --showformat='$format'" \
        | awk -F'|' 'substr($1, 2, 1) ~ /[HUF]/ { print $3 }' | sort -u)
    skipped=$(jq -r '(.skipped // [])[].name' "$stub/packages.json" | sort -u)
    reported=$(jq -r '.packages[] | "\(.name):\(.architecture) \(.version) \(.source)"' "$stub/packages.json" | sort)
    count=$(printf '%s\n' "$reported" | grep -c .)
    [ "$count" -gt 100 ] || fail "only $count packages reported"
    if [ "$reference" != "$reported" ]; then
        diff <(printf '%s\n' "$reference") <(printf '%s\n' "$reported") | head -n 20 >&2 || true
        fail "the package report differs from dpkg-query on the VM (< dpkg-query, > report)"
    fi
    if [ "$interrupted" != "$skipped" ]; then
        diff <(printf '%s\n' "$interrupted") <(printf '%s\n' "$skipped") | head -n 20 >&2 || true
        fail "the skipped packages differ from the interrupted installations on the VM (< dpkg-query, > report)"
    fi
    echo "the package report lists the same $count packages as dpkg-query, with their source packages ($(printf '%s\n' "$skipped" | grep -c .) skipped)"
    agent_limits "startup reports, $count packages"
    printf '%s' "$count packages, equal to dpkg-query" > "$tmp/last-result"
}

# --- What is in use (FR-2.6, VT-APPLICABILITY) ------------------------------------------------------

SCAN_DROPIN=/etc/systemd/system/fleet-agent-library-scan.service.d

# fresh_reports: restarts the agent as on a first start (no inventory record, so no startup splay, #200),
# and sets $since for the reports that follow.
fresh_reports() {
    since=$(date +%s.%N)
    # reset-failed: these restarts would otherwise reach the unit's start limit (4 in 5 minutes).
    vm "systemctl stop fleet-agent && rm -f $STATE/inventory.json && systemctl reset-failed fleet-agent && systemctl start fleet-agent"
}
# Puts the VM back as the other scenarios expect it (the configuration unchanged), however the scenario ends.
in_use_cleanup() {
    vm "systemctl stop fvt-lo fvt-lan fvt-uselib fvt-chroot fvt-ct fvt-sock.socket fvt-sock.service 2>/dev/null; systemctl reset-failed fvt-lo fvt-lan fvt-uselib fvt-chroot fvt-ct 2>/dev/null
        rm -f /etc/systemd/system/fvt-sock.socket /etc/systemd/system/fvt-sock.service
        dpkg --purge fvt-listen-lo fvt-listen-lan fvt-listen-sock fvt-lib fvt-uselib fvt-idlelib fvt-idle fvt-netlib fvt-lolib fvt-chrootlib fvt-ctlib > /dev/null 2>&1
        rm -rf /var/lib/fvt-chroot /srv/fvt-ct
        rm -rf $SCAN_DROPIN $STATE/library-scan.json /run/reboot-required /run/reboot-required.pkgs; systemctl daemon-reload
        sed -i '/^\[packages\]$/,\$d' /etc/fleet-agent/config.toml; sed -i -e :a -e '/^\n*\$/{\$d;N;ba' -e '}' /etc/fleet-agent/config.toml
        systemctl reset-failed fleet-agent; systemctl restart fleet-agent" || true
}
packages_since() { event_exists "[.[] | select(.kind == \"packages\" and .status == 200 and .at > $since)] | length > 0"; }
inventory_since_now() { event_exists "[.[] | select(.kind == \"inventory\" and .status == 200 and .at > $since)] | length > 0"; }
in_use() { jq -c "${1:-.in_use}" "$stub/packages.json"; }
no_ptrace_in_the_agent() {
    local caps
    caps=$(vm 'systemctl show -p CapabilityBoundingSet --value fleet-agent')
    [ "$caps" = cap_dac_read_search ] || fail "fleet-agent.service has the capabilities '$caps', not cap_dac_read_search alone"
}

# VT-A01 and VT-A02 on the real image, under the real unit: services listening on loopback and on the
# VM's LAN address, and sshd on every address, named by package and class; the reboot flag null when
# Debian's file is missing and true when it is there; no process id, address, or port in the report;
# the agent's unit unchanged, without CAP_SYS_PTRACE. Then the library scan, enabled in the local
# config: only its transient unit carries CAP_SYS_PTRACE, with no network; the libraries processes that
# hold a listening socket map are named with the socket's class, one no process maps is not listed, and
# one upgraded under a running program is stale.
in_use_reported() {
    reset
    trap in_use_cleanup EXIT
    local p='bash /tmp/vm-test-packages.sh' lan props
    put "$here/vm-test-packages.sh" /tmp/vm-test-packages.sh
    vm "$p build fvt-listen-lo 1.0 && $p build fvt-listen-lan 1.0 && $p build fvt-listen-sock 1.0 && $p build fvt-lib 1.0 && $p build fvt-lib 1.1
        $p build fvt-uselib 1.0 && $p build fvt-idlelib 1.0 && $p build fvt-idle 1.0 && $p build fvt-netlib 1.0 && $p build fvt-lolib 1.0 && $p build fvt-chrootlib 1.0 && $p build fvt-ctlib 1.0
        dpkg -i /srv/fvt/debs/fvt-listen-lo_1.0_all.deb /srv/fvt/debs/fvt-listen-lan_1.0_all.deb /srv/fvt/debs/fvt-listen-sock_1.0_all.deb \
            /srv/fvt/debs/fvt-lib_1.0_all.deb /srv/fvt/debs/fvt-netlib_1.0_all.deb /srv/fvt/debs/fvt-lolib_1.0_all.deb \
            /srv/fvt/debs/fvt-chrootlib_1.0_all.deb /srv/fvt/debs/fvt-ctlib_1.0_all.deb \
            /srv/fvt/debs/fvt-uselib_1.0_all.deb /srv/fvt/debs/fvt-idlelib_1.0_all.deb /srv/fvt/debs/fvt-idle_1.0_all.deb > /dev/null"
    lan=$(vm "ip -4 -o addr show scope global | awk '{print \$4}' | cut -d/ -f1 | head -n 1")
    [ -n "$lan" ] || fail "the VM has no LAN address"
    vm "systemd-run --quiet --unit=fvt-lo /usr/libexec/fvt-listen-lo 127.0.0.1 18080 /usr/lib/fvt/libfvt-lolib.so.1
        systemd-run --quiet --unit=fvt-lan /usr/libexec/fvt-listen-lan $lan 18081 /usr/lib/fvt/libfvt-netlib.so.1
        mkdir -p /var/lib/fvt-chroot /srv/fvt-ct
        systemd-run --quiet --unit=fvt-chroot --setenv=FVT_CHROOT=/var/lib/fvt-chroot /usr/libexec/fvt-listen-lo 127.0.0.1 18084 /usr/lib/fvt/libfvt-chrootlib.so.1
        systemd-run --quiet --unit=fvt-ct unshare --mount --propagation private /bin/sh -c 'mount -t tmpfs fvt-ct /srv/fvt-ct && mkdir /srv/fvt-ct/usr /srv/fvt-ct/etc /srv/fvt-ct/old && mount --rbind /usr /srv/fvt-ct/usr && mount --rbind /etc /srv/fvt-ct/etc && for d in bin sbin lib lib64; do ln -s usr/\$d /srv/fvt-ct/\$d; done && cd /srv/fvt-ct && pivot_root . old && exec /usr/bin/python3 /usr/libexec/fvt-listen-lo 127.0.0.1 18085 /usr/lib/fvt/libfvt-ctlib.so.1'
        systemd-run --quiet --unit=fvt-uselib /usr/libexec/fvt-uselib /usr/lib/fvt/libfvt-lib.so.1
        printf '%s\n' '[Socket]' 'ListenStream=127.0.0.1:18082' > /etc/systemd/system/fvt-sock.socket
        printf '%s\n' '[Service]' 'ExecStart=/usr/libexec/fvt-listen-sock 127.0.0.1 18083' > /etc/systemd/system/fvt-sock.service
        systemctl daemon-reload && systemctl start fvt-sock.socket
        rm -f /run/reboot-required /run/reboot-required.pkgs"
    wait_until "the test services to listen" 30 vm_ok "ss -Hltn 'sport = :18080' | grep -q . && ss -Hltn 'sport = :18081' | grep -q . && ss -Hltn 'sport = :18082' | grep -q . && ss -Hltn 'sport = :18084' | grep -q . && ss -Hltn 'sport = :18085' | grep -q ."

    fresh_reports
    wait_until "a package report" 120 packages_since
    wait_until "an inventory report" 60 inventory_since_now
    echo "in_use: $(in_use)"
    in_use '.in_use.listening' | jq -e 'index({"package": "fvt-listen-lo", "class": "loopback"})' > /dev/null \
        || fail "fvt-listen-lo (127.0.0.1 only) is not loopback: $(in_use .in_use.listening)"
    in_use '.in_use.listening' | jq -e 'index({"package": "fvt-listen-lan", "class": "network"})' > /dev/null \
        || fail "fvt-listen-lan (on $lan) is not network: $(in_use .in_use.listening)"
    in_use '.in_use.listening' | jq -e 'index({"package": "fvt-listen-sock", "class": "loopback"})' > /dev/null \
        || fail "the socket-activated fvt-sock.service (systemd holds 127.0.0.1:18082) is not named: $(in_use .in_use.listening); the socket: $(vm "ss -Hltn --cgroup 'sport = :18082'"); systemd: $(vm 'systemctl list-sockets --all --show-types --full --no-legend --no-pager | grep 18082')"
    in_use '.in_use.listening' | jq -e 'index({"package": "openssh-server", "class": "network"})' > /dev/null \
        || fail "openssh-server is not network: $(in_use .in_use.listening)"
    in_use '.in_use.services' | jq -e 'index("fvt-uselib") and index("fvt-listen-lo")' > /dev/null \
        || fail "the running services' packages are missing: $(in_use .in_use.services)"
    in_use '.in_use | .library_scan == "off" and .complete == false and .libraries == null' | grep -qx true \
        || fail "the library scan is not off: $(in_use)"
    jq -e '[.warnings[] | select(.field == "in_use")] == []' "$stub/packages.json" > /dev/null \
        || fail "in_use warnings: $(jq -c .warnings "$stub/packages.json")"
    for leak in "$lan" 127.0.0.1 18080 18081 18082 '"pid' argv; do
        ! in_use | grep -qF -- "$leak" || fail "the in_use report contains '$leak'"
    done
    jq -e 'has("reboot_required") and .reboot_required == null and .reboot_required_packages == null' "$stub/inventory.json" > /dev/null \
        || fail "without /run/reboot-required the flag is not null: $(jq -c '{reboot_required, reboot_required_packages}' "$stub/inventory.json")"
    jq -e '.kernel_build | type == "string"' "$stub/inventory.json" > /dev/null || fail "no kernel_build"
    no_ptrace_in_the_agent
    [ "$(vm 'sha256sum /etc/systemd/system/fleet-agent.service' | cut -d' ' -f1)" = "$(sha256sum "$here/../src/install/fleet-agent.service" | cut -d' ' -f1)" ] \
        || fail "the installed fleet-agent.service is not the unit in the repository"
    ! vm_ok "journalctl -q --no-pager -o cat -u fleet-agent-library-scan | grep -q ." || fail "the library scan ran while it is off"

    vm 'printf "*** System restart required ***\n" > /run/reboot-required && printf "libc6\n" > /run/reboot-required.pkgs'
    fresh_reports
    wait_until "an inventory report with the reboot flag" 60 inventory_since_now
    jq -e '.reboot_required == true and .reboot_required_packages == ["libc6"]' "$stub/inventory.json" > /dev/null \
        || fail "with /run/reboot-required the flag is not true with libc6: $(jq -c '{reboot_required, reboot_required_packages}' "$stub/inventory.json")"
    vm 'rm -f /run/reboot-required /run/reboot-required.pkgs'

    # The scan, on. A drop-in holds it for a few seconds first, so its properties can be read while it runs.
    vm "printf '%s\n' '' '[packages]' 'library_scan = true' >> /etc/fleet-agent/config.toml && $LIB/current/fleet-agent check-config > /dev/null
        mkdir -p $SCAN_DROPIN && printf '%s\n' '[Service]' 'ExecStartPre=/bin/sleep 8' > $SCAN_DROPIN/hold.conf && systemctl daemon-reload"
    fresh_reports
    wait_until "the library scan unit to start" 120 vm_ok "systemctl is-active --quiet fleet-agent-library-scan || systemctl show -p ActiveState --value fleet-agent-library-scan | grep -q activating"
    props=$(vm 'systemctl show -p CapabilityBoundingSet -p PrivateNetwork -p IPAddressDeny -p ProtectSystem -p ProtectHome -p ProcSubset -p NoNewPrivileges fleet-agent-library-scan')
    echo "the scan unit while it runs: $(printf '%s' "$props" | tr '\n' ' ')"
    printf '%s\n' "$props" | grep -qx 'CapabilityBoundingSet=cap_sys_ptrace' || fail "the scan unit's capabilities: $props"
    printf '%s\n' "$props" | grep -qx 'ProtectHome=yes' || fail "the scan unit can read home directories: $props"
    printf '%s\n' "$props" | grep -qx 'ProcSubset=pid' || fail "the scan unit sees all of /proc: $props"
    printf '%s\n' "$props" | grep -qx 'PrivateNetwork=yes' || fail "the scan unit has a network: $props"
    printf '%s\n' "$props" | grep -qx 'ProtectSystem=strict' || fail "the scan unit can write the system: $props"
    no_ptrace_in_the_agent
    wait_until "a package report after the scan" 120 packages_since
    in_use '.in_use | .library_scan == "ran" and .complete == true' | grep -qx true \
        || fail "the scan did not run: $(in_use) $(jq -c .warnings "$stub/packages.json")"
    echo "timing and size: $(vm "journalctl -q --no-pager -o cat -u fleet-agent | grep 'read what is in use' | tail -n 2 | tr '\n' ' '"); packages $(jq '.packages | length' "$stub/packages.json")"
    in_use '.in_use.libraries' | jq -e 'index({"package": "fvt-lib", "stale": false})' > /dev/null \
        || fail "fvt-lib, mapped by a running program, is not listed: $(in_use .in_use.libraries)"
    in_use '.in_use.libraries' | jq -e '[.[] | select(.package == "fvt-idlelib")] == []' > /dev/null \
        || fail "fvt-idlelib, which no running process maps, is listed"
    # Positive evidence only (owner decision 2026-11-21): what processes holding a listening socket map.
    in_use '.in_use.loaded_by_listeners' | jq -e --arg lan "$lan:18081/tcp" 'any(.[]; (.packages | index("fvt-netlib")) and .class == "network" and .service == "fvt-lan.service" and .sockets == [$lan]) and any(.[]; (.packages | index("fvt-lolib")) and .class == "loopback" and .service == "fvt-lo.service" and .sockets == ["127.0.0.1:18080/tcp"])' > /dev/null \
        || fail "the libraries the listening test services map are not named with their class, unit, and socket: $(in_use .in_use.loaded_by_listeners | head -c 600)"
    in_use '.in_use.loaded_by_listeners' | jq -e 'any(.[]; .listener == "openssh-server" and .class == "network" and (.service | test("^ssh")) and any(.sockets[]; endswith(":22/tcp")) and (.packages | index("openssh-server")) and (.packages | index("libc6")))' > /dev/null \
        || fail "sshd and the libc it maps are not named as loaded by a network listener on port 22: $(in_use .in_use.loaded_by_listeners | head -c 600)"
    # A chroot'd listener (as haproxy's workers and postfix's smtpd are) maps host files and counts; a
    # container's listener (its own root filesystem, here a pivot_root'd tmpfs) is skipped.
    in_use '.in_use.loaded_by_listeners' | jq -e 'any(.[]; (.packages | index("fvt-chrootlib")) and .service == "fvt-chroot.service" and .sockets == ["127.0.0.1:18084/tcp"])' > /dev/null \
        || fail "the chroot'd listener's library is not named: $(in_use .in_use.loaded_by_listeners | head -c 600); its root: $(vm "readlink /proc/\$(systemctl show -p MainPID --value fvt-chroot)/root")"
    in_use '.in_use.loaded_by_listeners' | jq -e 'all(.[]; (.packages | index("fvt-ctlib") | not) and .service != "fvt-ct.service")' > /dev/null \
        || fail "the container's listener is named: $(in_use .in_use.loaded_by_listeners | head -c 600)"
    in_use '.in_use.loaded_by_listeners' | jq -e 'all(.[]; (.packages | index("fvt-lib") | not) and (.packages | index("fvt-idlelib") | not))' > /dev/null \
        || fail "a library no listening process maps is named as loaded by a listener: $(in_use .in_use.loaded_by_listeners | head -c 600)"
    in_use '.in_use.scanned_at | type == "string"' | grep -qx true || fail "no scanned_at"
    echo "CPU: the agent since its start, the scan unit's run included in the elapsed time above: $(vm 'systemctl show -p CPUUsageNSec --value fleet-agent') ns"

    # Asked for again within the hour (the heartbeat's report_request): the last scan is reused, not run again.
    local first_scan scans
    first_scan=$(in_use '.in_use.scanned_at')
    scans=$(vm "journalctl -q --no-pager -o cat -u fleet-agent-library-scan | grep -c '^Started fleet-agent-library-scan' || true")
    [ "$scans" -ge 1 ] || fail "the journal shows no run of the scan unit"
    since=$(date +%s.%N)
    set_plan '{"report_request": ["packages"]}'
    wait_until "a package report on request" 120 packages_since
    set_plan '{}'
    [ "$(in_use '.in_use.scanned_at')" = "$first_scan" ] || fail "a report on request ran the scan again: $(in_use '.in_use.scanned_at'), first $first_scan"
    [ "$(vm "journalctl -q --no-pager -o cat -u fleet-agent-library-scan | grep -c '^Started fleet-agent-library-scan' || true")" = "$scans" ] \
        || fail "the scan unit ran again within the hour"
    vm_ok '! systemctl is-active --quiet fleet-agent-library-scan' || fail "the scan unit is still running"

    # Kept in the state directory (owner decision 2026-11-20, S4): private to the agent, and reused after
    # the agent restarts, without a new scan.
    [ "$(vm "stat -c '%a %U' $STATE/library-scan.json")" = "600 root" ] \
        || fail "the scan's record is not private to the agent: $(vm "stat -c '%a %U' $STATE/library-scan.json")"
    fresh_reports
    wait_until "a package report after the agent restarted" 120 packages_since
    [ "$(in_use '.in_use.scanned_at')" = "$first_scan" ] || fail "a restart ran the scan again: $(in_use '.in_use.scanned_at'), first $first_scan"
    [ "$(vm "journalctl -q --no-pager -o cat -u fleet-agent-library-scan | grep -c '^Started fleet-agent-library-scan' || true")" = "$scans" ] \
        || fail "the scan unit ran again after the restart, within the hour"

    # Upgraded under the running program, which still maps the old file: stale. The record is removed
    # (test scaffolding) so the restarted agent scans again now rather than in an hour.
    vm "rm -rf $SCAN_DROPIN $STATE/library-scan.json && systemctl daemon-reload && dpkg -i /srv/fvt/debs/fvt-lib_1.1_all.deb > /dev/null"
    fresh_reports
    wait_until "a package report after the upgrade" 120 packages_since
    in_use '.in_use.libraries' | jq -e 'index({"package": "fvt-lib", "stale": true})' > /dev/null \
        || fail "fvt-lib, upgraded under a running program, is not stale: $(in_use .in_use.libraries)"

    in_use_cleanup
    trap - EXIT
    [ "$(vm 'sha256sum /etc/fleet-agent/config.toml')" = "$config_sum" ] || fail "the configuration was not put back"
    echo "listening: loopback and network named by package, sshd network; reboot flag null then true; the scan unit alone had CAP_SYS_PTRACE and no network; libraries loaded by listeners, unmapped, and stale"
    agent_limits "in-use reports and the library scan"
    printf '%s' "loopback, network, reboot null/true, scan unit only with ptrace, loaded by listeners, stale library" > "$tmp/last-result"
}

# --- The SSH settings, read under the agent's own unit (#491) ------------------------------------------

# However the scenario ends: /etc/default/ssh and ssh.service as they were, and no manifest for the other scenarios.
ssh_facts_cleanup() {
    rm -f "$stub/config-manifest.json"
    vm 'if [ -e /root/vm-test-default-ssh ]; then mv /root/vm-test-default-ssh /etc/default/ssh; fi
        systemctl stop vm-test-sshd.socket vm-test-sshd.timer vm-test-sshd vm-test-connection vm-test-many.target 2> /dev/null
        systemctl disable --quiet vm-test-sshd 2> /dev/null; rm -f /etc/systemd/system/vm-test-*
        rm -f /etc/systemd/system/ssh.service.d/vm-test.conf /tmp/vm-test-ssh.env /root/vm-test-ssh.env; systemctl daemon-reload' || true
}

# ssh_facts_are WHAT REASON: a new config report has all 20 sshd.* facts, each read (no REASON) or unreadable with REASON.
ssh_facts_are() {
    local report=$stub/config.json seen
    rm -f "$report"
    fresh_reports
    wait_until "a config report ($1)" 120 config_since
    seen=$(jq -c '[.facts | to_entries[] | select(.key | startswith("sshd.")) | {state: .value.state, reason: .value.reason}] | group_by(.) | map(.[0] + {facts: length})' "$report")
    echo "SSH facts, $1: $seen"
    [ "$seen" = "$(jq -nc --arg reason "$2" '[(if $reason == "" then {state: "ok", reason: null} else {state: "unreadable", reason: $reason} end) + {facts: 20}]')" ] \
        || fail "the SSH facts ($1) are $seen, expected 20 $([ -z "$2" ] && echo "read" || echo "unreadable: $2")"
}

# Part of 310: the stock image's SSH settings are read under the unit's sandbox, and are sshd's own; an option outside
# sshd_config makes them unreadable, also from a file the sandbox hides (/tmp) and from one it does not (/root).
# sshd itself is not restarted, so the options never apply. Another unit that starts sshd makes them unreadable too (#506),
# but not sshd for one connection, which both systems start for a local socket from a template of their own.
ssh_facts_in_the_sandbox() {
    trap ssh_facts_cleanup EXIT
    python3 "$here/test-config-manifest.py" "$here/../../server/config" "$VENDOR_REPO" vendor stable main > "$stub/config-manifest.json"
    ssh_facts_are "stock" ""
    local setting got want
    for setting in passwordauthentication usepam x11forwarding; do
        got=$(jq -r --arg key "sshd.$setting" '.facts[$key].value' "$stub/config.json")
        want=$(vm "/usr/sbin/sshd -T" | awk -v name="$setting" '$1 == name { print ($2 == "yes") ? "true" : "false" }')
        [ "$got" = "$want" ] || fail "sshd.$setting is $got in the config report, but sshd -T says $want"
    done
    # The agent's own query (sshd_options.rs, EVERY_SERVICE).
    local every_service='systemctl show --no-pager --all --property=Id,ExecStart,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecReloadPost,ExecStop,ExecStopPost -- "*.service"'
    services_with_sshd() { vm "$every_service | grep -E '^Id=.*ssh|/sshd ' | sort -u"; }
    query_cost() { echo "every service ($1): $(vm "$every_service > /tmp/vm-test-services; echo \"\$(grep -c ^Id= /tmp/vm-test-services) services, \$(wc -c < /tmp/vm-test-services) bytes\"; rm /tmp/vm-test-services; for i in 1 2 3; do bash -c 'time $every_service > /dev/null' 2>&1 | grep real; done" | tr '\n\t' '  ')"; }
    echo "the packaged units:"
    vm 'systemctl show --property=Id,ExecStart,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecReloadPost,ExecStop,ExecStopPost -- ssh.service sshd@fleet-agent.service'
    query_cost "stock"
    # A thousand more, loaded and idle: what orders itself after a unit loads it.
    # shellcheck disable=SC2016 # expanded in the guest
    vm 'cd /etc/systemd/system && for n in $(seq 1000); do printf "[Service]\nExecStartPre=/bin/true\nExecStart=/usr/bin/podman run --name many-$n --env-file /srv/many/$n.env registry.example.lan/many:$n\n" > vm-test-many-$n.service; done
        printf "[Unit]\nAfter=%s\n" "$(seq -f "vm-test-many-%g.service" -s " " 1000)" > vm-test-many.target; systemctl daemon-reload; systemctl start vm-test-many.target'
    query_cost "with 1,000 more"
    ssh_facts_are "with 1,000 more services" ""
    vm 'systemctl stop vm-test-many.target; rm -f /etc/systemd/system/vm-test-many*; systemctl daemon-reload'
    vm "systemd-run --quiet --unit=vm-test-connection python3 -c 'import socket, time; s = socket.socket(socket.AF_UNIX); s.connect(\"/run/ssh-unix-local/socket\"); time.sleep(600)'"
    wait_until "sshd for one connection to the local socket" 30 vm_ok "systemctl list-units --no-legend --state=active 'ssh*@*.service' | grep -q ."
    services_with_sshd
    ssh_facts_are "stock, with a connection over the local socket" ""
    vm_ok "systemctl list-units --no-legend --state=active 'ssh*@*.service' | grep -q ." || fail "sshd for the one connection ended before the report"
    vm "systemctl stop vm-test-connection
        printf '[Service]\nExecStart=/usr/sbin/sshd -D -p 2222 -o PermitRootLogin=yes\n' > /etc/systemd/system/vm-test-sshd.service; systemctl daemon-reload; systemctl start vm-test-sshd"
    services_with_sshd
    ssh_facts_are "another unit's sshd" "another unit starts sshd: vm-test-sshd.service"
    vm "printf '\n[Install]\nWantedBy=multi-user.target\n' >> /etc/systemd/system/vm-test-sshd.service; systemctl daemon-reload; systemctl enable --quiet vm-test-sshd; systemctl stop vm-test-sshd"
    [ "$(vm 'systemctl is-active vm-test-sshd')" = inactive ] || fail "vm-test-sshd.service did not stop"
    ssh_facts_are "another unit's sshd, stopped" "another unit starts sshd: vm-test-sshd.service"
    vm "systemctl disable --quiet vm-test-sshd
        printf '[Socket]\nListenStream=2222\n' > /etc/systemd/system/vm-test-sshd.socket; systemctl daemon-reload; systemctl start vm-test-sshd.socket"
    ssh_facts_are "another unit's sshd, behind an idle socket" "another unit starts sshd: vm-test-sshd.service"
    vm "systemctl stop vm-test-sshd.socket; rm /etc/systemd/system/vm-test-sshd.socket
        printf '[Timer]\nOnActiveSec=1d\n' > /etc/systemd/system/vm-test-sshd.timer; systemctl daemon-reload; systemctl start vm-test-sshd.timer"
    ssh_facts_are "another unit's sshd, waiting for a timer" "another unit starts sshd: vm-test-sshd.service"
    vm "systemctl stop vm-test-sshd.timer; rm /etc/systemd/system/vm-test-sshd.*; systemctl daemon-reload"
    ssh_facts_are "that unit removed" ""
    vm "mkdir -p /etc/systemd/system/ssh.service.d; printf '[Service]\nExecStartPost=/usr/sbin/sshd -p 2222 -o PermitRootLogin=yes\n' > /etc/systemd/system/ssh.service.d/vm-test.conf; systemctl daemon-reload"
    ssh_facts_are "a second sshd in ssh.service" "ssh.service does not start sshd with one plain command"
    vm "rm /etc/systemd/system/ssh.service.d/vm-test.conf; systemctl daemon-reload"
    vm "cp -p /etc/default/ssh /root/vm-test-default-ssh; echo 'SSHD_OPTS=-o PermitRootLogin=yes' >> /etc/default/ssh"
    ssh_facts_are "SSHD_OPTS" "sshd is started with options from SSHD_OPTS in /etc/default/ssh, which this agent does not apply; move them to sshd_config"
    vm 'sed -i "s/^SSHD_OPTS=.*/SSHD_OPTS=-p 2222/" /etc/default/ssh'
    ssh_facts_are "another port" ""
    vm "mkdir -p /etc/systemd/system/ssh.service.d; echo 'SSHD_OPTS=-o PermitRootLogin=yes' | tee /tmp/vm-test-ssh.env > /root/vm-test-ssh.env
        printf '[Service]\nEnvironmentFile=-/root/vm-test-ssh.env\n' > /etc/systemd/system/ssh.service.d/vm-test.conf; systemctl daemon-reload"
    ssh_facts_are "a file in /root" "sshd is started with options from SSHD_OPTS in /root/vm-test-ssh.env, which this agent does not apply; move them to sshd_config"
    vm "sed -i 's|-/root/|-/tmp/|' /etc/systemd/system/ssh.service.d/vm-test.conf; systemctl daemon-reload"
    ssh_facts_are "a file in /tmp" "/tmp/vm-test-ssh.env may be hidden from this agent, so sshd's options are not known"
    ssh_facts_cleanup
    trap - EXIT
}

# --- The host as reported, the sandbox, AppArmor (UB-AGENT-INSTALL) -------------------------------

# 310: the inventory report against the VM's own tools: the hostname hostnamectl shows, the system os-release
# names (the one this leg boots), the kernel, the CPUs and the machine id, the memory /proc/meminfo shows, and
# each reported disk's filesystem and size as findmnt shows them (util-linux, the same on both systems), the
# root filesystem included. The SSH facts of the config report too (above).
inventory_matches_host() {
    reset
    ssh_facts_in_the_sandbox
    fresh_reports
    wait_until "an inventory report" 120 inventory_since_now
    local inv want got mounts mount
    inv=$stub/inventory.json
    echo "inventory: $(jq -c '{hostname, os, kernel_version, architecture, cpu_cores, memory_total_bytes, disks}' "$inv")"
    check_field() {
        got=$(jq -r "$1" "$inv")
        [ "$got" = "$2" ] || fail "$1 is '$got' in the inventory report, but the VM says '$2' ($3)"
    }
    check_field .hostname "$(vm 'hostnamectl --transient hostname')" "hostnamectl --transient hostname"
    check_field .os.id "$os_id" "os-release ID"
    check_field .os.version_id "$os_version_id" "os-release VERSION_ID"
    # shellcheck disable=SC2016 # expanded in the guest
    check_field .os.pretty_name "$(vm '. /etc/os-release; printf "%s" "$PRETTY_NAME"')" "os-release PRETTY_NAME"
    check_field .kernel_version "$(vm 'uname -r')" "uname -r"
    check_field .architecture x86_64 "uname -m: $(vm 'uname -m')"
    check_field .cpu_cores "$(vm 'getconf _NPROCESSORS_CONF')" "getconf _NPROCESSORS_CONF"
    check_field .machine_id "$(vm 'cat /etc/machine-id')" "/etc/machine-id"
    check_field .memory_total_bytes "$(vm "awk '/^MemTotal:/ { printf \"%d\", \$2 * 1024 }' /proc/meminfo")" "MemTotal in /proc/meminfo"
    jq -e '[.disks[] | select(.mount == "/")] | length == 1' "$inv" > /dev/null || fail "the root filesystem is not among the disks: $(jq -c .disks "$inv")"
    jq -e 'all(.disks[]; .free_bytes <= .size_bytes)' "$inv" > /dev/null || fail "a disk has more free space than its size: $(jq -c .disks "$inv")"
    mounts=$(jq -r '.disks[].mount' "$inv")
    while IFS= read -r mount; do
        want=$(vm "findmnt -b -n -o FSTYPE,SIZE --mountpoint $(printf '%q' "$mount")" | awk 'NR == 1 { print $1 " " $2 }')
        got=$(jq -r --arg m "$mount" '.disks[] | select(.mount == $m) | "\(.filesystem) \(.size_bytes)"' "$inv")
        [ "$got" = "$want" ] || fail "$mount is '$got' (filesystem, bytes) in the inventory report, but findmnt says '$want'"
    done <<< "$mounts"
    # A field the agent could not read is null with a warning; the checks above cover the fields compared.
    [ "$(jq '.warnings | length' "$inv")" = 0 ] || echo "inventory warnings: $(jq -c .warnings "$inv")"
    echo "the inventory report matches the VM: hostname, $(jq -r .os.pretty_name "$inv"), kernel, CPUs, memory, and $(jq '.disks | length' "$inv") disks"
    printf '%s' "$(jq -r '"\(.os.pretty_name), \(.disks | length) disks"' "$inv"): equal to the VM's tools" > "$tmp/last-result"
}

# --- The config report, before anyone has logged in (UB-AGENT-EVIDENCE) --------------------------------

# local_repository DIR PACKAGE: an apt repository on the runner (suite stable, component main) that offers PACKAGE 1.0.
local_repository() {
    local root=$1 name=$2 build
    build=$(mktemp -d)
    mkdir -p "$build/DEBIAN" "$root/pool" "$root/dists/stable/main/binary-amd64"
    printf 'Package: %s\nVersion: 1.0\nArchitecture: all\nMaintainer: vm-test <vm-test@example.com>\nDescription: fleet-agent VM test package\n' "$name" > "$build/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$build" "$root/pool/${name}_1.0_all.deb" > /dev/null
    rm -rf "$build"
    (
        cd "$root"
        {
            dpkg-deb -f "pool/${name}_1.0_all.deb"
            printf 'Filename: pool/%s_1.0_all.deb\nSize: %s\nSHA256: %s\n' "$name" "$(stat -c %s "pool/${name}_1.0_all.deb")" \
                "$(sha256sum "pool/${name}_1.0_all.deb" | cut -d' ' -f1)"
        } > dists/stable/main/binary-amd64/Packages
        cd dists/stable
        printf 'Origin: %s\nSuite: stable\nCodename: stable\nArchitectures: amd64\nComponents: main\nDate: %s\nSHA256:\n %s %s main/binary-amd64/Packages\n' "$name" \
            "$(date -u -R)" "$(sha256sum main/binary-amd64/Packages | cut -d' ' -f1)" "$(stat -c %s main/binary-amd64/Packages)" > Release
    )
}

# However the scenario ends: its repositories' server stops, and the other scenarios get no manifest, as before.
repo_pid=
config_cleanup() {
    [ -z "$repo_pid" ] || kill "$repo_pid" 2> /dev/null || true
    rm -f "$stub/config-manifest.json"
    vm 'rm -f /etc/apt/sources.list.d/fvt-vendor.sources /etc/apt/sources.list.d/fvt-other.list
        dpkg --purge fvt-vendor fvt-other > /dev/null 2>&1; rm -f /var/lib/apt/lists/vendor.example.lan* /var/lib/apt/lists/other.example.lan*' || true
}

config_since() { event_exists "[.[] | select(.kind == \"config\" and .status == 200 and .at > $since)] | length > 0"; }

# 313: the agent's config report under its own unit, sent after a boot nobody has logged in to, so nothing here may log
# in until the report is in; then, on Ubuntu, once more with ssh.socket waiting and sshd not running (UB-FACTS). Every fact of the
# server's own manifest is there; the baseline's evidence is read, or not applicable on Debian; and of two local
# repositories only the one the manifest allows makes its package a vendor package.
config_report_before_login() {
    reset
    trap config_cleanup EXIT
    local_repository "$tmp/repo/vendor" fvt-vendor
    local_repository "$tmp/repo/other" fvt-other
    python3 -m http.server --bind 127.0.0.1 --directory "$tmp/repo" "$REPO_PORT" > "$tmp/repo.log" 2>&1 &
    repo_pid=$!
    python3 "$here/test-config-manifest.py" "$here/../../server/config" "$VENDOR_REPO" vendor stable main > "$stub/config-manifest.json"
    vm "printf 'Types: deb\nURIs: http://$VENDOR_REPO/vendor\nSuites: stable\nComponents: main\nTrusted: yes\n' > /etc/apt/sources.list.d/fvt-vendor.sources
        echo 'deb [trusted=yes] http://$OTHER_REPO/other stable main' > /etc/apt/sources.list.d/fvt-other.list
        export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
        apt-get -q update > /dev/null && apt-get -q install -y --no-install-recommends fvt-vendor fvt-other > /dev/null"
    # A first start after the boot (no inventory record), so the startup splay (#200) does not hold the report back.
    vm "systemctl stop fleet-agent && rm -f $STATE/inventory.json"
    local before report=$stub/config.json facts not_read expected collected first_login
    before=$(boot_id)
    since=$(date +%s.%N)
    rm -f "$report"
    vm 'systemctl reboot' > /dev/null 2>&1 || true
    wait_until "the config report after the boot, with nobody logged in" 300 config_since
    wait_until "SSH" 300 booted_since "$before"
    # Nobody logged in between the boot and the report: the first login of this boot is the check above. Both times are
    # UTC with a fraction, since the two can fall in one second.
    collected=$(jq -r .collected_at "$report")
    first_login=$(vm "journalctl -b -o short-iso-precise --utc -t sshd -t sshd-session | grep -m 1 Accepted | cut -d' ' -f1")
    echo "report collected at $collected; first login of this boot at $first_login; ssh.service in this boot:"
    vm 'journalctl -b -o short-iso --no-pager -u ssh.service -u ssh.socket | head -n 12'
    if [ -z "$first_login" ] || [[ ! "${collected%Z}" < "${first_login%+*}" ]]; then
        fail "somebody logged in ($first_login) before the report was collected ($collected)"
    fi
    facts='.facts | to_entries'
    [ "$(jq -r '.facts | keys[]' "$report" | sort)" = "$(jq -r '.facts[].key' "$stub/config-manifest.json" | sort)" ] \
        || fail "the report does not have exactly the manifest's facts"
    echo "facts that were not read, with their reasons:"
    jq -r "$facts | map(select(.value.state != \"ok\"))[] | \"  \(.key): \(.value.state): \(.value.reason)\"" "$report"
    echo "the baseline's evidence:"
    jq -c "$facts | map(select(.key | test(\"^(apt|pro|livepatch|snaps|needrestart|kernel)[.]\")))[] | [.key, .value.value]" "$report"
    not_read=$(jq -r "$facts | map(select(.value.state != \"ok\" and .value.reason != \"not applicable to this host's operating system\") | .key) | join(\" \")" "$report")
    # What the stock images do not state: login.defs has no UMASK line, and libpam-pwquality is not installed.
    expected="login_defs.umask pwquality.dcredit pwquality.lcredit pwquality.maxrepeat pwquality.minclass pwquality.minlen pwquality.ocredit pwquality.retry pwquality.ucredit"
    [ "$not_read" = "$expected" ] || fail "the facts that were not read are '$not_read', expected '$expected'"
    value() { jq -c --arg key "$1" '.facts[$key].value' "$report"; }
    is() { [ "$(value "$1")" = "$2" ] || fail "$1 is $(value "$1"), expected $2 ($3)"; }
    is apt.vendor_packages "[\"fvt-vendor all 1.0 $VENDOR_REPO\"]" "the allow-listed repository's package only"
    is services.telnet_rsh_servers '[]' "the stock image has no telnet or rsh server"
    for entry in "$VENDOR_REPO stable main" "$OTHER_REPO stable main"; do
        jq -e --arg entry "$entry" '.facts["apt.sources"].value | index($entry)' "$report" > /dev/null || fail "apt.sources lacks '$entry': $(value apt.sources)"
    done
    if [ "$distro" = ubuntu-26.04 ]; then
        is sshd.usepam true "read before the first login"
        is pro.attached false "the stock image"
        is pro.services '[]' "the stock image"
        is pro.contract_expires '"not_present"' "the stock image"
        is livepatch.state '"absent"' "the stock image"
        is snaps.count "$(vm 'snap list 2> /dev/null | tail -n +2 | wc -l')" "snap list"
        is needrestart.mode '"ubuntu_auto"' "the stock image"
        # With ssh.socket waiting and ssh.service not running there is no /run/sshd, and only sshd -G answers (UB-FACTS). In
        # one session, since a new one would start the service: it outlives the stop (KillMode=process).
        rm -f "$report"
        since=$(date +%s.%N)
        vm "systemctl stop fleet-agent ssh.service && test ! -e /run/sshd && rm -f $STATE/inventory.json && systemctl reset-failed fleet-agent && systemctl start fleet-agent
            for i in \$(seq 60); do sleep 1; journalctl -u fleet-agent --since -\${i}s -o cat | grep -q 'config report sent' && break; done"
        config_since || fail "no config report with ssh.service stopped"
        is service:ssh.service '{"active":"inactive","enabled":"disabled"}' "ssh.service was stopped"
        is sshd.usepam true "sshd -G, under the agent's unit"
        is kernel.metapackage '["linux-virtual"]' "$(vm "dpkg-query -W 'linux-virtual*' 'linux-generic*'" 2>&1 | tr '\n' ' ')"
    else
        [ "$(jq '[.facts[] | select(.reason == "not applicable to this host'"'"'s operating system" and .state == "unsupported")] | length' "$report")" = 7 ] \
            || fail "Ubuntu's seven facts are not all not applicable on $os"
    fi
    agent_limits "startup reports with the config report"
    hostile_index
    printf '%s' "$(jq '.facts | length' "$report") facts before any login; not read: $(printf '%s' "$not_read" | wc -w)" > "$tmp/last-result"
}

# Part of 313 (review of #497): the allowed repository's index grown to just under the 64 MiB the agent reads, with over
# a million tiny packages, a paragraph of 100,000 names and one line of 4 MiB, under the unit's own memory limit. The
# report still comes, with the same vendor package, and nothing is killed. The page cache is dropped first, so the
# file is read, and counted, in the agent's own control group.
hostile_index() {
    local seen vendor=$tmp/vendor-packages
    jq -c '.facts["apt.vendor_packages"]' "$report" > "$vendor"
    vm "set -e
        index=\$(ls /var/lib/apt/lists/vendor.example.lan*_Packages)
        cp \"\$index\" /tmp/fvt-index
        {
            awk 'BEGIN { for (i = 0; i < 1300000; i++) printf \"Package: p%d\\nVersion: 1\\nArchitecture: all\\n\\n\", i }' | head -c 58M
            echo; echo
            awk 'BEGIN { for (i = 0; i < 100000; i++) print \"Package: q\" i; print \"\" }'
            head -c 4M /dev/zero | tr '\\0' x
            echo; echo
            cat /tmp/fvt-index
        } > \"\$index\"
        ls -l \"\$index\"
        test \"\$(stat -c %s \"\$index\")\" -lt 67108864
        systemctl stop fleet-agent; rm -f $STATE/inventory.json; systemctl reset-failed fleet-agent
        sync; echo 3 > /proc/sys/vm/drop_caches"
    rm -f "$report"
    since=$(date +%s.%N)
    vm 'systemctl start fleet-agent'
    wait_until "the config report with a hostile index" 120 config_since
    # shellcheck disable=SC2016 # expanded in the guest
    seen=$(vm 'cg=/sys/fs/cgroup$(systemctl show fleet-agent -p ControlGroup --value)
        echo "memory.max $(cat "$cg/memory.max")"; echo "memory.peak $(cat "$cg/memory.peak")"; cat "$cg/memory.events"
        grep -E "^(anon|file) " "$cg/memory.stat"
        grep VmHWM "/proc/$(systemctl show fleet-agent -p MainPID --value)/status"')
    echo "with a hostile index: $(printf '%s\n' "$seen" | tr '\n' ' ')"
    [ "$(printf '%s\n' "$seen" | awk '$1 == "memory.max" { print $2 }')" = 134217728 ] || fail "the agent does not run under MemoryMax=128M"
    [ "$(printf '%s\n' "$seen" | awk '$1 == "oom_kill" { print $2 }')" = 0 ] || fail "a hostile index got the agent killed"
    [ "$(vm 'systemctl show fleet-agent -p NRestarts --value')" = 0 ] || fail "the agent restarted over a hostile index"
    [ "$(jq -c '.facts["apt.vendor_packages"]' "$report")" = "$(cat "$vendor")" ] \
        || fail "with a hostile index apt.vendor_packages is $(jq -c '.facts["apt.vendor_packages"]' "$report")"
    # A new control group for the checks that follow, whose counters the page cache has not touched.
    vm "cp /tmp/fvt-index /var/lib/apt/lists/\$(basename /var/lib/apt/lists/vendor.example.lan*_Packages); rm -f /tmp/fvt-index
        systemctl stop fleet-agent; systemctl reset-failed fleet-agent; systemctl start fleet-agent"
}

# exposure UNIT: the overall exposure systemd-analyze security gives the installed UNIT, times ten.
exposure() {
    vm "systemd-analyze security --no-pager $1" | tail -n 1 | sed -n 's/.*: \([0-9]*\)\.\([0-9]\).*/\1\2/p'
}

# 311: the installed units' sandbox, as this system's systemd scores it: the service at most 1.9 (ADR 0018),
# and recovery mode no higher than the service (ADR 0030). CI's scripts/check-unit.sh scores the unit files
# with the runner's systemd; this is the VM's own, with the units the installer wrote.
sandbox_exposure() {
    reset
    local service recovery
    vm 'systemctl --version | head -n 1'
    service=$(exposure fleet-agent.service)
    recovery=$(exposure fleet-agent-recovery.service)
    if [ -z "$service" ] || [ -z "$recovery" ]; then
        vm 'systemd-analyze security --no-pager fleet-agent.service' >&2 || true
        fail "cannot read the exposure levels (service '$service', recovery '$recovery')"
    fi
    echo "exposure: fleet-agent.service $service/100, fleet-agent-recovery.service $recovery/100"
    if [ "$service" -gt 19 ]; then
        vm 'systemd-analyze security --no-pager fleet-agent.service' >&2 || true
        fail "fleet-agent.service's exposure is $service/100, above 1.9"
    fi
    [ "$recovery" -le "$service" ] || fail "recovery mode's exposure ($recovery/100) is higher than the service's ($service/100)"
    printf 'service %d.%d, recovery %d.%d' $((service / 10)) $((service % 10)) $((recovery / 10)) $((recovery % 10)) > "$tmp/last-result"
}

AA_PROFILES=/etc/apparmor.d
# label PID: the process's AppArmor label, as the kernel shows it.
label() { vm "cat /proc/$1/attr/apparmor/current 2> /dev/null || cat /proc/$1/attr/current"; }
apparmor_cleanup() {
    vm "systemctl stop fvt-aa 2>/dev/null; systemctl reset-failed fvt-aa 2>/dev/null
        dpkg --purge fvt-listen-lo fvt-aalib > /dev/null 2>&1
        rm -rf $SCAN_DROPIN $STATE/library-scan.json; systemctl daemon-reload
        for p in fvt-confined fvt-hide-maps; do
            [ ! -e $AA_PROFILES/\$p ] || apparmor_parser -R $AA_PROFILES/\$p 2>/dev/null; rm -f $AA_PROFILES/\$p
        done
        sed -i '/^\[packages\]$/,\$d' /etc/fleet-agent/config.toml; sed -i -e :a -e '/^\n*\$/{\$d;N;ba' -e '}' /etc/fleet-agent/config.toml
        systemctl reset-failed fleet-agent; systemctl restart fleet-agent" || true
}

# 312 (Ubuntu): the agent under Ubuntu's AppArmor defaults, with no profile of its own: AppArmor on with
# Ubuntu's profiles loaded, the service unconfined, its reports sent, and no denial of an agent process. Then the
# library scan reads /proc/<pid>/maps of a listener a profile confines (test scaffolding: a permissive profile,
# fvt-confined), so a confined service's libraries are named. Last, a profile that denies the scan reading other
# processes (fvt-hide-maps, put on the scan unit by a drop-in, as a profile that hid maps would) makes the scan
# report that it failed and why, never a listener that loads nothing (N5 is not silently skipped).
apparmor_defaults() {
    reset
    trap apparmor_cleanup EXIT
    local pid agent_label profiles denied cursor p='bash /tmp/vm-test-packages.sh'
    [ "$(vm 'cat /sys/module/apparmor/parameters/enabled')" = Y ] || fail "AppArmor is not enabled on this kernel"
    vm_ok 'systemctl is-active --quiet apparmor.service' || fail "apparmor.service is not active: $(vm 'systemctl status --no-pager apparmor.service' 2>&1 | head -n 5)"
    profiles=$(vm 'wc -l < /sys/kernel/security/apparmor/profiles')
    [ "$profiles" -gt 0 ] || fail "no AppArmor profile is loaded"
    ! vm_ok "grep -qi fleet /sys/kernel/security/apparmor/profiles || ls $AA_PROFILES | grep -qi fleet" \
        || fail "an AppArmor profile names the agent: $(vm "grep -i fleet /sys/kernel/security/apparmor/profiles; ls $AA_PROFILES | grep -i fleet")"
    pid=$(vm 'systemctl show -p MainPID --value fleet-agent')
    agent_label=$(label "$pid")
    [ "$agent_label" = unconfined ] || fail "the agent runs under the AppArmor label '$agent_label', not unconfined"
    echo "AppArmor is on with $profiles profiles loaded; the agent runs unconfined, with no profile of its own"

    # Reports and the library scan, under the defaults: nothing denied to an agent process.
    put "$here/vm-test-packages.sh" /tmp/vm-test-packages.sh
    vm "$p build fvt-listen-lo 1.0 && $p build fvt-aalib 1.0
        dpkg -i /srv/fvt/debs/fvt-listen-lo_1.0_all.deb /srv/fvt/debs/fvt-aalib_1.0_all.deb > /dev/null"
    vm "printf '%s\n' 'abi <abi/3.0>,' 'profile fvt-confined flags=(attach_disconnected) {' '  file,' '  network inet stream,' \
            '  network inet6 stream,' '  unix,' '  signal (receive),' '}' > $AA_PROFILES/fvt-confined
        apparmor_parser -r $AA_PROFILES/fvt-confined
        systemd-run --quiet --unit=fvt-aa --property=AppArmorProfile=fvt-confined /usr/libexec/fvt-listen-lo 127.0.0.1 18086 /usr/lib/fvt/libfvt-aalib.so.1"
    wait_until "the confined test service to listen" 30 vm_ok "ss -Hltn 'sport = :18086' | grep -q ."
    [ "$(label "$(vm 'systemctl show -p MainPID --value fvt-aa')")" = "fvt-confined (enforce)" ] \
        || fail "the test listener is not confined: $(label "$(vm 'systemctl show -p MainPID --value fvt-aa')")"
    cursor=$(vm "journalctl -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p'")
    [ -n "$cursor" ] || fail "cannot read the journal's cursor"
    vm "printf '%s\n' '' '[packages]' 'library_scan = true' >> /etc/fleet-agent/config.toml && $LIB/current/fleet-agent check-config > /dev/null"
    fresh_reports
    wait_until "a package report with the library scan" 120 packages_since
    wait_until "an inventory report" 60 inventory_since_now
    in_use '.in_use | .library_scan == "ran" and .complete == true' | grep -qx true \
        || fail "the library scan did not run under AppArmor's defaults: $(in_use) $(jq -c .warnings "$stub/packages.json")"
    in_use '.in_use.loaded_by_listeners' | jq -e 'any(.[]; (.packages | index("fvt-aalib")) and .class == "loopback" and .service == "fvt-aa.service" and .sockets == ["127.0.0.1:18086/tcp"])' > /dev/null \
        || fail "the confined listener's library is not named: $(in_use .in_use.loaded_by_listeners | head -c 600)"
    pid=$(vm 'systemctl show -p MainPID --value fleet-agent')
    [ "$(label "$pid")" = unconfined ] || fail "the restarted agent runs under '$(label "$pid")'"
    denied=$(vm "journalctl --after-cursor='$cursor' -k --no-pager -o cat | grep 'apparmor=\"DENIED\"' || true")
    [ -z "$denied" ] || echo "AppArmor denials since the restart (none may be an agent process's):"$'\n'"$denied"
    ! grep -Eq 'comm="fleet-agent"|/usr/lib/fleet-agent' <<< "$denied" || fail "AppArmor denied the agent something under Ubuntu's defaults"
    echo "under Ubuntu's defaults: reports and the library scan ran, nothing denied to the agent, and the confined listener's library is named"

    # A profile that denies reading other processes, on the scan unit: the scan fails, and says why.
    vm "printf '%s\n' 'abi <abi/3.0>,' 'profile fvt-hide-maps flags=(attach_disconnected) {' '  file,' '  capability,' '  network,' \
            '  unix,' '  signal,' '  ptrace (read, trace) peer=fvt-hide-maps,' '}' > $AA_PROFILES/fvt-hide-maps
        apparmor_parser -r $AA_PROFILES/fvt-hide-maps
        mkdir -p $SCAN_DROPIN && printf '%s\n' '[Service]' 'AppArmorProfile=fvt-hide-maps' > $SCAN_DROPIN/apparmor.conf
        rm -f $STATE/library-scan.json && systemctl daemon-reload"
    vm_ok "grep -q '^fvt-hide-maps ' /sys/kernel/security/apparmor/profiles" || fail "the fvt-hide-maps profile is not loaded"
    cursor=$(vm "journalctl -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p'")
    fresh_reports
    wait_until "a package report after the denied scan" 120 packages_since
    echo "in_use: $(in_use '.in_use | {library_scan, complete, libraries, loaded_by_listeners}'); warnings: $(jq -c '[.warnings[] | select(.field == "in_use")]' "$stub/packages.json")"
    in_use '.in_use | .library_scan == "failed" and .complete == false and .libraries == null and .loaded_by_listeners == null' | grep -qx true \
        || fail "a scan AppArmor denied is not reported as failed: $(in_use)"
    jq -e '[.warnings[] | select(.field == "in_use" and (.message | test("^the library scan gave no result: .*permission denied reading /proc/")))] | length >= 1' "$stub/packages.json" > /dev/null \
        || fail "the report does not say the scan could not read /proc: $(jq -c .warnings "$stub/packages.json")"
    in_use '.in_use.listening' | jq -e 'index({"package": "fvt-listen-lo", "class": "loopback"})' > /dev/null \
        || fail "the listening services are not reported beside the failed scan: $(in_use .in_use.listening)"
    # The positive control for the no-denial check above, with the same query: the denial this profile causes must
    # be in it. It also shows the failure came from AppArmor, not from another EACCES (review of #419).
    denied=$(vm "journalctl --after-cursor='$cursor' -k --no-pager -o cat | grep 'apparmor=\"DENIED\"' || true")
    grep 'profile="fvt-hide-maps"' <<< "$denied" | grep -q 'operation="ptrace"' \
        || fail "the fvt-hide-maps ptrace denial is not in journalctl -k, so AppArmor denials are not visible there and the no-denial check above proves nothing: $(vm 'journalctl -b --no-pager -o cat | grep -m 5 apparmor' 2>&1)"
    echo "the kernel's record: $(grep 'profile="fvt-hide-maps"' <<< "$denied" | head -n 2)"

    apparmor_cleanup
    trap - EXIT
    [ "$(vm 'sha256sum /etc/fleet-agent/config.toml')" = "$config_sum" ] || fail "the configuration was not put back"
    printf '%s' "agent unconfined, no denial; confined listener's library named; denied scan reported failed with its reason" > "$tmp/last-result"
}

# --- apply_package_updates (P3-AGENT-UPDATES) ---------------------------------------------------------

task_id=
# run_task SCENARIO_ID TIMEOUT_SECONDS: the stub offers one new apply_package_updates task with that
# deadline (each scenario runs in a subshell, so its id names the task).
# run_task ID TIMEOUT_SECONDS [TYPE [PARAMETERS_JSON]]: the stub offers one new task (apply_package_updates
# with no parameters unless told otherwise). ID is a number that names the task: each scenario uses its own id,
# or ids made from it when it runs several tasks.
run_task() {
    task_id=$(printf '00000000-0000-4000-8000-%012d' "$1")
    rm -f "$stub/task-result-$task_id.json"
    set_plan "$(jq -nc --arg id "$task_id" --argjson timeout "$2" --arg type "${3:-apply_package_updates}" --argjson parameters "${4:-"{}"}" \
        '{task: {id: $id, type: $type, parameters: $parameters, timeout_seconds: $timeout, catalog_version: 1}}')"
}
task_result() { cat "$stub/task-result-$task_id.json"; }
task_done() { test -s "$stub/task-result-$task_id.json"; }
# expect_task OUTCOME [REASON] [SECONDS]: waits for the result and checks its outcome and reason.
expect_task() {
    local outcome reason
    wait_until "the result of task $task_id" "${3:-300}" task_done
    set_plan '{}'
    outcome=$(task_result | jq -r .outcome)
    reason=$(task_result | jq -r '.reason // ""')
    echo "task $task_id: $outcome${reason:+ ($reason)}; details $(task_result | jq -c .details)"
    printf '%s' "$outcome${reason:+: $reason}" > "$tmp/last-result"
    if [ "$outcome" != "$1" ] || [ "$reason" != "${2:-}" ]; then
        task_result | jq -r .output | tail -n 40 >&2
        fail "the task ended $outcome${reason:+ ($reason)}, expected $1${2:+ ($2)}"
    fi
}
output_has() {
    task_result | jq -r .output | grep -qF -- "$1" || { task_result | jq -r .output | tail -n 40 >&2; fail "the task output lacks: $1"; }
}
version_of() { vm "dpkg-query -W -f '\${Version}' $1" 2> /dev/null; }
no_task_units() {
    [ -z "$(vm "systemctl list-units --all --plain --no-legend 'fleet-agent-task-*' | awk '{print \$1}'")" ]
}

updates_setup() {
    vm 'systemctl stop apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service 2>/dev/null || true'
    # needrestart from the distribution, before its sources are set aside, with its stock configuration: on
    # Ubuntu that is Ubuntu's own mode (the apt hook's -m u), which restarts services; on Debian list or ask.
    echo "needrestart before the test: $(vm "dpkg-query -W -f '\${Version} \${db:Status-Abbrev}' needrestart 2>/dev/null || echo 'not installed'")"
    vm 'DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -q update > /dev/null && DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -q install -y --no-install-recommends needrestart > /dev/null'
    echo "needrestart's apt hook: $(vm 'cat /etc/apt/apt.conf.d/99needrestart 2>/dev/null | tr "\n" " "')"
    echo "needrestart's restart settings (uncommented): $(vm "grep -hE '^[[:space:]]*\\\$nrconf\{restart\}' /etc/needrestart/needrestart.conf /etc/needrestart/conf.d/*.conf 2>/dev/null | tr '\n' ' ' || true")"
    if [ "$distro" = ubuntu-26.04 ]; then
        # The test is of Ubuntu's default mode: no explicit restart mode, and -m u in the hook (ADR 0036 section 8).
        ! vm_ok "grep -qhE '^[[:space:]]*\\\$nrconf\{restart\}' /etc/needrestart/needrestart.conf /etc/needrestart/conf.d/*.conf" \
            || fail "needrestart has an explicit restart mode on the stock image, so Ubuntu's default mode is not what is tested"
        vm_ok "grep -q -- '-m u' /etc/apt/apt.conf.d/99needrestart" \
            || fail "needrestart's apt hook does not run Ubuntu mode (-m u): $(vm 'cat /etc/apt/apt.conf.d/99needrestart' 2>&1)"
    fi
    vm 'mkdir -p /root/vm-test-sources && find /etc/apt/sources.list.d -maxdepth 1 -type f -exec mv {} /root/vm-test-sources/ \; ;
        [ ! -s /etc/apt/sources.list ] || mv /etc/apt/sources.list /root/vm-test-sources/sources.list
        echo "deb [trusted=yes] file:/srv/fvt/repo ./" > /etc/apt/sources.list.d/fvt.list'
    put "$here/vm-test-packages.sh" /tmp/vm-test-packages.sh
    local p='bash /tmp/vm-test-packages.sh'
    vm "$p build fvt-demo 1.0 && $p build fvt-demo 1.1 'touch /run/reboot-required'
        $p build fvt-held 1.0 && $p build fvt-held 1.1
        $p build fvt-victim 1.0 && $p build fvt-rm 1.0 && $p build fvt-rm 1.1 '' 'Conflicts: fvt-victim'
        $p build fvt-slow 1.0 && $p build fvt-slow 1.1 'sleep 45' && $p build fvt-slow 1.2
        $p build fvt-hang 1.0 && $p build fvt-hang 1.1 'sleep 900'
        $p build fvt-lib 1.0 && $p build fvt-lib 1.1 && $p build fvt-lib 1.2 && $p build fvt-lib 1.3 && $p build fvt-lib 1.4 && $p build fvt-loadlib 1.0
        $p build fvt-phased 1.0 && $p build fvt-phased 1.1 && echo 'Phased-Update-Percentage: 0' > /srv/fvt/debs/fvt-phased_1.1_all.deb.index
        $p build fvt-phsec 1.0 && $p build fvt-phsec 1.1 && echo 'Phased-Update-Percentage: 0' > /srv/fvt/debs/fvt-phsec_1.1_all.deb.index
        dpkg -i /srv/fvt/debs/fvt-demo_1.0_all.deb /srv/fvt/debs/fvt-held_1.0_all.deb \
            /srv/fvt/debs/fvt-slow_1.0_all.deb /srv/fvt/debs/fvt-hang_1.0_all.deb \
            /srv/fvt/debs/fvt-victim_1.0_all.deb /srv/fvt/debs/fvt-rm_1.0_all.deb \
            /srv/fvt/debs/fvt-lib_1.0_all.deb /srv/fvt/debs/fvt-loadlib_1.0_all.deb /srv/fvt/debs/fvt-phased_1.0_all.deb /srv/fvt/debs/fvt-phsec_1.0_all.deb > /dev/null
        apt-mark hold fvt-held > /dev/null
        rm -f /run/reboot-required
        systemd-run --quiet --unit=fvt-demo /usr/lib/fvt-demo/sleep 1000000
        printf '%s\n' '[Service]' 'ExecStart=/usr/libexec/fvt-loadlib /usr/lib/fvt/libfvt-lib.so.1' > /etc/systemd/system/fvt-loadlib.service
        systemctl daemon-reload && systemctl start fvt-loadlib.service"
    vm_ok 'systemctl is-active --quiet fvt-demo' || fail "fvt-demo.service is not running: $(vm 'systemctl status --no-pager fvt-demo 2>&1 | tail -n 5')"
    wait_until "fvt-loadlib to load its library" 30 vm_ok "grep -q /usr/lib/fvt/libfvt-lib.so.1 /proc/\$(systemctl show -p MainPID --value fvt-loadlib)/maps"
    # The owner's opt-in (DEC-14), and polls often enough for a test. restart_service for scenario 376; its
    # allowlist names only a test service (a protected one there is a configuration error, DEC-15), and the two
    # aliases of SSH units that scenario 376 makes, so that only the alias check can refuse them.
    vm "printf '%s\n' '' '[tasks]' 'enabled = [\"refresh_reports\", \"apply_package_updates\", \"restart_service\"]' 'allowed_services = [\"fvt-loadlib.service\", \"fvt-ssh-alias.service\", \"fvt-sshd-alias@1.service\"]' '' '[task_poll]' 'interval_seconds = 10' 'min_seconds = 5' \
        >> /etc/fleet-agent/config.toml && $LIB/current/fleet-agent check-config > /dev/null && systemctl restart fleet-agent"
    since=$(date +%s.%N)
    wait_until "a heartbeat after enabling the task" 90 event_exists "[.[] | select(.kind == \"heartbeat\" and .status == 200 and .at > $since)] | length > 0"
    jq -e '.tasks.supported | index("apply_package_updates")' "$stub/heartbeat.json" > /dev/null \
        || fail "the agent does not report apply_package_updates as supported: $(jq -c .tasks "$stub/heartbeat.json")"
    jq -e '.tasks.enabled | index("apply_package_updates")' "$stub/heartbeat.json" > /dev/null \
        || fail "the agent does not report apply_package_updates as enabled: $(jq -c .tasks "$stub/heartbeat.json")"
}

package_report_since() {
    event_exists "[.[] | select(.kind == \"packages\" and .status == 200 and .at > $1)] | length > 0" \
        && jq -e --arg v "$2" '[.packages[] | select(.name == "fvt-demo" and .version == $v)] | length == 1' "$stub/packages.json" > /dev/null
}

main_pid() { vm "systemctl show -p MainPID --value $1"; }

# In the guest: the task units' properties (unit.rs PROPERTIES and the fixed environment, without
# NEEDRESTART_SUSPEND), and in_task_unit COMMAND..., which runs COMMAND in a transient unit with them and waits.
cat > "$tmp/task-unit.sh" << 'EOF'
all=(--property=Type=exec --property=KillMode=control-group --property=WorkingDirectory=/ --property=StandardInput=null
    "--property=InaccessiblePaths=-/etc/fleet-agent -/var/lib/fleet-agent" --property=PrivateTmp=yes --property=ProtectKernelLogs=yes
    --property=LockPersonality=yes --property=RestrictRealtime=yes --setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin --setenv=LANG=C
    --setenv=DEBIAN_FRONTEND=noninteractive --setenv=NEEDRESTART_MODE=l --setenv=APT_LISTCHANGES_FRONTEND=none --setenv=UCF_FORCE_CONFFOLD=1)
# DROP names one property to leave out, ADD one to add (the positive control's variants).
in_task_unit() {
    local props=() p
    for p in "${all[@]}"; do [ "$p" = "${DROP:-}" ] || props+=("$p"); done
    [ -z "${ADD:-}" ] || props+=("$ADD")
    systemd-run --quiet --wait --pipe --collect "${props[@]}" -- "$@"
}
EOF

cat > "$tmp/phasing-probe.sh" << 'EOF'
. /tmp/vm-test-task-unit.sh
probe() {
    local out
    out=$("$@" /usr/bin/apt-get -q -s ${EXTRA:-} upgrade 2>&1)
    if ! grep -q 'upgraded, ' <<< "$out"; then echo "no answer: $(head -n 2 <<< "$out" | tr '\n' ' ')"
    elif sed -n '/due to phasing:$/,/^[^ ]/p' <<< "$out" | grep -q '^  .*fvt-phased'; then echo deferred
    else echo "NOT deferred"; fi
}
echo "  root shell: $(probe env)"
echo "  transient unit, every task property: $(probe systemd-run --quiet --wait --pipe --collect "${all[@]}" --)"
echo "  transient unit, no property: $(probe systemd-run --quiet --wait --pipe --collect --)"
for one in "${all[@]}"; do echo "  transient unit, $one: $(probe systemd-run --quiet --wait --pipe --collect "$one" --)"; done
echo "  transient unit, every task property, with the agent's -o APT::Get::Never-Include-Phased-Updates=true: $(EXTRA='-o APT::Get::Never-Include-Phased-Updates=true' probe systemd-run --quiet --wait --pipe --collect "${all[@]}" --)"
EOF

packages_upgraded() {
    updates_setup
    # fvt-rm 1.1 conflicts with the installed fvt-victim: its upgrade would need a removal, so it is
    # kept back, and reported held back. fvt-lib 1.1 replaces the library fvt-loadlib.service has loaded. On
    # Ubuntu, fvt-phased 1.1 is still being phased in at 0%: apt keeps it back (Debian's apt would too, but
    # Debian's archive phases nothing, so its leg leaves it out). fvt-phsec 1.1, also at 0%, comes from a second
    # repository whose suite is fvt-security: apt exempts a version from a -security archive from phasing, even
    # under the task's Never-Include (review of #436), so the task installs it.
    local publish='fvt-demo_1.1_all.deb fvt-held_1.1_all.deb fvt-rm_1.1_all.deb fvt-lib_1.1_all.deb' held='["fvt-held", "fvt-rm"]' phased='[]'
    local upgraded=2 names='fvt-demo, fvt-lib'
    if [ "$distro" = ubuntu-26.04 ]; then
        publish+=' fvt-phased_1.1_all.deb'
        held='["fvt-held", "fvt-phased", "fvt-rm"]'
        phased='["fvt-phased"]'
        upgraded=3 names='fvt-demo, fvt-lib, fvt-phsec'
        vm 'FVT_REPO=/srv/fvt/secrepo FVT_SUITE=fvt-security bash /tmp/vm-test-packages.sh publish fvt-phsec_1.1_all.deb
            echo "deb [trusted=yes] file:/srv/fvt/secrepo ./" > /etc/apt/sources.list.d/fvt-security.list'
    fi
    vm "bash /tmp/vm-test-packages.sh publish $publish"
    if [ "$distro" = ubuntu-26.04 ]; then
        vm 'apt-get -q update > /dev/null'
        echo "apt's view of fvt-phased before the task: $(vm 'apt-cache policy fvt-phased | tr "\n" " "')"
        echo "apt's view of fvt-phsec before the task: $(vm 'apt-cache policy fvt-phsec | tr "\n" " "')"
        # Whether apt phases fvt-phased in a root shell, and in a transient unit with the task units' properties
        # (unit.rs PROPERTIES), all together and one at a time: a simulation each, which changes nothing.
        put "$tmp/task-unit.sh" /tmp/vm-test-task-unit.sh
        put "$tmp/phasing-probe.sh" /tmp/vm-test-phasing-probe.sh
        echo "apt's phasing, by where apt-get runs (deferred = phasing applied):"
        vm 'bash /tmp/vm-test-phasing-probe.sh'
    fi
    local boot invocation started pid
    boot=$(boot_id)
    invocation=$(vm 'systemctl show -p InvocationID --value fvt-demo')
    pid=$(main_pid fvt-loadlib)
    # The task asks for the package report as soon as the upgrade has ended, before its last steps, so
    # the report may arrive before the result: it is looked for from the task's start.
    started=$(date +%s.%N)
    run_task "$1" 3600
    expect_task succeeded
    [ "$(version_of fvt-demo)" = 1.1 ] || fail "fvt-demo is $(version_of fvt-demo), expected 1.1"
    [ "$(version_of fvt-lib)" = 1.1 ] || fail "fvt-lib is $(version_of fvt-lib), expected 1.1"
    [ "$(version_of fvt-loadlib)" = 1.0 ] || fail "fvt-loadlib's own package changed: $(version_of fvt-loadlib)"
    [ "$(version_of fvt-held)" = 1.0 ] || fail "the held fvt-held was upgraded to $(version_of fvt-held)"
    [ "$(version_of fvt-phased)" = 1.0 ] || fail "fvt-phased, phased at 0%, was upgraded to $(version_of fvt-phased)"
    if [ "$distro" = ubuntu-26.04 ]; then
        [ "$(version_of fvt-phsec)" = 1.1 ] || fail "fvt-phsec 1.1, phased at 0% but from a -security suite, was not installed ($(version_of fvt-phsec)): apt's security exemption did not hold under Never-Include"
    fi
    task_result | jq -e '.details.reboot_required == true' > /dev/null || fail "reboot_required is not true"
    task_result | jq -e --argjson n "$upgraded" '.details.packages_upgraded == $n' > /dev/null || fail "packages_upgraded is not $upgraded"
    [ "$(version_of fvt-rm)" = 1.0 ] || fail "fvt-rm was upgraded, removing fvt-victim"
    vm_ok 'dpkg-query -W fvt-victim' || fail "fvt-victim was removed"
    if ! task_result | jq -e --argjson want "$held" '.details.packages_held_back == $want' > /dev/null; then
        task_result | jq -r .output | sed -n '/--no-remove upgrade/,/needrestart -b/p' >&2
        fail "packages_held_back is not $held: $(task_result | jq -c .details.packages_held_back)"
    fi
    if ! task_result | jq -e --argjson want "$phased" '.details.packages_phased == $want' > /dev/null; then
        task_result | jq -r .output | sed -n '/--no-remove upgrade/,/needrestart -b/p' >&2
        fail "packages_phased is not $phased: $(task_result | jq -c .details.packages_phased)"
    fi
    if ! task_result | jq -e '.details.services_needing_restart | index("fvt-demo.service")' > /dev/null; then
        task_result | jq -r .output | sed -n '/needrestart -b/,$p' >&2
        fail "needrestart did not name fvt-demo.service: $(task_result | jq -c .details.services_needing_restart)"
    fi
    task_result | jq -e '.details.services_needing_restart | index("fvt-loadlib.service")' > /dev/null \
        || fail "needrestart did not name fvt-loadlib.service, which still has fvt-lib 1.0 loaded: $(task_result | jq -c .details.services_needing_restart)"
    output_has '$ /usr/bin/apt-get -q --error-on=any -o DPkg::Lock::Timeout=300 update'
    output_has 'Unpacking fvt-demo (1.1) over (1.0)'
    output_has 'Unpacking fvt-lib (1.1) over (1.0)'
    output_has '$ /usr/sbin/needrestart -b -r l'
    output_has "$upgraded packages upgraded: $names"
    output_has 'the task never reboots'
    if [ "$distro" = ubuntu-26.04 ]; then
        output_has '1 update still being phased in by the distribution, so apt kept it back'
        echo "apt's phasing lines, as the agent captured them:"
        task_result | jq -r .output | grep -A2 -iE 'phas' | head -n 20 || true
    fi
    [ "$(boot_id)" = "$boot" ] || fail "the VM rebooted"
    [ "$(vm 'systemctl show -p InvocationID --value fvt-demo')" = "$invocation" ] || fail "fvt-demo.service was restarted"
    [ "$(main_pid fvt-loadlib)" = "$pid" ] || fail "fvt-loadlib.service was restarted (main PID $pid, now $(main_pid fvt-loadlib)): needrestart's hook ran during the upgrade"
    no_task_units || fail "a task unit is left: $(vm "systemctl list-units --all --plain --no-legend 'fleet-agent-task-*'")"
    wait_until "a package report with fvt-demo 1.1" 120 package_report_since "$started" 1.1
    jq -e '[.packages[] | select(.name == "fvt-lib" and .version == "1.1")] | length == 1' "$stub/packages.json" > /dev/null \
        || fail "the package report does not show fvt-lib 1.1"
    vm 'rm -f /run/reboot-required'
    echo "fvt-demo and fvt-lib upgraded, held back $held (phased $phased), reboot required and not done, fvt-demo.service and fvt-loadlib.service named and not restarted (fvt-loadlib keeps PID $pid), package report sent"
    agent_limits "apply_package_updates and its package report"
    local result="succeeded: $upgraded upgraded ($names), held back $held, phased $phased, reboot_required; library user kept its PID and was listed"
    if [ "$distro" = ubuntu-26.04 ]; then
        # The controls (review of #436): the same kind of upgrade in a transient unit with the task units' own
        # properties and fixed environment (task-unit.sh), one variable changed at a time, each a new fvt-lib.
        #   A  as the task, without NEEDRESTART_SUSPEND: measured, recorded (does NEEDRESTART_MODE=l stop -m u here?)
        #   B  without NEEDRESTART_MODE=l, with NEEDRESTART_SUSPEND=1: the library's user keeps its PID
        #   C  without NEEDRESTART_MODE=l and without NEEDRESTART_SUSPEND: the hook restarts it
        # B against C is the variable alone, in the same unit; C shows the unit itself does not stop the hook.
        local hook mode_only
        control() { # VERSION DROP ADD: upgrades fvt-lib to VERSION in a task-like unit; prints the hook's lines
            vm "bash /tmp/vm-test-packages.sh publish fvt-lib_$1_all.deb && apt-get -q update > /dev/null && . /tmp/vm-test-task-unit.sh && DROP='$2' ADD='$3' in_task_unit /usr/bin/apt-get -q -y -o Dpkg::Options::=--force-confold upgrade 2>&1 | tail -n 12"
        }
        installed() { [ "$(version_of fvt-lib)" = "$1" ] || fail "the control upgrade did not install fvt-lib $1"; }
        pid=$(main_pid fvt-loadlib)
        hook=$(control 1.2 '' '')
        installed 1.2
        echo "control A (as the task, without NEEDRESTART_SUSPEND):"; printf '%s\n' "$hook"
        sleep 5
        if [ "$(main_pid fvt-loadlib)" = "$pid" ]; then
            mode_only="NEEDRESTART_MODE=l alone kept the hook to listing"
        else
            mode_only="NEEDRESTART_MODE=l alone did not stop the hook: it restarted fvt-loadlib.service"
            pid=$(main_pid fvt-loadlib)
        fi
        echo "control A: $mode_only"
        hook=$(control 1.3 --setenv=NEEDRESTART_MODE=l --setenv=NEEDRESTART_SUSPEND=1)
        installed 1.3
        echo "control B (without NEEDRESTART_MODE, with NEEDRESTART_SUSPEND):"; printf '%s\n' "$hook"
        sleep 5
        [ "$(main_pid fvt-loadlib)" = "$pid" ] || fail "with NEEDRESTART_SUSPEND=1 and without NEEDRESTART_MODE=l, fvt-loadlib.service was restarted (PID $pid, now $(main_pid fvt-loadlib))"
        hook=$(control 1.4 --setenv=NEEDRESTART_MODE=l '')
        installed 1.4
        echo "control C (without either):"; printf '%s\n' "$hook"
        wait_until "needrestart's hook to restart fvt-loadlib.service in the unit" 30 vm_ok "[ \"\$(systemctl show -p MainPID --value fvt-loadlib)\" != '$pid' ]"
        [ "$(boot_id)" = "$boot" ] || fail "the VM rebooted"
        echo "controls: B kept PID $pid with NEEDRESTART_SUSPEND alone; C restarted it (now $(main_pid fvt-loadlib)) with neither; A: $mode_only"
        result+="; controls in a task-like unit: SUSPEND alone kept the PID, neither restarted it; $mode_only"
    fi
    printf '%s' "$result" > "$tmp/last-result"
}

lock_contention() {
    # A release waits 300 s for the lock, then fails. The fault build (the packages group) waits what
    # $LOCK_WAIT_FILE says, read when the agent starts (#288).
    local wait=300 started took
    if [ "$old_is_fault_build" = 1 ]; then
        wait=$LOCK_WAIT_TEST
        since=$(date +%s.%N)
        # reset-failed: this restart would otherwise count towards the unit's start limit (4 in 5 minutes).
        vm "printf '%s\n' $wait > $STATE/$LOCK_WAIT_FILE && chmod 0600 $STATE/$LOCK_WAIT_FILE \
            && systemctl reset-failed fleet-agent && systemctl restart fleet-agent"
        wait_until "a heartbeat from $OLD after the restart" 90 heartbeat_from "$OLD"
    fi
    vm 'bash /tmp/vm-test-packages.sh publish fvt-slow_1.1_all.deb'
    vm "systemd-run --quiet --unit=fvt-locker python3 -c 'import fcntl, os, time
fd = os.open(\"/var/lib/dpkg/lock-frontend\", os.O_RDWR | os.O_CREAT, 0o640)
fcntl.lockf(fd, fcntl.LOCK_EX)
time.sleep(1800)'"
    sleep 2
    started=$SECONDS
    run_task "$1" 3600
    expect_task failed lock_timeout $((wait + 180))
    took=$((SECONDS - started))
    # The agent read no later start's file: the next scenario restarts it with the default again.
    vm "rm -f $STATE/$LOCK_WAIT_FILE"
    vm 'systemctl stop fvt-locker'
    ((took >= wait)) || fail "the task failed after ${took}s, before its ${wait}s wait for the lock ended"
    echo "lock_timeout after ${took}s, waiting ${wait}s for the lock"
    [ "$(version_of fvt-slow)" = 1.0 ] || fail "fvt-slow was upgraded although the lock was held"
    output_has "another program holds /var/lib/dpkg/lock-frontend; waiting up to $wait seconds for it"
    output_has "held /var/lib/dpkg/lock-frontend for $wait seconds"
    output_has 'the package manager is busy'
    no_task_units || fail "a task unit is left"
    task_result | jq -e '.output | test("\\$ /usr/bin/apt-get") | not' > /dev/null || fail "apt-get ran although the lock was held"
}

agent_restart_mid_upgrade() {
    vm 'bash /tmp/vm-test-packages.sh publish fvt-slow_1.1_all.deb'
    run_task "$1" 3600
    wait_until "the upgrade's unit to run" 180 vm_ok "systemctl is-active --quiet fleet-agent-task-$task_id-2.service"
    sleep 3
    vm 'systemctl restart fleet-agent'
    vm_ok "systemctl is-active --quiet fleet-agent-task-$task_id-2.service" || fail "the upgrade stopped with the agent"
    expect_task succeeded "" 300
    [ "$(version_of fvt-slow)" = 1.1 ] || fail "fvt-slow is $(version_of fvt-slow), expected 1.1"
    output_has 'the upgrade finished while the agent was restarting'
    no_task_units || fail "a task unit is left"
}

forced_timeout() {
    vm 'bash /tmp/vm-test-packages.sh publish fvt-hang_1.1_all.deb'
    run_task "$1" 60
    expect_task timed_out "" 300
    output_has 'dpkg --configure -a'
    output_has 'ran past its deadline of 60 seconds'
    vm_ok '! pgrep -f "^sleep 900"' || fail "the hanging maintainer script outlived the task: $(vm 'pgrep -af "sleep 900"')"
    no_task_units || fail "a task unit is left"
    local status
    status=$(vm "dpkg-query -W -f '\${db:Status-Abbrev}' fvt-hang")
    [ "$status" != "ii " ] || fail "fvt-hang is fully installed: the upgrade was not stopped"
    echo "stopped at the deadline; fvt-hang left as '$status', as the repair guidance says"
    agent_limits "an upgrade stopped at its deadline"
}

# restart_service's refusals on the VM (UB-TASKS, #452): every SSH service this system ships by the always-refused
# list, an instance standing for its template; every SSH socket (how Ubuntu starts SSH) by the name check; and two
# aliases of SSH units under other names, which the VM's own allowlist names (updates_setup), so only the unit they
# resolve to refuses them. Nothing is restarted: sshd keeps its PID, and no SSH unit is started again.
ssh_state() { vm 'systemctl show -p Id,MainPID,InvocationID ssh.service ssh.socket'; }
restart_refusals() {
    local state unit units want n=0 checked=''
    state=$(ssh_state)
    units=$(vm "systemctl list-unit-files --no-legend --plain 'ssh*' | awk '{print \$1}'")
    echo "the VM's SSH units: $(vm "systemctl list-unit-files --no-legend --plain 'ssh*' | awk '{print \$1\" \"\$2}' | tr '\n' ';'")"
    for unit in ssh.service sshd@.service sshd-unix-local@.service sshd-keygen.service ssh.socket; do
        grep -qxF "$unit" <<< "$units" || fail "this system has no $unit: check what DEC-15 must protect here"
    done
    # shellcheck disable=SC2016 # expanded in the guest
    vm 'ln -s "$(systemctl show -p FragmentPath --value ssh.service)" /etc/systemd/system/fvt-ssh-alias.service
        ln -s "$(systemctl show -p FragmentPath --value sshd@1.service)" /etc/systemd/system/fvt-sshd-alias@.service
        systemctl daemon-reload'
    [ "$(vm 'systemctl show -p Id --value fvt-ssh-alias.service')" = ssh.service ] || fail "fvt-ssh-alias.service is not an alias of ssh.service"
    [ "$(vm 'systemctl show -p Id --value fvt-sshd-alias@1.service')" = sshd@1.service ] || fail "fvt-sshd-alias@1.service is not an alias of sshd@1.service"
    for unit in $units fvt-ssh-alias.service fvt-sshd-alias@1.service; do
        case $unit in
            *.service) want=protected_service ;;
            *.socket) want=invalid_params ;;
            *) continue ;;
        esac
        unit=${unit/@./@1.}
        n=$((n + 1))
        echo "restart_service $unit:"
        run_task "$(($1 * 100 + n))" 300 restart_service "{\"service\": \"$unit\"}"
        expect_task refused "$want"
        checked+="$unit: $want; "
    done
    [ "$(ssh_state)" = "$state" ] || fail "an SSH unit was restarted: $(ssh_state | tr '\n' ' '), before: $(tr '\n' ' ' <<< "$state")"
    no_task_units || fail "a task unit is left"
    vm 'rm /etc/systemd/system/fvt-ssh-alias.service /etc/systemd/system/fvt-sshd-alias@.service && systemctl daemon-reload'
    printf '%s' "${checked}SSH was not restarted" > "$tmp/last-result"
}

# The fleet profile (UB-TASKS, ADR 0036 decision 16): with /etc/os-release saying a release outside the profile,
# as after an in-place upgrade, the tasks that change the VM are refused with not_in_fleet_profile and nothing
# runs. os-release is put back afterwards, whatever happened.
os_release_restore() { vm 'if [ -e /root/vm-test-os-release ]; then rm -f /etc/os-release && mv /root/vm-test-os-release /etc/os-release; fi' || true; }
outside_profile() {
    local fake pid
    case $distro in
        ubuntu-26.04) fake='PRETTY_NAME="Ubuntu 26.10"\nNAME="Ubuntu"\nVERSION_ID="26.10"\nID=ubuntu\nID_LIKE=debian\n' ;;
        *) fake='PRETTY_NAME="Debian GNU/Linux 14 (forky)"\nNAME="Debian GNU/Linux"\nVERSION_ID="14"\nID=debian\n' ;;
    esac
    trap os_release_restore EXIT
    # An upgrade would have something to do here, whatever 372 and 373 left (review of #436): fvt-slow 1.2 is
    # installed nowhere yet, and fvt-hang, which 373 leaves half configured on purpose, is removed so apt would not
    # stop at "dpkg was interrupted". The simulation proves the upgrade is pending before the refusal.
    vm 'dpkg --remove --force-remove-reinstreq fvt-hang > /dev/null 2>&1 || true'
    vm 'bash /tmp/vm-test-packages.sh publish fvt-slow_1.2_all.deb && apt-get -q update > /dev/null'
    vm_ok "apt-get -q -s upgrade | grep -q '^Inst fvt-slow '" || fail "no fvt-slow upgrade is pending, so a refusal would prove nothing: $(vm 'apt-get -q -s upgrade 2>&1 | tail -n 5')"
    vm "mv /etc/os-release /root/vm-test-os-release && printf '$fake' > /etc/os-release"
    pid=$(main_pid fvt-loadlib)
    local slow_version
    slow_version=$(version_of fvt-slow)
    run_task "$(($1 * 10 + 1))" 3600
    expect_task refused not_in_fleet_profile
    case $distro in
        ubuntu-26.04) output_has 'this VM runs Ubuntu 26.10 (os-release ID "ubuntu", VERSION_ID "26.10"), architecture x86_64, outside the fleet profile' ;;
        *) output_has 'this VM runs Debian GNU/Linux 14 (forky) (os-release ID "debian", VERSION_ID "14"), architecture x86_64, outside the fleet profile' ;;
    esac
    echo "the refusal's output: $(task_result | jq -r .output)"
    # Nothing started: no start time, and no program line in the output.
    task_result | jq -e '.started_at == null' > /dev/null || fail "the refused update has a start time: $(task_result | jq -c .started_at)"
    task_result | jq -e '.output | test("\\$ /usr/bin/apt-get") | not' > /dev/null || fail "apt-get ran although the update was refused"
    run_task "$(($1 * 10 + 2))" 300 restart_service '{"service": "fvt-loadlib.service"}'
    expect_task refused not_in_fleet_profile
    [ "$(version_of fvt-slow)" = "$slow_version" ] || fail "fvt-slow changed from $slow_version to $(version_of fvt-slow): the update ran"
    [ "$slow_version" != 1.2 ] || fail "fvt-slow was already 1.2"
    [ "$(main_pid fvt-loadlib)" = "$pid" ] || fail "fvt-loadlib.service was restarted"
    no_task_units || fail "a task unit is left"
    # refresh_reports, which only reads, is not refused for the profile; that is a unit test's (executor/tests.rs),
    # since the stub does not answer configuration reports, which the task waits for.
    os_release_restore
    trap - EXIT
    # Back in the profile, the same restart runs.
    run_task "$(($1 * 10 + 4))" 300 restart_service '{"service": "fvt-loadlib.service"}'
    expect_task succeeded
    [ "$(main_pid fvt-loadlib)" != "$pid" ] || fail "fvt-loadlib.service was not restarted once back in the profile"
    printf '%s' "both refused with not_in_fleet_profile, nothing run; in the profile again, the restart ran" > "$tmp/last-result"
}

# Ubuntu's own archive (measured, recorded, not asserted): the task against the real archive the image came
# from, with needrestart in its stock mode. Records what UB-SPIKE's VM half (#379) asks where a cloud image can
# answer: phasing as Ubuntu's archive does it, /run/reboot-required after real upgrades, needrestart's stock
# files. Fails only if the VM rebooted or a task unit was left.
ubuntu_archive_measured() {
    local boot
    boot=$(boot_id)
    # Scenario 373 leaves fvt-hang half configured on purpose; it is removed (its postinst would hang again), so
    # apt does not stop at "dpkg was interrupted".
    vm 'dpkg --remove --force-remove-reinstreq fvt-hang > /dev/null 2>&1 || true'
    # shellcheck disable=SC2016 # expanded in the guest
    vm 'rm -f /etc/apt/sources.list.d/fvt.list /etc/apt/sources.list.d/fvt-security.list /run/reboot-required /run/reboot-required.pkgs
        for f in /root/vm-test-sources/*; do
            case $f in */sources.list) cp "$f" /etc/apt/sources.list ;; *) cp "$f" /etc/apt/sources.list.d/ ;; esac
        done'
    echo "--- needrestart's stock files"
    vm 'dpkg-query -W needrestart; ls -l /etc/needrestart/conf.d/ 2>&1; cat /etc/apt/apt.conf.d/99needrestart; grep -nE "nrconf\{(restart|ui|kernelhints|ucodehints)\}" /etc/needrestart/needrestart.conf' 2>&1 || true
    echo "--- what is pending, by the simulation"
    local simulated never phased_now per_machine
    simulated=$(vm 'DEBIAN_FRONTEND=noninteractive apt-get -q update > /dev/null; apt-get -q -s upgrade' 2>&1 || true)
    never=$(vm 'apt-get -q -s -o APT::Get::Never-Include-Phased-Updates=true upgrade' 2>&1 || true)
    printf '%s\n' "$simulated" | grep -E "^(Inst|Not upgrading|The following|  )" | head -n 80 || true
    phased_of() { awk '/^(The following upgrades have been deferred due to phasing:|Not upgrading yet due to phasing:)$/ {on = 1; next} on && /^ / {for (i = 1; i <= NF; i++) print $i; next} {on = 0}' | sort -u | jq -R . | jq -sc .; }
    # What the task must report is what apt defers under the task's own Never-Include, just before it (review of
    # #436); the per-machine set a root shell defers can be smaller, and is recorded beside it as a measurement.
    phased_now=$(printf '%s\n' "$never" | phased_of)
    per_machine=$(printf '%s\n' "$simulated" | phased_of)
    echo "--- phased under Never-Include, by the simulation: $phased_now; per machine, in a root shell: $per_machine"
    run_task "$1" 3600
    wait_until "the result of the task against Ubuntu's archive" 1500 task_done
    set_plan '{}'
    echo "--- the result: $(task_result | jq -c '{outcome, reason, details}')"
    if [ "$(task_result | jq -r .outcome)" != succeeded ]; then
        echo "--- the end of the task's output"
        task_result | jq -r .output | tail -n 40
    fi
    echo "--- apt's phasing lines in the task's output"
    task_result | jq -r .output | grep -iA4 'phas' | head -n 30 || echo "(none: nothing in the archive is being phased to this VM)"
    echo "--- /run/reboot-required after the upgrade"
    vm 'ls -l /run/reboot-required* 2>&1; cat /run/reboot-required.pkgs 2>/dev/null' 2>&1 || true
    echo "--- kernel, libc6, dbus and systemd: before and after"
    task_result | jq -r .output | grep -E '^(Unpacking|Setting up) (linux-image|linux-modules|libc6|dbus|systemd)[^ ]* ' | head -n 20 || true
    echo "--- running kernel: $(vm 'uname -r'); installed: $(vm "dpkg-query -W -f '\${Package} ' 'linux-image-[0-9]*'")"
    [ "$(boot_id)" = "$boot" ] || fail "the VM rebooted"
    no_task_units || fail "a task unit is left: $(vm "systemctl list-units --all --plain --no-legend 'fleet-agent-task-*'")"
    # Real phasing, read by the agent from real apt output: asserted whenever the archive phases something here.
    if [ "$phased_now" != '[]' ] && [ "$(task_result | jq -r .outcome)" = succeeded ]; then
        task_result | jq -e --argjson want "$phased_now" '.details.packages_phased == $want and (.details.packages_held_back as $h | $want | all(. as $p | $h | index($p)))' > /dev/null \
            || fail "apt deferred $phased_now for phasing, but the task reported phased $(task_result | jq -c .details.packages_phased), held back $(task_result | jq -c .details.packages_held_back)"
        echo "the task reported the phased packages apt deferred: $phased_now"
    fi
    printf '%s' "measured: $(task_result | jq -r '.outcome + (if .reason then " (" + .reason + ")" else "" end)'); upgraded $(task_result | jq -r '.details.packages_upgraded // "unknown"'), phased $(task_result | jq -c '.details.packages_phased // "unknown"'), reboot flag $(vm 'test -e /run/reboot-required && echo written || echo absent') ($(vm 'cat /run/reboot-required.pkgs 2>/dev/null | tr "\n" " "' || true)); no reboot" > "$tmp/last-result"
}

# What the maintainer scripts installed here do about the reboot flag, and which of them first ask whether they run in a
# chroot (#487).
reboot_flag_scripts() {
    # shellcheck disable=SC2016 # expanded in the guest
    vm 'cd /var/lib/dpkg/info && for f in *.preinst *.postinst *.triggers; do
            grep -qE "reboot-required|notify-reboot" "$f" || continue
            if grep -qE "ischroot|systemd-detect-virt|is_chroot" "$f"; then echo "  $f: writes the flag, and asks whether it is in a chroot"; else echo "  $f: writes the flag"; fi
        done; ls -l /etc/kernel/postinst.d/ 2> /dev/null | grep -i notif || true; ls -l /usr/share/update-notifier/notify-reboot-required 2>&1' || true
}

# libc_reboot_is WHEN ANSWER: a first report of an agent started now says that libc6 needs a reboot (true), or nothing (null).
libc_reboot_is() {
    local seen
    fresh_reports
    wait_until "an inventory report ($1)" 60 inventory_since_now
    seen=$(jq -c '[.reboot_required, .reboot_required_packages]' "$stub/inventory.json")
    echo "$1: $seen; $(vm "echo \"now \$(date +%s), \$(grep btime /proc/stat), /run made \$(stat -c %W /run), library changed \$(stat -c %Z /usr/lib/x86_64-linux-gnu/libc.so.6), package unpacked \$(stat -c %Y /var/lib/dpkg/info/libc6:amd64.list), kernel \$(stat -c %Z /boot/vmlinuz-\$(uname -r))\"; cat $STATE/libc-at-boot.json")"
    case $2 in
        true) [ "$seen" = '[true,["libc6"]]' ] ;;
        null) [ "$seen" = '[null,null]' ] ;;
    esac || fail "$1: the inventory says $seen, expected $2"
}

# Part of 379 (#502): libc6 is unpacked from a root shell after the boot and before the agent runs in it. The agent says
# that a reboot is required, also when it has no record of an earlier boot, as one just installed. With the clock set since
# the boot its times mean nothing, and it says nothing. After a reboot nothing is left of it.
libc_upgraded_before_the_agent_ran() {
    vm 'systemctl disable --quiet fleet-agent'
    reboot_vm soft
    ! vm_ok 'systemctl is-active --quiet fleet-agent' || fail "the agent runs after a boot with its unit disabled"
    # NTP would undo the clock set below.
    vm 'systemctl stop apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service systemd-timesyncd chrony 2> /dev/null || true'
    wait_until "the VM to be up for more than a minute" 120 vm_ok "awk '{ exit !(\$1 > 65) }' /proc/uptime"
    vm "NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive dpkg -i '/srv/fvt/debs/$1' > /dev/null"
    # Written here on Ubuntu, since this is no unit of the task's: the agent has to find the library itself.
    echo "/run/reboot-required after a root shell's upgrade: $(vm 'test -e /run/reboot-required && echo written || echo absent')"
    vm 'rm -f /run/reboot-required /run/reboot-required.pkgs; systemctl enable --quiet fleet-agent'
    libc_reboot_is "upgraded before the agent ran in this boot" true
    vm "rm $STATE/libc-at-boot.json"
    libc_reboot_is "the same, seen by an agent just installed" true
    # As after an update from 0.2.0, which recorded the library in this boot and did not ask (#502).
    vm "systemctl stop fleet-agent && python3 -c 'import json; p = \"$STATE/libc-at-boot.json\"; r = json.load(open(p)); json.dump({k: r[k] for k in (\"boot_id\", \"library\", \"earlier_unknown\")}, open(p, \"w\"))' && cat $STATE/libc-at-boot.json && echo"
    libc_reboot_is "the same, with the record that 0.2.0 made in this boot" true
    vm "rm $STATE/libc-at-boot.json; date -s '+10 minutes' > /dev/null"
    libc_reboot_is "the same, with the clock set since the boot" null
    vm "rm $STATE/libc-at-boot.json; date -s '-10 minutes' > /dev/null"
    libc_reboot_is "the same, with the clock put back" true
    reboot_vm soft
    libc_reboot_is "after the reboot" null
    vm "rm $STATE/libc-at-boot.json"
    libc_reboot_is "after the reboot, seen by an agent just installed" null
}

# libc6 alone upgraded by the task (#487): the installed libc6 again, with its own files and maintainer scripts and a higher
# version. Its script skips /run/reboot-required in the task's unit, whose mount namespace makes ischroot say yes, and
# every running program still uses the old library: the task and the inventory say that a reboot is required, until one.
libc_upgrade_needs_reboot() {
    local boot deb flag check
    # The command install-agent.md gives to find a VM whose libc6 was replaced in this boot, as it stands there.
    # shellcheck disable=SC2016 # the text of the command
    check=$(grep -F '[ "$(stat -c %Z ' "$here/../../docs/operations/install-agent.md") || fail "install-agent.md no longer has the libc6 check"
    documented_check() { vm "$check || true"; }
    # shellcheck disable=SC2016 # expanded in the guest
    vm 'dpkg --remove --force-remove-reinstreq fvt-hang > /dev/null 2>&1; dpkg --configure -a > /dev/null 2>&1
        mkdir -p /root/vm-test-sources-379 && find /etc/apt/sources.list.d -maxdepth 1 -type f -exec mv {} /root/vm-test-sources-379/ \;
        rm -f /etc/apt/sources.list; echo "deb [trusted=yes] file:/srv/fvt/repo ./" > /etc/apt/sources.list.d/fvt.list'
    # What needs the very same version (libc6-dev on Ubuntu's image) would make apt hold libc6 back.
    # shellcheck disable=SC2016 # expanded in the guest
    vm 'same=$(dpkg-query -W -f "\${binary:Package}\t\${db:Status-Abbrev}\t\${Pre-Depends}, \${Depends}\n" | grep -E "\bii " | grep -E "libc6(:[a-z0-9]+)? \(= " | cut -f 1)
        echo "packages that need this very libc6: ${same:-none}" | tr "\n" " "; echo
        [ -z "$same" ] || NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get -q -y remove $same > /dev/null' 2>&1
    deb=$(vm 'bash /tmp/vm-test-packages.sh repack libc6 +fvt1') || fail "libc6 was not packed again"
    vm "bash /tmp/vm-test-packages.sh publish '$deb'"
    # From a boot of its own, so nothing before it counts.
    reboot_vm soft
    vm 'systemctl stop apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service 2> /dev/null || true'
    put "$tmp/task-unit.sh" /tmp/vm-test-task-unit.sh
    echo "maintainer scripts and the reboot flag:"; reboot_flag_scripts
    echo "ischroot in a root shell: $(vm 'ischroot && echo yes || echo no'); in the task's unit: $(vm '. /tmp/vm-test-task-unit.sh; in_task_unit /usr/bin/ischroot && echo yes || echo no')"
    ! vm_ok 'test -e /run/reboot-required' || fail "/run/reboot-required exists right after a boot"
    fresh_reports
    wait_until "an inventory report before the upgrade" 60 inventory_since_now
    jq -e '.reboot_required == null' "$stub/inventory.json" > /dev/null || fail "the inventory asks for a reboot right after one"
    # shellcheck disable=SC2016 # expanded in the guest
    echo "stat, date and uptime here: $(vm 'for c in stat date uptime; do readlink -f "$(command -v $c)"; done' | tr '\n' ' ')"
    [ -z "$(documented_check)" ] || fail "the documented check says '$(documented_check)' before libc6 was upgraded"
    boot=$(boot_id)
    run_task "$1" 3600
    expect_task succeeded '' 600
    [[ "$(version_of libc6)" == *+fvt1 ]] || fail "libc6 was not upgraded: $(version_of libc6)"
    task_result | jq -e '.details.packages_upgraded == 1' > /dev/null || fail "not libc6 alone: $(task_result | jq -c .details)"
    flag=$(vm 'test -e /run/reboot-required && echo written || echo absent')
    echo "after the task: /run/reboot-required $flag; $(task_result | jq -c .details)"
    task_result | jq -r .output | grep -E 'reboot|no service|old code' || true
    [ "$(boot_id)" = "$boot" ] || fail "the VM rebooted"
    fresh_reports
    wait_until "an inventory report after the upgrade" 60 inventory_since_now
    echo "inventory: $(jq -c '{reboot_required, reboot_required_packages}' "$stub/inventory.json")"
    [ "$(documented_check)" = reboot ] || fail "the documented check says '$(documented_check)' after libc6 was upgraded, not 'reboot'"
    [ "$flag" = absent ] || fail "/run/reboot-required was written: this no longer tests what the agent finds itself"
    task_result | jq -e '.details.reboot_required == true' > /dev/null || fail "the task does not say that a reboot is required (flag file: $flag)"
    output_has 'libc6 was replaced since the VM started and running programs still use the old one'
    jq -e '.reboot_required == true and (.reboot_required_packages | index("libc6"))' "$stub/inventory.json" > /dev/null || fail "the inventory does not say that libc6 needs a reboot"
    reboot_vm soft
    fresh_reports
    wait_until "an inventory report after the reboot" 60 inventory_since_now
    jq -e '.reboot_required == null and .reboot_required_packages == null' "$stub/inventory.json" > /dev/null || fail "the inventory still asks for a reboot after one: $(jq -c '{reboot_required, reboot_required_packages}' "$stub/inventory.json")"
    [ -z "$(documented_check)" ] || fail "the documented check says '$(documented_check)' after the reboot"
    libc_upgraded_before_the_agent_ran "$deb"
    printf '%s' "libc6 upgraded alone, flag file $flag: reboot required in the task's result, the inventory and the documented check, gone after a reboot; upgraded before the agent ran: required too, but not with a clock set since the boot" > "$tmp/last-result"
}

# --- Memory and task limits (#182) -------------------------------------------------------------------

# agent_limits LABEL: the service's peaks so far (since its last start) and its limit events; fails if the
# agent reached MemoryMax or TasksMax (or a MemoryHigh, if a drop-in sets one). The peaks are kept for scenario 374.
agent_limits() {
    local seen event count
    # After a failed scenario the service may not run (recovery mode instead, say): say so plainly.
    [ -n "$(vm 'systemctl show fleet-agent -p ControlGroup --value')" ] \
        || fail "$1: fleet-agent.service is not running, so it has no control group to read"
    # shellcheck disable=SC2016 # expanded in the guest
    seen=$(vm 'cg=/sys/fs/cgroup$(systemctl show fleet-agent -p ControlGroup --value)
echo "memory.peak $(cat "$cg/memory.peak" 2> /dev/null || echo unknown)"
echo "pids.peak $(cat "$cg/pids.peak" 2> /dev/null || echo unknown)"
sed "s/^/memory.events./" "$cg/memory.events"
sed "s/^/pids.events./" "$cg/pids.events"')
    echo "limits, $1: $(printf '%s\n' "$seen" | tr '\n' ' ')"
    printf '%s: %s\n' "$1" "$(printf '%s\n' "$seen" | grep -E '^(memory|pids)\.peak ' | tr '\n' ' ' | sed 's/ $//')" \
        >> "$tmp/limits-peaks"
    for event in memory.events.high memory.events.max memory.events.oom_kill pids.events.max; do
        count=$(printf '%s\n' "$seen" | awk -v e="$event" '$1 == e { print $2 }')
        [ "${count:-0}" = 0 ] || fail "$1: the agent reached a limit ($event $count)"
    done
}

within_limits() {
    local want shown
    want=$(unit_limits "$here/../src/install/fleet-agent.service")
    for unit in fleet-agent fleet-agent-recovery; do
        shown=$(vm "systemctl show $unit -p MemoryHigh -p MemoryMax -p MemorySwapMax -p OOMPolicy -p TasksMax" \
            | sort | tr '\n' ' ' | sed 's/ $//')
        [ "$shown" = "$want" ] || fail "$unit has '$shown', the unit file says '$want'"
    done
    # No OOM kill of the agent in any scenario the journal still holds (this boot at least), except the one
    # scenario 375 causes on purpose: then only the journal after its cursor counts.
    local after=""
    [ ! -s "$tmp/oom-expected-cursor" ] || after="--after-cursor='$(cat "$tmp/oom-expected-cursor")'"
    if vm "journalctl -u fleet-agent $after --no-pager -o cat | grep -q oom-kill"; then
        fail "the agent was killed for memory: $(vm 'journalctl -u fleet-agent --no-pager -o short-iso | grep -B2 oom-kill | tail -n 6')"
    fi
    agent_limits "now"
    cat "$tmp/limits-peaks"
    printf '%s' "limits applied ($want); never reached; peaks: $(tr '\n' ';' < "$tmp/limits-peaks" | sed 's/;$//')" > "$tmp/last-result"
}


# --- Running and recording (vm-test-record.sh) -------------------------------------------------------

diagnostics() {
    echo "--- layout and state"
    vm "ls -l $LIB $LIB/versions $STATE; cat $STATE/update.json 2>/dev/null" 2>&1 || echo "(the VM does not answer)"
    echo "--- journals (this boot and the one before)"
    for b in -1 0; do
        vm "journalctl -b $b --no-pager -o short-iso -u fleet-agent -u fleet-agent-update -u fleet-agent-rollback -u fleet-agent-recovery | tail -n 80" 2>&1 || true
    done
    echo "--- task units"
    vm "systemctl list-units --all --plain --no-legend 'fleet-agent-task-*'; journalctl --no-pager -o cat -u 'fleet-agent-task-*' | tail -n 60" 2>&1 || true
    echo "--- what the stub saw (last 30)"
    tail -n 30 "$events"
}

record_header() {
    echo "## Agent update failure tests on a $os VM (P1-A12): $group"
    echo
    echo "Scenario group \`$group\` on \`$distro\` (scripts/vm-test.sh; each group has a VM of its own)."
    echo "$os under QEMU ($accel), image $(basename "$image"); agent $OLD updated to $NEW (and $LOOPING, a crash-looping release); installed with the install page's commands (curl and minisign, the signature checked with the release key, then \`fleet-agent install\`)."
    echo "The package report check (AC-2.3) compares the agent's startup package report with \`dpkg-query --show\` on the VM."
    echo "The package update scenarios (P3-AGENT-UPDATES) run the real apply_package_updates task against a local repository of test packages built in the guest."
    echo "The units scenario (#232) starts from units older than recovery mode and checks that the confirmed update writes the new version's."
    echo "The limits scenario (#182) checks the installed unit's memory and task limits are applied, and that no scenario in this VM brought the agent to them; it lists the peaks the scenarios measured."
    echo "The recovery mode scenario (#180, ADR 0030) makes a confirmed $FAULTY (the VM fault build) crash-loop and checks that recovery mode installs $FIXED."
    echo "The inventory scenario (UB-AGENT-INSTALL) compares the inventory report with hostnamectl, os-release, uname, /proc/meminfo and findmnt on the VM; the exposure scenario reads systemd-analyze security for the installed units (at most 1.9 for the service, and no more than that for recovery mode)."
    echo "The config report scenario (UB-AGENT-EVIDENCE) reboots the VM, connects to nothing until the agent's report is in, and checks it against the server's own fact manifest, with two local package repositories of which the manifest allows one."
    [ "$distro" != ubuntu-26.04 ] || echo "The AppArmor scenario (UB-AGENT-INSTALL) checks that the agent runs unconfined under Ubuntu's AppArmor defaults with no profile of its own and no denial, that the library scan reads the maps of a listener confined by a profile, and that a scan whose reads a profile denies reports that it failed and why, never a listener that loads nothing."
    echo "The memory-limit scenario (#251) makes a confirmed $FAULTY leak once, so the kernel kills it at MemoryMax, and checks that the restarted agent's heartbeat reports systemd's restart count and how it stopped."
    echo "Each update scenario ends by checking that exactly one working version runs (links, installed versions, the service's binary, one agent process, no supervisor or update record left, an acknowledged heartbeat), that the configuration and credential are unchanged, and that a state record holds exactly what it should: kept after a confirmed update, restored by a rollback."
}

# in_group GROUP...: whether this run's group is one of GROUP, or all.
in_group() { [ "$group" = all ] || [[ " $* " == *" $group "* ]]; }

if in_group install; then
    scenario 290 "First install refuses a tampered binary, another key, and an older release (#181)" install_refusals
    scenario 291 "The scripted install's apt-get update waits out a held apt lists lock (UB-AGENT-INSTALL)" tools_wait_for_lists_lock
    scenario 300 "Package report matches dpkg-query (AC-2.3)" package_report_matches_dpkg
    scenario 309 "What is in use: listening services, the reboot flag, the library scan (VT-APPLICABILITY)" in_use_reported
    scenario 310 "Inventory matches hostnamectl, os-release, uname, meminfo and findmnt (UB-AGENT-INSTALL)" inventory_matches_host
    scenario 311 "systemd-analyze security: service at most 1.9, recovery no higher (UB-AGENT-INSTALL)" sandbox_exposure
    scenario 313 "Config report before anyone has logged in: every fact, vendor packages from the allowed repository (UB-AGENT-EVIDENCE)" config_report_before_login
    if [ "$distro" = ubuntu-26.04 ]; then
        scenario 312 "Ubuntu's AppArmor defaults: agent unconfined, confined listener scanned, denied scan reported (UB-AGENT-INSTALL)" apparmor_defaults
    fi
fi
if in_group updates-a; then
    scenario 301 "Supervisor killed before the switch" kill_before_switch
    scenario 302 "Supervisor killed after the switch" kill_after_switch
    scenario 303 "Hard reset after the switch, before confirmation" reset_after_switch
    scenario 304 "Reboot after confirmation" reboot_after_confirmation
fi
if in_group updates-b; then
    scenario 305 "Reboot before the switch" reboot_before_switch
    scenario 306 "Crash-looping release across a reboot" crash_loop_and_reboot
    scenario 308 "Confirmed update refreshes the units (#232)" units_refreshed
fi
if in_group packages; then
    scenario 370 "Package updates applied, no reboot, library user kept and listed, phased held back (AC-3.4, AC-3.5, UB-TASKS)" packages_upgraded
    scenario 371 "Package manager lock held: lock_timeout" lock_contention
    scenario 372 "Agent restarted during the upgrade (L8)" agent_restart_mid_upgrade
    scenario 373 "Forced timeout ends the process tree" forced_timeout
    scenario 376 "restart_service refuses every SSH unit, by name, instance, alias and socket (DEC-15, UB-TASKS, #452)" restart_refusals
    scenario 377 "Outside the fleet profile: update and restart refused, nothing run (UB-TASKS)" outside_profile
    if [ "$distro" = ubuntu-26.04 ]; then
        scenario 378 "Ubuntu's archive: a real upgrade, measured and recorded (UB-TASKS, #379)" ubuntu_archive_measured
    fi
    scenario 379 "libc6 upgraded alone by the task: a reboot is required, until one (#487)" libc_upgrade_needs_reboot
fi
# In "all", after the package scenarios as before; in a group, last, for what ran in its VM.
[ "$group" != all ] || scenario 374 "The agent stays inside its memory and task limits (#182)" within_limits
if in_group recovery; then
    # Before 307, whose two updates leave 1.0.0 uninstalled; 374 skips the kill this one causes on purpose.
    scenario 375 "A kill at the memory limit is reported in the heartbeat (#251)" memory_kill_reported
    scenario 307 "Crash loop on a confirmed version: recovery mode (#180)" recovery_mode
fi
[ "$group" = all ] || scenario 374 "The agent stays inside its memory and task limits (#182)" within_limits

# shellcheck disable=SC2016 # expanded in the guest
os=$(vm '. /etc/os-release; echo "$PRETTY_NAME"' 2> /dev/null || echo "$os")
# The EXIT trap writes results.xml and results.md.
[ "$record_failed" = 0 ]
