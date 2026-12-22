#!/bin/bash
# UB-SPIKE (#379): runs collect.sh and the by-hand steps (vm-steps.sh) on a throwaway VM booted from Ubuntu's
# server cloud image, and prints the sanitised result to standard output. Run by
# .github/workflows/ub-spike-capture.yml on a GitHub-hosted runner, never a self-hosted one:
#
#   script/ub-spike/vm-capture.sh IMAGE OUT     (IMAGE already checked by the workflow; no sudo)
#
# The VM is made as agent/scripts/vm-test.sh makes its own: QEMU, KVM when usable, a cloud-init seed with an SSH
# key generated here. OUT receives ub-spike-vm.tar.xz and the serial console. The tarball is also printed as
# base64 between two marker lines with its SHA-256, for a reader who can see the job log but not its artifacts:
#
#   sed -n 's/^.*UBS64 //p' job.log | base64 -d > ub-spike-vm.tar.xz
set -euo pipefail

image=$(readlink -f "$1")
mkdir -p "$2"
out=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
manifest=$here/../../server/config/fact_manifest.yml
port=2222
tmp=$(mktemp -d)
cleanup() {
    [ ! -s "$tmp/qemu.pid" ] || kill "$(cat "$tmp/qemu.pid")" 2> /dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT

if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then accel=kvm cpu=host; else accel=tcg cpu=max; fi
echo "accelerator: $accel"
ssh-keygen -q -t ed25519 -N '' -C "ub-spike throwaway" -f "$tmp/id"
ssh_opts=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes
    -o ConnectTimeout=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=20 -i "$tmp/id")
vm() { ssh "${ssh_opts[@]}" -p "$port" tester@127.0.0.1 "sudo $1"; }

cat > "$tmp/user-data" << EOD
#cloud-config
hostname: vm-01
fqdn: vm-01.example.lan
ssh_pwauth: false
users:
  - name: tester
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $(cat "$tmp/id.pub")
EOD
printf 'instance-id: ub-spike-01\nlocal-hostname: vm-01\n' > "$tmp/meta-data"
genisoimage -quiet -output "$tmp/seed.iso" -volid cidata -joliet -rock "$tmp/user-data" "$tmp/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$tmp/disk.qcow2" 16G
qemu-system-x86_64 -name vm-01 -machine "q35,accel=$accel" -cpu "$cpu" -m 4096 -smp 2 \
    -drive "file=$tmp/disk.qcow2,if=virtio,format=qcow2" \
    -drive "file=$tmp/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=net0 \
    -display none -serial "file:$out/console.log" -daemonize -pidfile "$tmp/qemu.pid"

# wait_boot PREVIOUS_BOOT_ID: until the VM answers from another boot.
# Each try is short: a connection opened while the VM goes down can hang until its keepalives run out.
boot_id() { timeout 15 ssh "${ssh_opts[@]}" -p "$port" tester@127.0.0.1 'cat /proc/sys/kernel/random/boot_id' 2> /dev/null || true; }
wait_boot() {
    local end=$((SECONDS + 600)) now
    while :; do
        now=$(boot_id)
        [ -z "$now" ] || [ "$now" = "$1" ] || break
        ((SECONDS < end)) || { echo "the VM did not come up" >&2; tail -n 40 "$out/console.log" >&2; exit 1; }
        sleep 3
    done
}
wait_boot ''
vm 'cloud-init status --wait' > /dev/null || true

# The analyser is the Python heredoc in collect.sh (test_collect.py takes it out the same way).
sed -n "/<<'PYEOF'\$/,/^PYEOF\$/p" "$here/collect.sh" | sed '1d;$d' > "$tmp/ubspike.py"
sed -n 's/^  - path: //p' "$manifest" > "$tmp/manifest-files"
sed -n 's/^  - unit: //p' "$manifest" > "$tmp/manifest-units"
for taken in ubspike.py manifest-files manifest-units; do
    [ -s "$tmp/$taken" ] || { echo "$taken is empty: collect.sh or the manifest changed its layout" >&2; exit 1; }
done
scp -q "${ssh_opts[@]}" -P "$port" "$here/collect.sh" "$here/vm-steps.sh" "$tmp/ubspike.py" "$tmp/manifest-files" "$tmp/manifest-units" tester@127.0.0.1:
vm 'install -d -m 700 /root/ubs'
vm 'mv collect.sh vm-steps.sh ubspike.py manifest-files manifest-units /root/ubs/'

vm 'bash /root/ubs/vm-steps.sh before'
vm 'bash /root/ubs/vm-steps.sh upgrade'
before=$(boot_id)
# The connection can hang when the VM goes away under it.
timeout 20 ssh "${ssh_opts[@]}" -p "$port" tester@127.0.0.1 'sudo systemctl reboot' > /dev/null 2>&1 || true
wait_boot "$before"
vm 'bash /root/ubs/vm-steps.sh rebooted'
vm 'bash /root/ubs/vm-steps.sh pack'
scp -q "${ssh_opts[@]}" -P "$port" tester@127.0.0.1:/tmp/ubs-out.tar.xz "$out/ub-spike-vm.tar.xz"

echo "ub-spike-vm.tar.xz: $(stat -c %s "$out/ub-spike-vm.tar.xz") bytes, sha256 $(sha256sum "$out/ub-spike-vm.tar.xz" | cut -d' ' -f1)"
base64 -w 3000 "$out/ub-spike-vm.tar.xz" | sed 's/^/UBS64 /'
