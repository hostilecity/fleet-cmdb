#!/bin/bash
# UB-SPIKE (#379), in the guest: the VM checklist's items collect.sh leaves to be done by hand and that need no
# secret. Run as root by vm-capture.sh on a THROWAWAY Ubuntu 26.04 VM only: it upgrades the system, rewrites
# needrestart's and SSH's configuration and removes packages, and undoes little of it.
#
#   vm-steps.sh PHASE     before, upgrade, rebooted or pack, in that order (vm-capture.sh reboots between)
#
# Everything goes to /root/ubs/out. Pro is never attached and its private/ directory never opened.
set -u
umask 022
export LANG=C LC_ALL=C DEBIAN_FRONTEND=noninteractive PATH=/usr/sbin:/usr/bin:/sbin:/bin
B=/root/ubs
O=$B/out
LOCK=(-o DPkg::Lock::Timeout=600)
mkdir -p "$O/meta"

say() { echo "vm-steps: $*"; }
# cap FILE COMMAND...: stdout to FILE, stderr to FILE.err and a failure's exit status to FILE.rc.
cap() {
    local file=$1 rc=0
    shift
    mkdir -p "$(dirname "$file")"
    "$@" > "$file" 2> "$file.err" < /dev/null || rc=$?
    [ -s "$file.err" ] || rm -f "$file.err"
    [ "$rc" = 0 ] || echo "$rc" > "$file.rc"
}
keep() { [ ! -f "$1" ] || { mkdir -p "$2$(dirname "$1")" && cp "$1" "$2$1"; }; }
analyser() { python3 -I "$B/ubspike.py" "$@"; }

# facts DIR: what the agent's config fact readers run and stat, with their own arguments (agent/src/facts/), for
# every file and unit in the server's manifest (manifest-files and manifest-units, from server/config/fact_manifest.yml).
facts() {
    local dir=$1 path units
    mapfile -t units < "$B/manifest-units"
    cap "$dir/sshd-T" sshd -T
    cap "$dir/apt-config-dump" apt-config dump
    cap "$dir/systemctl-running" systemctl list-units --type=service --state=running --plain --no-legend --no-pager --full
    cap "$dir/systemctl-enabled" systemctl list-unit-files --type=service --state=enabled --plain --no-legend --no-pager --full
    for path in "${units[@]}" ssh.socket netfilter-persistent.service iptables.service apt-daily.timer apt-daily-upgrade.timer; do
        # One unit at a time, named: easier to trim than one long answer. `show` prints the same block either way.
        echo "# $path"
        systemctl show --no-pager --property=LoadState,ActiveState,UnitFileState -- "$path"
    done > "$dir/systemctl-show"
    while read -r path; do
        # %n is the path given; stat -L follows a symlink, as the agent's stat does.
        stat -L -c '%n %a %u %g' "$path" 2> /dev/null || echo "$path absent"
        [ ! -L "$path" ] || echo "# $path is a symlink to $(readlink "$path")"
    done < <(cat "$B/manifest-files"; printf '%s\n' /usr/bin/unattended-upgrade /usr/sbin/iptables /etc/ufw/ufw.conf) > "$dir/stat"
    for path in /etc/passwd /etc/group /etc/login.defs /etc/default/useradd /etc/pam.d/common-password \
        /etc/security/pwquality.conf /etc/ufw/ufw.conf; do keep "$path" "$dir/files"; done
    ls -la /etc/security/ > "$dir/etc-security.txt" 2>&1
}

# ssh_state DIR: how SSH is started, and whether `sshd -T` answers in that state.
ssh_state() {
    local dir=$1 unit
    mkdir -p "$dir"
    for unit in ssh.service ssh.socket sshd.service; do
        echo "# $unit is-enabled=$(systemctl is-enabled "$unit" 2>&1) is-active=$(systemctl is-active "$unit" 2>&1)"
        systemctl show --no-pager --property=LoadState,ActiveState,UnitFileState -- "$unit"
    done > "$dir/systemctl-show"
    stat -c '%n %a %U:%G' /run/sshd > "$dir/run-sshd" 2>&1
    cap "$dir/sshd-T" sshd -T
    # -G prints the same configuration without the checks -T makes first (the run directory, the host keys).
    cap "$dir/sshd-G" sshd -G
}

ssh_variants() {
    say "SSH by ssh.socket, idle, and by ssh.service"
    ssh_state "$O/ssh/socket"
    { systemctl cat ssh.socket ssh.service; dpkg-query -L openssh-server | grep -E 'tmpfiles|systemd'; } > "$O/ssh/units.txt" 2>&1
    # The socket alone, as on a host nobody has logged in to since boot. This session survives (KillMode=process).
    systemctl stop ssh.service
    ssh_state "$O/ssh/socket-idle"
    # The socket has to go first: both want port 22.
    systemctl disable --now ssh.socket > "$O/ssh/switch.log" 2>&1
    systemctl enable --now ssh.service >> "$O/ssh/switch.log" 2>&1
    ssh_state "$O/ssh/service"
    systemctl disable --now ssh.service >> "$O/ssh/switch.log" 2>&1
    systemctl enable --now ssh.socket >> "$O/ssh/switch.log" 2>&1
    ssh_state "$O/ssh/restored"
}

auto_updates_off() {
    say "unattended-upgrades switched off in its own file"
    local file=/etc/apt/apt.conf.d/20auto-upgrades
    keep "$file" "$O/auto-updates/stock"
    cp "$file" "$B/20auto-upgrades"
    sed -i 's/^\(APT::Periodic::Unattended-Upgrade \).*/\1"0";/' "$file"
    keep "$file" "$O/auto-updates/off"
    cap "$O/auto-updates/off/apt-config-dump" apt-config dump
    cp "$B/20auto-upgrades" "$file"
}

pro_detached() {
    say "the Pro client's public status, detached"
    mkdir -p "$O/pro"
    if [ -f /var/lib/ubuntu-advantage/status.json ]; then echo present; else echo absent; fi > "$O/pro/status-json-before-pro-status.txt"
    cap "$O/pro/status-command.txt" pro status
    if [ -f /var/lib/ubuntu-advantage/status.json ]; then
        analyser redact-json /var/lib/ubuntu-advantage/status.json "$O/pro/status.json"
        stat -c '%n %a %U:%G' /var/lib/ubuntu-advantage/status.json /var/lib/ubuntu-advantage/private > "$O/pro/modes.txt" 2>&1
    fi
}

pgdg() {
    # collect.sh stops at the first vendor whose repository works (Docker); this adds PGDG, in deb822 form.
    say "the PGDG repository"
    local list f
    install -d /etc/apt/keyrings
    curl --proto '=https' --max-filesize 1048576 -fsS -o /etc/apt/keyrings/pgdg.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc || return 0
    printf 'Types: deb\nURIs: https://apt.postgresql.org/pub/repos/apt\nSuites: resolute-pgdg\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/pgdg.asc\n' > /etc/apt/sources.list.d/pgdg.sources
    keep /etc/apt/sources.list.d/pgdg.sources "$O/pgdg"
    cap "$O/pgdg/update.txt" apt-get -q "${LOCK[@]}" update
    cap "$O/pgdg/policy.txt" apt-cache policy postgresql-18
    mkdir -p "$O/pgdg/lists"
    for list in /var/lib/apt/lists/apt.postgresql.org_*; do
        [ -f "$list" ] || continue
        f=$(basename "$list")
        case $f in
            *_Packages*) analyser trim-index "$list" "$O/pgdg/lists/${f%.lz4}" postgresql-18 ;;
        esac
    done
    rm -f /etc/apt/sources.list.d/pgdg.sources /etc/apt/keyrings/pgdg.asc
    apt-get -q "${LOCK[@]}" update > /dev/null 2>&1
}

# nr_case NAME: with the configuration as it is now, replaces a library a running service has loaded, runs apt so
# needrestart's hook runs, and records the files and whether the service was restarted.
LIB=/usr/lib/x86_64-linux-gnu/libubs-probe.so.1
nr_case() {
    local name=$1 dir before after
    dir=$O/needrestart/$name
    mkdir -p "$dir"
    keep /etc/needrestart/needrestart.conf "$dir"
    for f in /etc/needrestart/conf.d/*; do keep "$f" "$dir"; done
    keep /etc/apt/apt.conf.d/99needrestart "$dir"
    systemctl restart ubs-probe.service
    sleep 2
    before=$(systemctl show -p MainPID --value ubs-probe.service)
    cp "$LIB" "$LIB.new" && mv "$LIB.new" "$LIB"
    apt-get -q -y "${LOCK[@]}" install --reinstall hostname > "$dir/apt.log" 2>&1
    sleep 2
    after=$(systemctl show -p MainPID --value ubs-probe.service)
    # An outdated service that was not restarted is still listed; -r l only lists.
    if command -v needrestart > /dev/null; then needrestart -b -r l > "$dir/needrestart-b.txt" 2>&1 || true; fi
    if [ "$before" = "$after" ]; then echo "$name: left running on the old library"; else echo "$name: restarted by the hook"; fi | tee -a "$O/needrestart/observed.txt"
}
needrestart_modes() {
    say "needrestart, one configuration at a time"
    mkdir -p "$O/needrestart"
    cap "$O/needrestart/version.txt" dpkg-query -W needrestart
    cp "$(readlink -f /usr/lib/x86_64-linux-gnu/libz.so.1)" "$LIB"
    cat > /etc/systemd/system/ubs-probe.service << EOU
[Service]
ExecStart=/usr/bin/python3 -c "import ctypes, time; ctypes.CDLL('$LIB'); time.sleep(10**6)"
EOU
    systemctl daemon-reload
    local conf=/etc/needrestart/needrestart.conf hook=/etc/apt/apt.conf.d/99needrestart
    cp "$conf" "$B/needrestart.conf"
    cp "$hook" "$B/99needrestart"
    set_main() { sed "s/^#\\\$nrconf{restart} = 'i';/\$nrconf{restart} = '$1';/" "$B/needrestart.conf" > "$conf"; }
    drop_in() { echo "\$nrconf{restart} = '$1';" > /etc/needrestart/conf.d/50-restart.conf; }
    nr_case stock
    drop_in l; nr_case dropin-l
    set_main a; nr_case main-a-dropin-l
    rm /etc/needrestart/conf.d/50-restart.conf; nr_case main-a
    set_main i; nr_case main-i
    cp "$B/needrestart.conf" "$conf"
    sed -i 's/apt-pinvoke -m u/apt-pinvoke/' "$hook"; nr_case hook-without-m-u
    cp "$B/99needrestart" "$hook"
    nr_case stock-again
}

# kernel DIR: the running kernel and which packages carry its files and modules.
kernel() {
    local dir=$1 rel
    rel=$(uname -r)
    mkdir -p "$dir"
    echo "$rel" > "$dir/uname-r"
    dpkg-query --show --showformat='${db:Status-Status}\t${Package}\t${Architecture}\t${Version}\t${source:Package}\n' > "$dir/dpkg-query.tsv"
    awk -F '\t' '$5 ~ /^linux(-signed|-meta)?$/' "$dir/dpkg-query.tsv" > "$dir/kernel-packages.tsv"
    {
        # dpkg knows them by their merged path, /usr/lib/modules.
        echo "packages owning the .ko files under /usr/lib/modules/$rel (files):"
        find "/usr/lib/modules/$rel/" -name '*.ko*' -type f -print0 | xargs -0 -r dpkg-query -S 2>&1 | sed 's/: .*//' | sort | uniq -c
        echo "packages owning the loaded modules (modules):"
        lsmod | awk 'NR > 1 {print $1}' | while read -r m; do modinfo -n "$m" 2> /dev/null; done | sed -n 's|^/lib/|/usr/lib/|p; /^\/usr\//p' | xargs -r dpkg-query -S 2>&1 | sed 's/: .*//' | sort | uniq -c
        echo "owners of anything else named after the release:"
        dpkg-query -S "*$rel*" 2> /dev/null | sed 's/: .*//' | sort | uniq -c
    } > "$dir/owners.txt" 2>&1
    if command -v needrestart > /dev/null; then needrestart -b -k -r l > "$dir/needrestart-b-k.txt" 2>&1 || true; fi
}

# flag DIR: the reboot flag as it is.
flag() {
    mkdir -p "$1"
    {
        if [ -e /run/reboot-required ]; then echo present; stat -c '%n %a %U:%G' /run/reboot-required*; echo "content: $(cat /run/reboot-required)"; else echo absent; fi
        [ ! -e /run/reboot-required.pkgs ] || { echo "pkgs:"; cat /run/reboot-required.pkgs; }
    } > "$1/reboot-required.txt"
    say "reboot flag ($(basename "$1")): $(tr '\n' ' ' < "$1/reboot-required.txt")"
}

phase_before() {
    # The timers' stock state first, then stopped for this boot so nothing upgrades behind the capture.
    facts "$O/facts/stock"
    systemctl stop apt-daily.timer apt-daily-upgrade.timer
    while systemctl is-active --quiet apt-daily.service apt-daily-upgrade.service; do sleep 2; done
    apt-get -q "${LOCK[@]}" update > /dev/null
    flag "$O/reboot/first-boot"
    kernel "$O/kernel/first-boot"
    say "collect.sh --with-test-packages (the feeds are not fetched: empty archives stand in for them)"
    mkdir -p "$B/empty" && tar -C "$B/empty" -cJf "$B/empty.tar.xz" .
    sh "$B/collect.sh" --with-test-packages --outdir "$B" --osv-file "$B/empty.tar.xz" --vex-file "$B/empty.tar.xz" || { say "collect.sh failed"; exit 1; }
    mkdir -p "$O/collect"
    tar -C "$O/collect" --strip-components=1 -xzf "$B"/ub-spike-*.tar.gz
    rm -rf "$O/collect/feeds"
    ssh_variants
    auto_updates_off
    pro_detached
    pgdg
    needrestart_modes
    return 0
}

phase_upgrade() {
    systemctl stop apt-daily.timer apt-daily-upgrade.timer
    say "apt-get upgrade (installs no new package, so no kernel)"
    cap "$O/upgrade/upgrade.txt" apt-get -q -y "${LOCK[@]}" -o Dpkg::Options::=--force-confold upgrade
    flag "$O/reboot/after-upgrade"
    # Removed, so what the kernel adds is told apart from what libc and dbus added.
    rm -f /run/reboot-required /run/reboot-required.pkgs
    say "apt-get full-upgrade (with the new kernel)"
    cap "$O/upgrade/full-upgrade.txt" apt-get -q -y "${LOCK[@]}" -o Dpkg::Options::=--force-confold full-upgrade
    flag "$O/reboot/after-kernel"
    {
        echo "hooks and maintainer scripts naming reboot-required:"
        grep -l reboot-required /etc/kernel/postinst.d/* /etc/kernel/postrm.d/* /var/lib/dpkg/info/*.postinst /usr/share/update-notifier/* 2> /dev/null
        echo "owners of the kernel hooks:"
        dpkg-query -S /etc/kernel/postinst.d/* 2>&1
        echo "the lines that decide it:"
        grep -B12 -A4 reboot-required /etc/kernel/postinst.d/* /var/lib/dpkg/info/{libc6:amd64,dbus,linux-base,linux-image-*}.postinst 2> /dev/null | sed 's|^/var/lib/dpkg/info/||'
        echo "libc6's chroot check:"
        grep -n -A3 -i 'chroot' /var/lib/dpkg/info/libc6:amd64.postinst
        echo "update-notifier's hook:"
        cat /usr/share/update-notifier/notify-reboot-required
        echo "is this a chroot, by ischroot (0 yes, 1 no, 2 cannot tell)? The update task's unit has a mount namespace:"
        local rc
        for unit in --property=Type=exec --property=PrivateTmp=yes --property=ProtectKernelLogs=yes; do
            rc=0
            systemd-run --quiet --wait --collect "$unit" -- ischroot || rc=$?
            echo "  transient unit, $unit: $rc"
        done
        rc=0; ischroot || rc=$?
        echo "  root shell: $rc"
    } > "$O/reboot/writers.txt"
    kernel "$O/kernel/before-reboot"
    return 0
}

# libc_flag NAME COMMAND...: reinstalls libc6 (its maintainer script runs as in an upgrade) and records the flag.
libc_flag() {
    local name=$1
    shift
    rm -f /run/reboot-required /run/reboot-required.pkgs
    NEEDRESTART_SUSPEND=1 "$@" apt-get -q -y "${LOCK[@]}" install --reinstall libc6 > "$O/reboot/$name.log" 2>&1
    flag "$O/reboot/$name"
    rm -f /run/reboot-required /run/reboot-required.pkgs
}

phase_rebooted() {
    flag "$O/reboot/after-reboot"
    libc_flag libc6-root-shell env
    # As the agent's update task runs apt: in a unit with a mount namespace of its own.
    libc_flag libc6-private-tmp-unit systemd-run --quiet --wait --pipe --collect --property=PrivateTmp=yes --setenv=DEBIAN_FRONTEND=noninteractive --setenv=NEEDRESTART_SUSPEND=1 --
    kernel "$O/kernel/after-reboot"
    facts "$O/facts/upgraded"
    say "needrestart absent"
    apt-get -q -y "${LOCK[@]}" purge needrestart > "$O/needrestart/purge.txt" 2>&1
    { dpkg-query -W -f '${Package} ${db:Status-Status}\n' needrestart; ls -d /etc/needrestart /etc/apt/apt.conf.d/99needrestart; } > "$O/needrestart/absent.txt" 2>&1
    return 0
}

phase_pack() {
    say "sanitising, then the leak check over every file"
    rm -f "$O/collect/meta/leak-check.txt"
    analyser sanitise "$O"
    analyser check "$O" || { cat "$O/meta/leak-check.txt"; exit 1; }
    cat "$O/meta/leak-check.txt" "$O/meta/sanitise-report.txt"
    # The archive's own indexes are measured already (ub-spike-results.md) and large.
    rm -f "$O"/collect/*/kernel-archive.tsv
    (cd "$O" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$B/SHA256SUMS"
    mv "$B/SHA256SUMS" "$O/SHA256SUMS"
    tar -C "$O" --sort=name --owner=0 --group=0 --mtime=@0 -cJf /tmp/ubs-out.tar.xz .
    chmod 644 /tmp/ubs-out.tar.xz
}

case ${1:-} in
    before | upgrade | rebooted | pack) "phase_$1" ;;
    *) echo "usage: vm-steps.sh before|upgrade|rebooted|pack" >&2; exit 2 ;;
esac
