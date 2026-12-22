#!/bin/sh
# UB-SPIKE (#379): gather the measurements and fixtures of docs/backlog/specs/ub-spike.md
# (UB-S01, UB-S02, UB-S03) on a stock Ubuntu 26.04 LTS server VM. See script/ub-spike/README.md.
#
# What it does:
#   * downloads Canonical's osv-all.tar.xz and vex-all.tar.xz from security-metadata.canonical.com
#     (the only network access of a default run) and measures them by streaming, without unpacking
#     them to disk;
#   * reads the VM's own state (packages, kernel, os-release, Pro, Livepatch, snaps, apt sources,
#     needrestart, the existing config facts' sources) without changing it;
#   * with --with-test-packages only (off by default), adds a vendor apt repository, a phased
#     package, a test snap and ufw rules, captures them, and removes them again;
#   * replaces hostnames, addresses, user names, the machine-id and SSH host keys in what it
#     captured, then writes ub-spike-<date>.tar.gz with summary.md at its top.
#
# It never attaches Ubuntu Pro, never opens /var/lib/ubuntu-advantage/private/, never copies
# /etc/shadow, a private key or /etc/machine-id, and never uploads anything.
#
# Usage: sudo sh collect.sh [--with-test-packages] [--outdir DIR] [--keep-downloads]
#                           [--osv-file FILE] [--vex-file FILE] [--not-2604-ok]

set -u
umask 077

SCRIPT_VERSION="1"
OSV_URL="https://security-metadata.canonical.com/osv/osv-all.tar.xz"
VEX_URL="https://security-metadata.canonical.com/vex/vex-all.tar.xz"
NEED_KIB=716800       # 700 MiB free in /var/tmp: two downloads of about 150 MiB, with headroom
NEED_LOCAL_KIB=204800 # 200 MiB with --osv-file and --vex-file: the output and the optional step
MAX_DOWNLOAD_KIB=1536000 # 1500 MiB a download; more is refused (P2-S10 allows 512 MiB an archive)

WITH_TEST=0
KEEP_DOWNLOADS=0
NOT_2604_OK=0
OUTDIR=$(pwd)
OSV_FILE=""
VEX_FILE=""

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --with-test-packages) WITH_TEST=1 ;;
    --keep-downloads) KEEP_DOWNLOADS=1 ;;
    --not-2604-ok) NOT_2604_OK=1 ;;
    --outdir) shift; OUTDIR=${1:?--outdir needs a directory} ;;
    --osv-file) shift; OSV_FILE=${1:?--osv-file needs a file} ;;
    --vex-file) shift; VEX_FILE=${1:?--vex-file needs a file} ;;
    -h|--help) usage; exit 0 ;;
    *) echo "collect.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

# Progress goes to file descriptor 3, the terminal's stderr, so it shows even inside blocks whose
# output goes to a log.
exec 3>&2
say() { printf '%s ub-spike: %s\n' "$(date -u +%H:%M:%S)" "$*" >&3; }
die() { say "ERROR: $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo sh $0 $*"
export LANG=C LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
export DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_SUSPEND=1

for tool in tar xz python3 sha256sum df dpkg-query dpkg apt-get apt-cache; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is missing"
done
if command -v curl >/dev/null 2>&1; then FETCH=curl
elif command -v wget >/dev/null 2>&1; then FETCH=wget
else die "neither curl nor wget is installed"; fi

# shellcheck disable=SC1091
. /etc/os-release 2>/dev/null || die "no /etc/os-release"
if [ "${ID:-}" != ubuntu ] || [ "${VERSION_ID:-}" != "26.04" ]; then
  [ "$NOT_2604_OK" -eq 1 ] || die "this is ${PRETTY_NAME:-an unknown system}, not Ubuntu 26.04 LTS (pass --not-2604-ok to run anyway)"
  say "WARNING: not Ubuntu 26.04 LTS (${PRETTY_NAME:-unknown}); the results are not the spike's"
fi

STAMP=$(date -u +%Y%m%d-%H%M%S)
DATE=$(date -u +%Y-%m-%d)
mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"
OUTDIR=$(cd "$OUTDIR" && pwd)
for f in "$OSV_FILE" "$VEX_FILE"; do
  [ -z "$f" ] || [ -r "$f" ] || die "cannot read $f"
done
WORK=$(mktemp -d /var/tmp/ub-spike.XXXXXX) || die "mktemp failed"
# The downloads need about 150 MiB, kept below MAX_DOWNLOAD_KIB each; --osv-file and --vex-file
# are read where they are, so only the output (a few MiB) and the optional step's packages remain.
FREE_KIB=$(df -Pk "$WORK" | awk 'NR==2 {print $4}')
if [ -n "$OSV_FILE" ] && [ -n "$VEX_FILE" ]; then NEED=$NEED_LOCAL_KIB; else NEED=$NEED_KIB; fi
if [ "${FREE_KIB:-0}" -lt "$NEED" ]; then
  rm -rf "$WORK"
  die "/var/tmp has $((FREE_KIB / 1024)) MiB free; $((NEED / 1024)) MiB are needed"
fi
OUT_FREE_KIB=$(df -Pk "$OUTDIR" | awk 'NR==2 {print $4}')
if [ "$KEEP_DOWNLOADS" -eq 1 ] && [ "${OUT_FREE_KIB:-0}" -lt "$NEED" ]; then
  rm -rf "$WORK"
  die "$OUTDIR has $((OUT_FREE_KIB / 1024)) MiB free; --keep-downloads needs $((NEED / 1024)) MiB there"
fi

# Three separate directories: the analyser (code), the downloads (untrusted data), the output.
PY="$WORK/code"
DL="$WORK/downloads"
R="$WORK/ub-spike-$STAMP"
mkdir -p "$PY" "$DL" "$R/meta" "$R/feeds/osv" "$R/feeds/vex" "$R/host" "$R/evidence" \
  "$R/config" "$R/apt" "$R/confirm" "$R/versions"

# Every apt and dpkg call that could change something, or that needs the lock, waits for it.
LOCK="-o DPkg::Lock::Timeout=600"

KEEP_OUTPUT=0
ABNORMAL=0
cleanup_work() {
  if [ "$ABNORMAL" -eq 1 ] && [ -f "$T/cleanup.log" ]; then
    # An interrupted or failed optional step: keep what the cleanup did, outside the work directory.
    cp "$T/cleanup.log" "$OUTDIR/ub-spike-$STAMP-cleanup.log" 2>/dev/null
    [ -f "$T/planned.txt" ] && cp "$T/planned.txt" "$OUTDIR/ub-spike-$STAMP-planned.txt" 2>/dev/null
    say "the optional step was interrupted; its cleanup log is $OUTDIR/ub-spike-$STAMP-cleanup.log:"
    cat "$T/cleanup.log" >&2
  fi
  if [ "$KEEP_DOWNLOADS" -eq 1 ]; then
    for f in "$DL"/*.tar.xz; do
      [ -f "$f" ] || continue
      kept="$OUTDIR/ub-spike-$STAMP-$(basename "$f")"
      mv "$f" "$kept" && chmod 644 "$kept" && say "kept $kept"
      if [ -n "${SUDO_USER:-}" ]; then chown "$SUDO_USER" "$kept" 2>/dev/null || true; fi
    done
  fi
  if [ "$KEEP_OUTPUT" -eq 1 ]; then
    rm -rf "$PY" "$DL"
    say "the unpacked output is kept in $R for you to inspect; delete it afterwards"
  else
    rm -rf "$WORK"
  fi
}

T="$R/test-packages"
TEST_STARTED=0
VENDOR_FILES=""
VENDOR_LISTS=""
SNAPS_PENDING=0
UFW_ENABLED_BY_US=0
UFW_RULES_ADDED=""

# Every package dpkg knows (installed, half-way after an interrupted run, or only its conffiles
# left) as "name version status".
dpkg_state() {
  dpkg-query -W -f='${db:Status-Status} ${Package} ${Version}\n' 2>/dev/null |
    awk '$1 != "not-installed" {print $2, $3, $1}' | sort
}

# The status a package had at the start of the step ("" if dpkg did not know it).
start_status() {
  awk -v n="$1" '$1 == n {print $3}' "$T/state-start"
}

# dpkg_retry ARGS...: runs dpkg without a terminal, retrying for up to 10 minutes only while another
# apt or dpkg holds the lock (dpkg has no lock timeout of its own). Any other failure is final.
dpkg_retry() {
  n=0
  while :; do
    dpkg "$@" < /dev/null > "$T/dpkg-retry.out" 2>&1
    dr_rc=$?
    cat "$T/dpkg-retry.out"
    [ "$dr_rc" -eq 0 ] && return 0
    if ! grep -qi 'lock' "$T/dpkg-retry.out"; then
      echo "WARNING: dpkg $* failed (exit $dr_rc); run it by hand"
      say "cleanup: dpkg $* failed; see the cleanup log"
      return 1
    fi
    n=$((n + 1))
    [ "$n" -lt 60 ] || { echo "WARNING: dpkg $* still waits for the lock after 10 minutes; run it by hand"; return 1; }
    say "cleanup: waiting for the dpkg lock ($n of 60, 10 s each)"
    sleep 10
  done
}

# dpkg --configure -a when an interrupted dpkg left work in its journal. Local conffiles are kept and
# nothing prompts, as for the agent's own upgrades.
dpkg_configure_pending() {
  if [ -d /var/lib/dpkg/updates ] && [ -n "$(ls -A /var/lib/dpkg/updates 2>/dev/null)" ]; then
    echo "dpkg was interrupted: running dpkg --configure -a"
    say "cleanup: dpkg was interrupted; running dpkg --configure -a"
    dpkg_retry --force-confdef --force-confold --configure -a
  fi
  return 0
}

# Waits (up to 30 minutes) while apt-daily, apt-daily-upgrade or unattended-upgrades is running.
# They are never stopped or disabled; the lock timeouts cover what is left.
wait_apt_idle() {
  n=0
  while systemctl is-active --quiet apt-daily.service apt-daily-upgrade.service 2>/dev/null ||
        pgrep -f '/usr/bin/unattended-upgrade( |$)' >/dev/null 2>&1; do
    n=$((n + 1))
    [ "$n" -lt 180 ] || { note_error "apt-daily or unattended-upgrades still running after 30 minutes"; return 1; }
    [ $((n % 6)) -eq 1 ] && say "waiting for apt-daily or unattended-upgrades to finish ($((n / 6)) of 30 minutes)"
    sleep 10
  done
  return 0
}

# Waits (up to 10 minutes) until snapd has no change in progress, so a snap an interrupted
# `snap install` left to snapd is installed before the cleanup looks.
wait_snapd_idle() {
  n=0
  while snap changes 2>/dev/null | awk 'NR > 1 && ($2 == "Do" || $2 == "Doing" || $2 == "Undo" || $2 == "Undoing")' | grep -q .; do
    n=$((n + 1))
    [ "$n" -lt 60 ] || { echo "WARNING: snapd still busy after 10 minutes"; return 1; }
    say "cleanup: waiting for snapd to finish ($n of 60, 10 s each)"
    sleep 10
  done
  return 0
}

# install_recorded LOG PKG...: simulates the install, refuses it if it would upgrade, downgrade or
# remove anything, and installs with --no-remove. Before installing, apt's own plan ("name version"
# of each new package) goes to $T/planned.txt, so an interrupted install is still undone; afterwards
# the dpkg diff taken just around the install goes to $T/added.txt.
install_recorded() {
  ir_log=$1; shift
  wait_apt_idle
  # shellcheck disable=SC2086
  ir_sim=$(apt-get -q -s $LOCK --no-remove --no-install-recommends install "$@" 2>&1)
  ir_rc=$?
  printf '%s\n' "$ir_sim" > "$ir_log.simulate"
  [ "$ir_rc" -eq 0 ] || { echo "simulation failed"; return 1; }
  if printf '%s\n' "$ir_sim" | grep -q -e '^Inst [^ ]* \[' -e '^Remv ' -e '^Purg '; then
    echo "refused: installing $* would upgrade, downgrade or remove an installed package"
    return 1
  fi
  printf '%s\n' "$ir_sim" | awk '/^Inst / {v = $3; sub(/^\(/, "", v); print $2, v}' >> "$T/planned.txt"
  dpkg_state > "$T/state-before-install"
  # shellcheck disable=SC2086
  apt-get -q -y $LOCK --no-remove --no-install-recommends install "$@" > "$ir_log" 2>&1
  ir_rc=$?
  dpkg_state > "$T/state-after-install"
  comm -13 "$T/state-before-install" "$T/state-after-install" | while read -r n v s; do
    if awk -v n="$n" '$1 == n {f = 1} END {exit !f}' "$T/planned.txt" &&
       ! awk -v n="$n" '$1 == n && $3 != "config-files" {f = 1} END {exit !f}' "$T/state-before-install"; then
      printf '%s %s\n' "$n" "$v" >> "$T/added.txt"
    else
      printf 'not ours, left alone: %s %s %s (changed while the step ran)\n' "$n" "$v" "$s" >> "$T/cleanup.log"
    fi
  done
  return "$ir_rc"
}

# apt_undo purge|remove NAMES: simulates, refuses if apt would touch anything else, runs, and logs
# any package the real run removed that the simulation did not name.
apt_undo() {
  au_how=$1; shift
  # shellcheck disable=SC2086
  au_sim=$(apt-get -q -s $LOCK "$au_how" "$@" 2>&1)
  printf '%s\n' "$au_sim" >> "$T/undo.simulate"
  au_other=$(printf '%s\n' "$au_sim" | awk '/^(Remv|Purg|Inst) / {print $2}' | while read -r n; do
    printf '%s\n' "$@" | grep -qxF "$n" || echo "$n"; done)
  if [ -n "$au_other" ]; then
    echo "WARNING: nothing done, because apt would also change: $au_other"
    echo "         $au_how these by hand if you want them gone: $*"
    return 1
  fi
  case "$au_how" in purge) au_ing=purging ;; *) au_ing=removing ;; esac
  echo "$au_ing the packages this step installed: $*"
  say "cleanup: $au_ing $# packages this step installed"
  # shellcheck disable=SC2086
  apt-get -q -y $LOCK "$au_how" "$@" > "$T/undo.out" 2>&1
  au_rc=$?
  cat "$T/undo.out"
  # dpkg's own lines: "Removing NAME:ARCH (VERSION) ..." and "Purging configuration files for NAME:ARCH ...".
  au_done=$(awk '/^Removing / {print $2} /^Purging configuration files for / {print $5}' "$T/undo.out" | sed 's/:[^:]*$//' | sort -u)
  for n in $au_done; do
    printf '%s\n' "$@" | grep -qxF "$n" || echo "WARNING: apt also removed $n, which the simulation did not show"
  done
  return "$au_rc"
}

test_cleanup() {
  [ "$TEST_STARTED" -eq 1 ] || return 0
  TEST_STARTED=0
  say "optional step: cleaning up (progress below; details in its log)"
  {
    echo "== cleanup $(date -u +%FT%TZ)"
    dpkg_configure_pending
    wait_apt_idle
    if [ -s "$T/planned.txt" ]; then
      # Undo only what this step's installs planned, only at the version apt planned (any dpkg
      # status: an interrupted install leaves some half-way). A package that was installed at the
      # start is left alone; one whose conffiles alone were left at the start is removed, not
      # purged, so those conffiles stay.
      PURGE=""
      REMOVE=""
      while read -r n v; do
        was=$(start_status "$n")
        case "$was" in
          "") list=PURGE ;;
          config-files) list=REMOVE ;;
          *) echo "left alone: $n was $was before the step"; continue ;;
        esac
        now=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$n" 2>/dev/null)
        case "$now" in
          ""|not-installed*|config-files*) continue ;;
          *" $v") ;;
          *) echo "left alone: this step planned $n $v, but it is now '$now'"; continue ;;
        esac
        if [ "$list" = PURGE ]; then
          case " $PURGE " in *" $n "*) ;; *) PURGE="$PURGE $n" ;; esac
        else
          case " $REMOVE " in *" $n "*) ;; *) REMOVE="$REMOVE $n" ;; esac
        fi
      done < "$T/planned.txt"
      # A package an interrupted dpkg left half-installed cannot be removed by apt; dpkg removes it
      # (only --force-remove-reinstreq: dpkg still refuses to break a package that depends on it).
      KEEP=""
      for n in $PURGE; do
        if [ "$(dpkg-query -W -f='${db:Status-Status}' "$n" 2>/dev/null)" = half-installed ]; then
          echo "removing $n, left half-installed by the interruption"
          say "cleanup: removing $n, left half-installed"
          dpkg_retry --purge --force-remove-reinstreq "$n"
        else KEEP="$KEEP $n"; fi
      done
      PURGE=$KEEP
      # shellcheck disable=SC2086
      [ -z "$PURGE" ] || apt_undo purge $PURGE
      # shellcheck disable=SC2086
      [ -z "$REMOVE" ] || apt_undo remove $REMOVE
    fi
    if [ "$SNAPS_PENDING" -eq 1 ] && command -v snap >/dev/null 2>&1; then
      # Recorded before `snap install` ran, so an interrupted install is undone too.
      wait_snapd_idle
      NEW_SNAPS=$(snap list 2>/dev/null | awk 'NR > 1 {print $1}' | sort | comm -13 "$T/snaps-before" - | grep -vx hello-world)
      for s in hello-world $NEW_SNAPS; do
        if snap list "$s" >/dev/null 2>&1; then
          say "cleanup: removing snap $s"
          snap remove --purge "$s" && echo "removed snap $s"
        fi
      done
    fi
    if [ "$UFW_ENABLED_BY_US" -eq 1 ]; then say "cleanup: turning ufw off"; ufw --force disable; fi
    for p in $UFW_RULES_ADDED; do ufw delete allow "$p/tcp"; done
    for f in $VENDOR_FILES $VENDOR_LISTS; do rm -f "$f" && echo "removed $f"; done
    if [ -f "$T/state-start" ]; then
      dpkg_state > "$T/state-end"
      if cmp -s "$T/state-start" "$T/state-end"; then
        echo "installed packages and versions restored"
        say "cleanup: installed packages and versions restored"
      else
        echo "WARNING: installed packages or versions differ from the start (- before, + after):"
        diff "$T/state-start" "$T/state-end" | grep '^[<>]' | sed 's/^</-/; s/^>/+/'
        say "cleanup: WARNING: packages differ from the start; see the cleanup log"
      fi
    fi
    echo "== cleanup finished $(date -u +%FT%TZ)"
  } >> "$T/cleanup.log" 2>&1
}
on_exit() {
  trap '' INT TERM HUP # the cleanup itself must not be interrupted
  if [ "$TEST_STARTED" -eq 1 ]; then ABNORMAL=1; fi
  test_cleanup
  cleanup_work
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

ERRORS="$R/meta/errors.log"
: > "$ERRORS"
STARTED=$(date +%s)

note_error() { printf '%s\n' "$*" >> "$ERRORS"; say "note: $*"; }

# cap FILE CMD...: run CMD, keep stdout and stderr in FILE, its exit status in FILE.rc. Never fails.
cap() {
  cap_file=$1; shift
  mkdir -p "$(dirname "$cap_file")"
  "$@" > "$cap_file" 2>&1 < /dev/null
  cap_rc=$?
  printf '%s\n' "$cap_rc" > "$cap_file.rc"
  [ "$cap_rc" -eq 0 ] || note_error "exit $cap_rc: $*"
  return 0
}

# cap_abort FILE CMD...: as cap, for apt-get --assume-no, which exits 1 after "Abort." by design.
cap_abort() {
  cap_file=$1; shift
  "$@" > "$cap_file" 2>&1 < /dev/null
  cap_rc=$?
  printf '%s\n' "$cap_rc" > "$cap_file.rc"
  if [ "$cap_rc" -ne 0 ] && ! { [ "$cap_rc" -eq 1 ] && grep -q '^Abort\.' "$cap_file"; }; then
    note_error "exit $cap_rc: $*"
  fi
  return 0
}

# copyf SRC DEST: copy a file if it exists, or write why not.
copyf() {
  mkdir -p "$(dirname "$2")"
  if [ -f "$1" ]; then cp -p "$1" "$2" 2>> "$ERRORS" || note_error "cannot copy $1"
  else printf 'absent: %s\n' "$1" > "$2.absent"; fi
}

# Commands that could reach the network (pro, livepatch) run only in an empty network namespace.
ISOLATE=0
if command -v unshare >/dev/null 2>&1 && unshare -n true 2>/dev/null; then ISOLATE=1; fi
isolated() {
  if [ "$ISOLATE" -eq 1 ]; then unshare -n -- "$@"
  else echo "skipped: cannot run without network access here (unshare -n failed)"; return 0; fi
}


# ---------------------------------------------------------------------------------------------
# The analyser. Written to its own directory and run with python3 -I.
# ---------------------------------------------------------------------------------------------
cat > "$PY/ubspike.py" <<'PYEOF'
"""UB-SPIKE analyser: streams the feeds, reads apt lists, compares versions, sanitises, summarises."""
import bz2, gzip, heapq, ipaddress, json, lzma, os, re, subprocess, sys, tarfile
from collections import Counter
from urllib.parse import unquote

REL = "Ubuntu:26.04:LTS"
PRO = "Ubuntu:Pro:26.04:LTS"
MIB = 1024 * 1024
LIMITS = {"archive": 512 * MIB, "record": 2 * MIB, "records": 1_000_000, "json": 8 * 1024 * MIB}
LICENSE_NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "README")
STATUS_WORDS = ("needs-triage", "needed", "deferred", "ignored", "released", "not-affected",
                "dne", "pending", "in-progress", "pro", "esm", "priority", "negligible")


def slurp(path, mode="rb", opener=open, **kw):
    """A whole file's content, with the file closed again."""
    with opener(path, mode, **kw) as f:
        return f.read()


def dump(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True, default=str)
        f.write("\n")


def load(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def stream(archive):
    """Yields (member, bytes or None) for each member of a .tar.xz, never writing to disk."""
    with tarfile.open(archive, mode="r|xz") as tar:
        for m in tar:
            data = None
            if m.isfile():
                f = tar.extractfile(m)
                data = f.read() if f else None
            yield m, data


def prefix(ident):
    m = re.match(r"([A-Z]+(?:-[A-Z]+)?)-", ident or "")
    if not m:
        return "other"
    p = m.group(1)
    return "UBUNTU-CVE" if p.startswith("UBUNTU") else p


def purl_qualifiers(purl):
    q = purl.split("?", 1)[1].split("#", 1)[0] if "?" in purl else ""
    out = {}
    for part in q.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[unquote(k)] = unquote(v)
    return out


def purl_parts(purl):
    body = purl.split("?", 1)[0].split("#", 1)[0]
    name, _, version = body.partition("@")
    return name, unquote(version)


def layout_add(layout, name, kind, size):
    parts = [p for p in name.strip("./").split("/") if p]
    layout["members"][kind] += 1
    layout["depth"][str(max(len(parts) - 1, 0))] += 1
    if len(parts) > 1:
        layout["top"][parts[0] + "/"] += 1
        if len(parts) > 2:
            layout["second"]["/".join(parts[:2]) + "/"] += 1
    ext = os.path.splitext(parts[-1])[1] if parts else ""
    layout["ext"][ext or "(none)"] += 1
    if len(layout["samples"]) < 25:
        layout["samples"].append(name)


def new_layout():
    return {"members": Counter(), "depth": Counter(), "top": Counter(), "second": Counter(),
            "ext": Counter(), "samples": []}


SAFE_ID = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Za-z0-9.]+)+$")


def write_inside(outdir, sub, name, data):
    """Writes data as outdir/sub/<name>, refusing any path that would end outside outdir/sub."""
    base = os.path.realpath(os.path.join(outdir, sub))
    path = os.path.realpath(os.path.join(base, name))
    if os.path.dirname(path) != base or not name or name.startswith("."):
        raise ValueError(f"refused to write {name!r} outside {sub}/")
    with open(path, "wb") as f:
        f.write(data)
    return path


def safe_name(name, fallback):
    s = re.sub(r"[^A-Za-z0-9._-]", "_", name or "")[:100].lstrip(".")
    return s or re.sub(r"[^A-Za-z0-9._-]", "_", fallback)[:100].lstrip(".") or "unnamed"


def keep_license(outdir, name, data):
    base = os.path.basename(name).upper()
    if data is not None and base.startswith(LICENSE_NAMES) and len(data) <= 512 * 1024:
        write_inside(outdir, "LICENSE-files", safe_name(name.strip("./"), "LICENSE"), data)
        return name
    return None


def top_push(heap, n, item):
    if len(heap) < n:
        heapq.heappush(heap, item)
    elif item > heap[0]:
        heapq.heapreplace(heap, item)


def pick(picks, key, cond, better, rid, name, data):
    """Keeps the first record that fits, replaced once by the first that also fits `better`."""
    if cond and (key not in picks or (better and not picks[key][0])):
        picks[key] = (bool(better), rid, name, data)


def as_json(name, data):
    """The member's JSON (decompressing .gz, .bz2 or .xz members in memory), or None."""
    try:
        if name.endswith(".gz"):
            data = gzip.decompress(data)
        elif name.endswith(".bz2"):
            data = bz2.decompress(data)
        elif name.endswith(".xz"):
            data = lzma.decompress(data)
    except (OSError, ValueError, EOFError):
        return None, data
    if not data.lstrip()[:1] in (b"{", b"["):
        return None, data
    try:
        return json.loads(data), data
    except ValueError:
        return False, data


def version_kind(v):
    for k in ("esm", "ubuntu0.26.04", "~26.04", "ubuntu"):
        if k in v:
            return k
    return "other"


def osv(archive, outdir):
    os.makedirs(os.path.join(outdir, "records"), exist_ok=True)
    os.makedirs(os.path.join(outdir, "LICENSE-files"), exist_ok=True)
    layout = new_layout()
    total = json_bytes = records = bad = stem_match = withdrawn = 0
    eco_records = Counter()
    eco_prefix = {REL: Counter(), PRO: Counter()}
    prefixes = Counter()
    largest, largest_2604, largest_kernel = [], [], []
    pro_distro, pro_distro_any, availability = Counter(), Counter(), Counter()
    pro_only = pro_any = 0
    versions, esm_other, kind_count = {}, {}, Counter()
    modified_max = ""
    licenses = []
    picks = {}
    wanted = {
        "usn_2604_fix": "a USN with a Ubuntu:26.04:LTS fix (USN-8477-1 preferred)",
        "cve_no_fix": "a UBUNTU-CVE affecting 26.04 with no fix",
        "cve_fixed": "a UBUNTU-CVE with a 26.04 fix (released)",
        "pro_only": "a Ubuntu:Pro:26.04:LTS fix and none in Ubuntu:26.04:LTS",
        "kernel": "a kernel UBUNTU-CVE naming linux for 26.04",
        "withdrawn": "a withdrawn record",
        "lsn": "an LSN record (26.04 preferred)",
        "negligible": "a UBUNTU-CVE affecting 26.04 with priority negligible",
    }
    for m, data in stream(archive):
        kind = "file" if m.isfile() else "dir" if m.isdir() else "link" if (m.issym() or m.islnk()) else "other"
        layout_add(layout, m.name, kind, m.size)
        if data is None:
            continue
        total += len(data)
        lic = keep_license(outdir, m.name, data)
        if lic:
            licenses.append(lic)
        rec, data = as_json(m.name, data)
        if rec is None:
            continue
        json_bytes += len(data)
        if not isinstance(rec, dict):
            bad += 1
            continue
        records += 1
        rid = str(rec.get("id", ""))
        if os.path.basename(m.name).split(".json")[0] == rid:
            stem_match += 1
        pfx = prefix(rid)
        prefixes[pfx] += 1
        if rec.get("withdrawn"):
            withdrawn += 1
        modified_max = max(modified_max, str(rec.get("modified", "")))
        affected = rec.get("affected") or []
        ecos = set()
        rel_fixed, pro_fixed, rel_pkgs = {}, {}, set()
        names_linux = False
        for a in affected:
            pkg = a.get("package") or {}
            eco = pkg.get("ecosystem", "")
            ecos.add(eco)
            name = pkg.get("name", "")
            fixed = [e["fixed"] for r in a.get("ranges") or [] for e in r.get("events") or [] if "fixed" in e]
            es = a.get("ecosystem_specific") or {}
            if eco.startswith("Ubuntu:Pro:"):
                q = purl_qualifiers(pkg.get("purl", ""))
                pro_distro_any[q.get("distro", "(no distro qualifier)").split("/")[0]] += 1
            if eco == REL:
                rel_pkgs.add(name)
                if fixed:
                    rel_fixed[name] = fixed
                if name == "linux":
                    names_linux = True
            if eco == PRO:
                q = purl_qualifiers(pkg.get("purl", ""))
                pro_distro[q.get("distro", "(no distro qualifier)")] += 1
                availability[str(es.get("availability", "(none)"))] += 1
                if fixed:
                    pro_fixed[name] = fixed
            if eco in (REL, PRO):
                for v in fixed:
                    k = version_kind(v)
                    if v not in versions and kind_count[k] < 400:
                        kind_count[k] += 1
                        versions[v] = {"source": name, "ecosystem": eco, "record": rid}
            elif eco.startswith("Ubuntu:Pro:"):
                for v in fixed:
                    if "esm" in v and v not in esm_other and len(esm_other) < 20:
                        esm_other[v] = {"source": name, "ecosystem": eco, "record": rid}
        for eco in ecos:
            eco_records[eco] += 1
        for eco in (REL, PRO):
            if eco in ecos:
                eco_prefix[eco][pfx] += 1
        if PRO in ecos:
            pro_any += 1
        only_pro = [n for n in pro_fixed if n not in rel_fixed]
        if only_pro:
            pro_only += 1
        size = len(data)
        top_push(largest, 15, (size, rid, sorted(ecos)[:3], len(affected)))
        if REL in ecos or PRO in ecos:
            top_push(largest_2604, 10, (size, rid, len(affected)))
        if names_linux:
            top_push(largest_kernel, 5, (size, rid, len(affected)))

        text = data.decode("utf-8", "replace")
        severity = json.dumps(rec.get("severity") or []) + json.dumps(rec.get("database_specific") or {})
        pick(picks, "usn_2604_fix", pfx == "USN" and bool(rel_fixed), rid == "USN-8477-1", rid, m.name, data)
        pick(picks, "cve_no_fix", pfx == "UBUNTU-CVE" and REL in ecos and not rel_fixed and not pro_fixed and size < 64 * 1024, False, rid, m.name, data)
        pick(picks, "cve_fixed", pfx == "UBUNTU-CVE" and bool(rel_fixed) and not names_linux and size < 64 * 1024, False, rid, m.name, data)
        pick(picks, "pro_only", bool(only_pro) and size < 256 * 1024, pfx == "USN", rid, m.name, data)
        pick(picks, "kernel", pfx == "UBUNTU-CVE" and names_linux and size < 1024 * 1024, False, rid, m.name, data)
        pick(picks, "withdrawn", bool(rec.get("withdrawn")), REL in ecos, rid, m.name, data)
        pick(picks, "lsn", pfx == "LSN", "26.04" in text, rid, m.name, data)
        pick(picks, "negligible", pfx == "UBUNTU-CVE" and REL in ecos and "negligible" in severity and size < 64 * 1024, False, rid, m.name, data)

    cve_ids = set()
    chosen = {}
    for key, (_better, rid, name, data) in picks.items():
        # The id names the file only if it looks like an OSV id (USN-8477-1, UBUNTU-CVE-2026-1);
        # otherwise the member name, made safe, does. Never a path taken from the data as it is.
        fname = (rid if SAFE_ID.match(rid) else safe_name(os.path.basename(name).split(".")[0], "record")) + ".json"
        write_inside(outdir, "records", fname, data)
        rec = json.loads(data)
        ids = [rid] + list(rec.get("aliases") or []) + list(rec.get("upstream") or []) + list(rec.get("related") or [])
        for i in ids:
            i = re.sub(r"^UBUNTU-", "", str(i))
            if re.match(r"(CVE|USN)-", i):
                cve_ids.add(i)
        chosen[key] = {"id": rid, "member": name, "bytes": len(data), "why": wanted[key]}
    missing = {k: v for k, v in wanted.items() if k not in picks}
    with open(os.path.join(outdir, "fixture-ids.txt"), "w") as f:
        f.write("\n".join(sorted(cve_ids)) + "\n")

    def lst(heap, fields):
        return [dict(zip(fields, x)) for x in sorted(heap, reverse=True)]

    result = {
        "compressed_bytes": os.path.getsize(archive),
        "decompressed_bytes": total, "json_bytes": json_bytes, "records": records,
        "unparseable_json": bad, "one_file_per_record": f"{stem_match} of {records} file names equal the record id",
        "withdrawn": withdrawn, "newest_modified": modified_max,
        "layout": layout, "prefixes": prefixes, "ecosystem_records": dict(eco_records.most_common()),
        "ecosystem_prefixes": eco_prefix, "pro_2604": {"records": pro_any, "records_with_pro_only_fix": pro_only,
            "purl_distro": pro_distro, "availability": availability},
        "pro_any_release_distro": pro_distro_any,
        "largest": lst(largest, ["bytes", "id", "ecosystems", "affected"]),
        "largest_2604": lst(largest_2604, ["bytes", "id", "affected"]),
        "largest_kernel_2604": lst(largest_kernel, ["bytes", "id", "affected"]),
        "limits": LIMITS, "licenses": licenses, "fixtures": chosen, "fixtures_not_found": missing,
    }
    dump(os.path.join(outdir, "measure.json"), result)
    dump(os.path.join(outdir, "versions-2604.json"), versions)
    dump(os.path.join(outdir, "versions-esm-other-releases.json"), esm_other)


def walk(obj, path, out_paths, hits, purls, depth=0):
    if depth > 12:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}"
            out_paths[p] += 1
            walk(v, p, out_paths, hits, purls, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:2000]:
            walk(v, path + "[]", out_paths, hits, purls, depth + 1)
    elif isinstance(obj, str):
        low = obj.lower()
        if "resolute" in low or "26.04" in low:
            hits[path] += 1
        if obj.startswith("pkg:"):
            purls.append((path, obj))


def norm_note(s):
    s = re.sub(r"\d[\w.+~:-]*", "#", s)
    return re.sub(r"\s+", " ", s).strip()[:120]


# The six Ubuntu statuses UB-S02 needs VEX examples of, and how each shows in a statement.
UBUNTU_STATUSES = {
    "needed": (re.compile(r"\bneeded\b", re.I), ()),
    "deferred": (re.compile(r"\bdeferred\b", re.I), ()),
    "ignored": (re.compile(r"\bignored\b", re.I), ()),
    "needs-triage": (re.compile(r"\bneeds[- _]triage\b", re.I), ()),
    "released": (re.compile(r"\breleased\b", re.I), ("fixed",)),
    "not-affected": (re.compile(r"\bnot[- _]affected\b", re.I), ("not_affected",)),
}


def vex(archive, outdir, idfile):
    os.makedirs(os.path.join(outdir, "documents"), exist_ok=True)
    os.makedirs(os.path.join(outdir, "LICENSE-files"), exist_ok=True)
    want = set(slurp(idfile, "r").split()) if idfile and os.path.exists(idfile) else set()
    layout = new_layout()
    total = docs = bad = 0
    largest = []
    doc_keys, paths, hits = Counter(), Counter(), Counter()
    statuses, justifications, notes, words = Counter(), Counter(), Counter(), Counter()
    qual_keys, purl_types, distro_vals, product_keys = Counter(), Counter(), Counter(), Counter()
    stmts_per_doc, vuln_prefix = Counter(), Counter()
    version_has_release = Counter()
    combos_saved = {}
    by_status = {}  # Ubuntu status -> (mentions 26.04, member, data)
    saved = []
    saved_bytes = 0
    licenses = []
    for m, data in stream(archive):
        kind = "file" if m.isfile() else "dir" if m.isdir() else "link" if (m.issym() or m.islnk()) else "other"
        layout_add(layout, m.name, kind, m.size)
        if data is None:
            continue
        total += len(data)
        lic = keep_license(outdir, m.name, data)
        if lic:
            licenses.append(lic)
        doc, data = as_json(m.name, data)
        if doc is None:
            continue
        if not isinstance(doc, dict):
            bad += 1
            continue
        docs += 1
        stem = os.path.basename(m.name).split(".")[0]
        top_push(largest, 10, (len(data), m.name))
        for k in doc:
            doc_keys[k] += 1
        purls = []
        doc_hits = Counter()
        walk(doc, "$", paths, doc_hits, purls)
        hits.update(doc_hits)
        mentions_2604 = bool(doc_hits)
        stmts = doc.get("statements") or []
        stmts_per_doc[str(min(len(stmts), 50)) if len(stmts) < 50 else "50+"] += 1
        names = {stem}
        combos = []
        for st in stmts:
            if not isinstance(st, dict):
                continue
            v = st.get("vulnerability") or {}
            vname = v.get("name", "") if isinstance(v, dict) else str(v)
            names.add(vname)
            if isinstance(v, dict):
                names.update(str(a) for a in v.get("aliases") or [])
            vuln_prefix[prefix(vname)] += 1
            status = str(st.get("status", "(none)"))
            statuses[status] += 1
            if st.get("justification"):
                justifications[str(st["justification"])] += 1
            note = " | ".join(str(st.get(k, "")) for k in ("status_notes", "impact_statement", "action_statement") if st.get(k))
            pattern = norm_note(note) if note else "(no notes)"
            notes[(status, pattern)] += 1
            low = note.lower()
            for w in STATUS_WORDS:
                if w in low:
                    words[(status, w)] += 1
            for p in st.get("products") or []:
                if isinstance(p, dict):
                    for k in p:
                        product_keys[k] += 1
            combos.append((status, pattern))
            for word, (rx, vex_statuses) in UBUNTU_STATUSES.items():
                if (rx.search(note) or status in vex_statuses) and len(data) <= 4 * MIB:
                    if word not in by_status or (mentions_2604 and not by_status[word][0]):
                        by_status[word] = (mentions_2604, m.name, data)
        for path, purl in purls:
            name, version = purl_parts(purl)
            purl_types["/".join(name.split("/")[:2])] += 1
            q = purl_qualifiers(purl)
            for k in q:
                qual_keys[k] += 1
            if "distro" in q:
                distro_vals[q["distro"]] += 1
            if "26.04" in version:
                version_has_release["version names 26.04"] += 1
            elif "ubuntu" in version:
                version_has_release["ubuntu version without 26.04"] += 1
            else:
                version_has_release["other"] += 1
        hit_ids = sorted(n for n in names if n in want)
        reason = None
        if hit_ids:
            reason = "same id as an OSV fixture: " + ", ".join(hit_ids)
        else:
            for c in combos:
                key = (c, mentions_2604)
                if key not in combos_saved and len(combos_saved) < 30 and len(data) <= 2 * MIB:
                    combos_saved[key] = m.name
                    reason = f"first document with status {c[0]!r} and notes {c[1]!r}" + (" (mentions 26.04)" if mentions_2604 else "")
                    break
        if reason and len(saved) < 80 and saved_bytes + len(data) <= 40 * MIB:
            saved_bytes += len(data)
            write_inside(outdir, "documents", safe_name(stem, "document") + ".json", data)
            saved.append({"member": m.name, "bytes": len(data), "why": reason})

    saved_members = {s["member"] for s in saved}
    for word, (in_2604, name, data) in sorted(by_status.items()):
        if name not in saved_members:
            stem = os.path.basename(name).split(".")[0]
            write_inside(outdir, "documents", safe_name(stem, "document") + ".json", data)
            saved_members.add(name)
        saved.append({"member": name, "bytes": len(data), "why": f"example of Ubuntu status {word!r}"
                      + (" (mentions 26.04)" if in_2604 else " (no document for 26.04 had it)")})
    statuses_found = {w: ("26.04" if v[0] else "other release only") for w, v in by_status.items()}
    statuses_missing = [w for w in UBUNTU_STATUSES if w not in by_status]

    def pairs(c, n=60):
        return [{"key": list(k) if isinstance(k, tuple) else k, "count": v} for k, v in c.most_common(n)]

    result = {
        "compressed_bytes": os.path.getsize(archive), "decompressed_bytes": total, "documents": docs,
        "unparseable_json": bad, "layout": layout,
        "largest": [{"bytes": b, "member": n} for b, n in sorted(largest, reverse=True)],
        "document_keys": doc_keys, "statements_per_document": stmts_per_doc,
        "key_paths": dict(paths.most_common(150)),
        "paths_mentioning_resolute_or_2604": hits, "statuses": statuses, "justifications": justifications,
        "status_and_notes_patterns": pairs(notes, 120), "status_words_in_notes": pairs(words, 80),
        "product_keys": product_keys, "purl_types": purl_types, "purl_qualifier_keys": qual_keys,
        "purl_distro_values": distro_vals, "purl_version_release": version_has_release,
        "vulnerability_prefixes": vuln_prefix, "licenses": licenses, "saved_documents": saved,
        "ubuntu_statuses_found": statuses_found, "ubuntu_statuses_not_found": statuses_missing,
    }
    dump(os.path.join(outdir, "measure.json"), result)


def apt_lists(outdir):
    """Kernel binaries, phased updates and curl/minisign's components from apt's own lists."""
    lists = "/var/lib/apt/lists"
    files = sorted(f for f in os.listdir(lists) if "_Packages" in f) if os.path.isdir(lists) else []
    kernel, phased, comp, other_linux = [], [], {}, Counter()
    for fname in files:
        path = os.path.join(lists, fname)
        try:
            raw = read_index(path)
        except (OSError, EOFError, lzma.LZMAError, subprocess.CalledProcessError) as e:
            print(f"cannot read {fname}: {e}", file=sys.stderr)
            continue
        for stanza in raw.decode("utf-8", "replace").split("\n\n"):
            f = {}
            for line in stanza.splitlines():
                if line and not line[0].isspace() and ":" in line:
                    k, v = line.split(":", 1)
                    f[k] = v.strip()
            pkg = f.get("Package")
            if not pkg:
                continue
            src = f.get("Source", pkg)
            src_name = src.split(" ")[0]
            src_ver = src.split("(", 1)[1].rstrip(")") if "(" in src else f.get("Version", "")
            if src_name in ("linux", "linux-signed", "linux-meta"):
                kernel.append((pkg, f.get("Version", ""), src_name, src_ver, f.get("Section", ""), fname))
            elif src_name.startswith("linux"):
                other_linux[src_name] += 1
            if "Phased-Update-Percentage" in f:
                phased.append((pkg, f.get("Version", ""), f["Phased-Update-Percentage"], src_name, f.get("Installed-Size", ""), fname))
            if pkg in ("curl", "minisign", "libcurl4t64", "openssh-server", "needrestart", "ufw", "sudo-rs", "ubuntu-pro-client"):
                comp.setdefault(pkg, []).append({"version": f.get("Version"), "section": f.get("Section"),
                                                 "filename": f.get("Filename"), "list": fname})
    with open(os.path.join(outdir, "kernel-archive.tsv"), "w") as o:
        o.write("package\tversion\tsource\tsource_version\tsection\tlist\n")
        for row in sorted(set(kernel)):
            o.write("\t".join(row) + "\n")
    with open(os.path.join(outdir, "phased.tsv"), "w") as o:
        o.write("package\tversion\tphased_percentage\tsource\tinstalled_size_kib\tlist\n")
        for row in sorted(set(phased)):
            o.write("\t".join(row) + "\n")
    dump(os.path.join(outdir, "components.json"), {"lists": files, "packages": comp,
                                                    "other_linux_sources": other_linux})


def cmp(a, b):
    def run(op):
        return subprocess.run(["dpkg", "--compare-versions", a, op, b]).returncode == 0
    return "<" if run("lt") else "=" if run("eq") else ">" if run("gt") else "?"


def versions(root):
    """Version pairs, ordered by this system's dpkg --compare-versions."""
    installed = {}
    try:
        for line in open(os.path.join(root, "host/dpkg-query.tsv")):
            parts = line.rstrip("\n").split("\t")
            if len(parts) == 5 and parts[0] == "installed":
                installed.setdefault(parts[4] or parts[1], parts[3])
    except OSError:
        pass
    osv_versions = load(os.path.join(root, "feeds/osv/versions-2604.json"), {}) or {}
    pairs = []
    # Installed versions against the 26.04 fixes for the same source package.
    for v, meta in sorted(osv_versions.items()):
        src = meta["source"]
        if src in installed and len(pairs) < 40:
            pairs.append((installed[src], v, f"installed {src} vs fix in {meta['record']} ({meta['ecosystem']})"))
    kinds = {"ubuntu0.26.04": [], "~26.04": [], "esm": [], "ubuntu": []}
    for v in sorted(osv_versions):
        k = version_kind(v)
        if k in kinds and len(kinds[k]) < 8:
            kinds[k].append(v)
    for k, vs in kinds.items():
        for a, b in zip(vs, vs[1:]):
            pairs.append((a, b, f"two OSV 26.04 fixed versions ({k})"))
    # ESM builds: from 26.04 when it has them; otherwise from other releases' Pro records, and
    # summary.md says so.
    esm_note = f"{len(kinds['esm'])} ESM versions in the 26.04 data"
    if len(kinds["esm"]) < 4:
        other = load(os.path.join(root, "feeds/osv/versions-esm-other-releases.json"), {}) or {}
        for v, meta in sorted(other.items())[:12]:
            base = re.split(r"[+~]esm", v)[0]
            pairs.append((base, v, f"ESM build from another release ({meta['ecosystem']}, {meta['record']}) vs its base"))
        esm_note += f"; {min(len(other), 12)} ESM versions taken from other releases' Pro records instead"
    with open(os.path.join(root, "versions/esm-note.txt"), "w") as o:
        o.write(esm_note + "\n")
    by_src = {}
    for v, meta in osv_versions.items():
        by_src.setdefault(meta["source"], []).append(v)
    n = 0
    for src, vs in sorted(by_src.items()):
        esm = [v for v in vs if "esm" in v]
        std = [v for v in vs if "esm" not in v]
        if esm and std and n < 10:
            pairs.append((std[0], esm[0], f"{src}: standard fix vs ESM fix"))
            n += 1
    try:
        rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(root, "host/kernel-archive.tsv"))][1:]
        kv = sorted({r[1] for r in rows if r[2] == "linux-signed"} | {r[1] for r in rows if r[2] == "linux"})
        for a, b in list(zip(kv, kv[1:]))[:8]:
            pairs.append((a, b, "kernel versions in the archive lists"))
    except (OSError, IndexError):
        pass
    constructed = [
        ("1.35+dfsg-4", "1.35+dfsg-4ubuntu0.1"), ("1.35+dfsg-4ubuntu0.1", "1.35+dfsg-4ubuntu0.26.04.1"),
        ("2.0-2ubuntu1", "2.0-2ubuntu0.26.04.1"), ("3.1-1ubuntu2~26.04.1", "3.1-1ubuntu2"),
        ("3.1-1ubuntu2~26.04.1", "3.1-1ubuntu2~26.04.2"), ("1.0-1ubuntu0.1", "1.0-1ubuntu0.1+esm1"),
        ("1.0-1ubuntu0.1~esm1", "1.0-1ubuntu0.1"), ("1.0-1ubuntu0.26.04.1", "1.0-1ubuntu0.26.04.1+esm1"),
        ("7.0.0-22.22", "7.0.0-28.28"), ("7.0.0-9.9", "7.0.0-22.22"), ("7.0.0-22.22", "7.0.0-22.22+1"),
        ("1:2.0-1", "2.0-1ubuntu5"), ("2.0~rc1-1", "2.0-1"), ("2.0-1build1", "2.0-1ubuntu1"),
    ]
    pairs += [(a, b, "constructed edge case, ordered by this dpkg") for a, b in constructed]
    seen = set()
    with open(os.path.join(root, "versions/compare.tsv"), "w") as o:
        o.write("a\torder\tb\twhere the pair comes from\n")
        for a, b, why in pairs:
            if (a, b) in seen or not a or not b:
                continue
            seen.add((a, b))
            o.write(f"{a}\t{cmp(a, b)}\t{b}\t{why}\n")


NR_RE = re.compile(r"^\s*\$nrconf\{restart\}\s*=\s*['\"]?([a-z])['\"]?\s*;", re.M)


def needrestart(root):
    """The effective mode, by ADR 0036 section 8's order."""
    out = {"files": []}
    if not os.path.exists("/usr/sbin/needrestart"):
        out["effective"] = "absent"
    else:
        explicit = None
        conf = ["/etc/needrestart/needrestart.conf"]
        d = "/etc/needrestart/conf.d"
        if os.path.isdir(d):
            conf += [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith(".conf")]
        for path in conf:
            try:
                m = NR_RE.findall(slurp(path, "r"))
            except OSError as e:
                out["files"].append({"path": path, "error": str(e)})
                continue
            out["files"].append({"path": path, "restart": m[-1] if m else None})
            if m:
                explicit = m[-1]
        hook = "/etc/apt/apt.conf.d/99needrestart"
        hook_mu = False
        if os.path.exists(hook):
            text = "\n".join(l for l in slurp(hook, "r").splitlines() if not l.lstrip().startswith("//"))
            hook_mu = bool(re.search(r"-m\s*u\b", text))
        out["hook_passes_m_u"] = hook_mu
        out["effective"] = explicit or ("ubuntu_auto" if hook_mu else "i")
    dump(os.path.join(root, "evidence/needrestart/effective-mode.json"), out)


SECRET_KEY = re.compile(r"token|secret|passw|machine.?id|contract|account|serial|signature|email|^key$|_key$", re.I)


def redact_json(src, dst):
    def red(obj, under=False):
        if isinstance(obj, dict):
            return {k: red(v, under or bool(SECRET_KEY.search(k))) for k, v in obj.items()}
        if isinstance(obj, list):
            return [red(v, under) for v in obj]
        if under and isinstance(obj, str) and obj:
            return "<redacted>"
        return obj
    try:
        data = json.load(open(src))
    except (OSError, ValueError) as e:
        open(dst + ".error", "w").write(f"cannot read {src}: {e}\n")
        return
    dump(dst, red(data))


# ------------------------------------------------------------------ sanitising
PUBLIC_HOSTS = re.compile(r"(^|\.)(ubuntu\.com|canonical\.com|launchpad\.net|launchpadcontent\.net|snapcraft\.io|"
                          r"docker\.com|postgresql\.org|debian\.org|example\.lan|example\.com|example\.org)$")
GENERIC = {"ubuntu", "localhost", "root", "admin", "user", "server", "ubuntu-server", "localdomain",
           "vm", "test", "nobody", "debian", "ip6-localhost", "ip6-loopback", "ip6-localnet",
           "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "localhost.localdomain", "lan", "home", "local",
           "example", "host", "vm-01", "user1", "user2", "user3", "dev", "ops", "sys", "bin", "git", "www",
           "data", "backup", "deploy", "ansible", "packer", "svc", "service", "ubuntu-vm", "cloud"}
IPV4 = re.compile(r"(?<![0-9])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9])")
# IPv6 candidates, loose on purpose (compressed forms, "::", zone ids, brackets); each one is
# validated with ipaddress before it counts.
IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Za-z:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[\w.-]+)?)(?![0-9A-Za-z:])")
MAC = re.compile(r"(?<![0-9A-Za-z:])([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})(?![0-9A-Za-z:])")
# User information runs to the last "@" before the host, so a password with "/" or "@" is covered.
URL_HOST = re.compile(r"[a-z][a-z0-9+.-]*://(?:[^\s\"'<>]*@)?(\[[^\]]+\]|[^/\s:\"'\]]+)", re.I)
USERINFO = re.compile(r"([a-z][a-z0-9+.-]*://)[^\s\"'<>]*@", re.I)
# apt's own placeholders in `apt-config dump` ("https://changelogs.ubuntu.com/changelogs/pool/@CHANGEPATH@/changelog")
# look like user information. A placeholder is hidden from the URL patterns only in the shapes apt writes: after a
# plain host, as a path segment of its own ("/@CHANGEPATH@/", or "/@CHANGEPATH@_changelog", Debian's).
# Anything else, such as "http://tok/en@CHANGEPATH@host/", is taken for a password and removed, and so is everything up
# to a later "@".
APT_PLACEHOLDER = re.compile(r"(://[A-Za-z0-9.-]+/(?:[^\s\"'<>@]*/)?)@(CHANGEPATH|SNAPSHOTID)@"
                             r"(?=/|_changelog)")


def hide_placeholders(text):
    return APT_PLACEHOLDER.sub("\\1\x01\\2\x01", text)


def show_placeholders(text):
    return re.sub("\x01(CHANGEPATH|SNAPSHOTID)\x01", r"@\1@", text)


NETWORK_FILES = ("sshd", "ssh.socket", "nft", "ufw", "sources", "apt-config", "resolv", "uaclient",
                 "network", "listen", "systemctl", "environment", "status.json", "proxy")
# Columns that hold versions, where a dotted quad is a version and not an address.
VERSION_COLUMNS = {"dpkg-query.tsv": {3}, "dpkg-query-with-vendor.tsv": {3}, "kernel-installed.tsv": {3},
                   "compare.tsv": {0, 2}}


def text_of(path):
    try:
        return slurp(path, "r", encoding="utf-8", errors="replace")
    except OSError:
        return ""


def as_ip(s):
    try:
        return ipaddress.ip_address(s.strip("[]").split("%")[0].split("/")[0])
    except ValueError:
        return None


def keep_ip(s):
    ip = as_ip(s)
    if ip is None:
        return True
    # Never replaced: addresses that identify nothing (loopback, unspecified, multicast, link-local such
    # as ufw's fe80::/10, broadcast masks) and the documentation ranges. A link-local address built
    # from a MAC (EUI-64) still loses that MAC: build_map replaces its interface identifier.
    return (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or str(ip).startswith("255.")
            or ip in ipaddress.ip_network("192.0.2.0/24") or ip in ipaddress.ip_network("198.51.100.0/24")
            or ip in ipaddress.ip_network("203.0.113.0/24") or (ip.version == 6 and ip in ipaddress.ip_network("2001:db8::/32")))


def ipv6_in(text):
    """Every valid IPv6 address in text, as written there."""
    return {m.split("%")[0] for m in IPV6_CANDIDATE.findall(text) if as_ip(m) is not None and as_ip(m).version == 6}


def addresses_in(text):
    return {m for m in IPV4.findall(text) if as_ip(m) is not None} | ipv6_in(text)


def hosts_in(text):
    """URL hosts in text, split into names and addresses (an IPv6 literal loses its brackets)."""
    names, ips = set(), set()
    for h in URL_HOST.findall(hide_placeholders(text)):
        h = h.strip("[]")
        (ips if as_ip(h) is not None else names).add(h)
    return names, ips


def proxy_hosts(text):
    """Hosts in `KEY=value` or `key: value` proxy settings that are written without a scheme."""
    names, ips = set(), set()
    for m in re.finditer(r"(?im)^\s*[\w.-]*proxy[\w.-]*\s*[=:]\s*[\"']?([^\"'\s]+)", text):
        v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", m.group(1), flags=re.I).split("@")[-1]
        host = v.split("/")[0]
        host = host.strip("[]").rsplit(":", 1)[0] if not host.startswith("[") else host[1:].split("]")[0]
        if host:
            (ips if as_ip(host) is not None else names).add(host)
    return names, ips


def discover():
    """The identifiers of this machine and its network. Kept in memory only, never written."""
    names, domains, ips, macs, users, blobs = set(), set(), set(), set(), {}, set()
    names.update(text_of("/etc/hostname").split())
    names.add(os.uname().nodename)
    for line in text_of("/etc/hosts").splitlines():
        parts = line.split("#")[0].split()
        if len(parts) > 1:
            if not keep_ip(parts[0]):
                ips.add(parts[0])
            names.update(parts[1:])
    for p in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        for line in text_of(p).splitlines():
            parts = line.split()
            if parts and parts[0] in ("search", "domain"):
                domains.update(parts[1:])
            if parts and parts[0] == "nameserver" and len(parts) > 1:
                ips.add(parts[1])
    for cmd in (["ip", "-o", "addr"], ["ip", "route"], ["ip", "-6", "route"], ["ip", "-o", "link"], ["ip", "neigh"],
                ["ip", "-6", "neigh"]):
        try:
            t = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            t = ""
        ips.update(addresses_in(t))
        macs.update(MAC.findall(t))
    lease_dir = "/run/systemd/netif/leases"
    if os.path.isdir(lease_dir):
        for f in os.listdir(lease_dir):
            for line in text_of(os.path.join(lease_dir, f)).splitlines():
                k, _, v = line.partition("=")
                if k in ("DOMAINNAME", "HOSTNAME"):
                    (domains if k == "DOMAINNAME" else names).update(v.split())
                ips.update(addresses_in(v))
    texts = []
    if os.path.isdir("/etc/netplan"):
        texts += [text_of(os.path.join("/etc/netplan", f)) for f in os.listdir("/etc/netplan")]
    for t in texts:
        ips.update(addresses_in(t))
        macs.update(MAC.findall(t))
    # Every place a mirror or proxy can be named: apt's sources and configuration, the Pro client's
    # configuration, and the system-wide environment.
    sources = ["/etc/apt/sources.list"]
    if os.path.isdir("/etc/apt/sources.list.d"):
        sources += [os.path.join("/etc/apt/sources.list.d", f) for f in os.listdir("/etc/apt/sources.list.d")]
    hosted = [text_of(p) for p in sources + ["/etc/ubuntu-advantage/uaclient.conf", "/etc/environment"]]
    try:
        hosted.append(subprocess.run(["apt-config", "dump"], capture_output=True, text=True, timeout=20).stdout)
    except (OSError, subprocess.SubprocessError):
        pass
    for t in hosted:
        for n, i in (hosts_in(t), proxy_hosts(t)):
            names.update(n)
            ips.update(i)
    for line in text_of("/etc/passwd").splitlines():
        f = line.split(":")
        if len(f) >= 7 and f[2].isdigit() and 1000 <= int(f[2]) < 60000:
            users[f[0]] = f"user{len(users) + 1}"
    if os.path.isdir("/etc/ssh"):
        for f in os.listdir("/etc/ssh"):
            if f.startswith("ssh_host_") and f.endswith(".pub"):
                parts = text_of(os.path.join("/etc/ssh", f)).split()
                if len(parts) > 1:
                    blobs.add(parts[1])
    machine_ids = {text_of(p).strip() for p in ("/etc/machine-id", "/var/lib/dbus/machine-id")} - {""}
    return names, domains, ips, macs, users, blobs, machine_ids


# Boundaries: a value ends where no letter or digit follows. "_", "-" and "." are boundaries, so
# apt's list file names (`mirror.lan_ubuntu_dists_…`, `192.0.2.10_ubuntu_…`) are caught. The leak
# check uses the same rule, so a value it would report is always one the replacement handled.
def name_rx(v):
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(v) + r"(?![A-Za-z0-9])", re.I)


def label_rx(v):
    """A DNS domain as whole labels only: `internal` in `x.internal`, never in `internal-sftp`."""
    return re.compile(r"(?<![A-Za-z0-9-])" + re.escape(v) + r"(?![A-Za-z0-9-])", re.I)


def eui64(mac):
    """The IPv6 interface identifier a MAC gives (RFC 4291), as `ip` prints it: 5054:ff:fe12:3456."""
    b = [int(x, 16) for x in mac.split(":")]
    b[0] ^= 2
    return ":".join(f"{g:x}" for g in ((b[0] << 8) | b[1], (b[2] << 8) | 0xFF, (0xFE << 8) | b[3], (b[4] << 8) | b[5]))


def ip_rx(v):
    if ":" in v:
        # Also before ":<port>_", as in apt's list name for a source like http://[fd00::9]:3142/.
        return re.compile(r"(?<![0-9A-Fa-f:])" + re.escape(v) + r"(?:(?![0-9A-Fa-f:])|(?=:[0-9]+_))", re.I)
    return re.compile(r"(?<![0-9.])" + re.escape(v) + r"(?![0-9]|\.[0-9])")


def build_map():
    """(regex, replacement, kind, original) for every discovered identifier."""
    names, domains, ips, macs, users, blobs, machine_ids = discover()
    rep = []
    own = {o.lower() for o in ({os.uname().nodename} | set(text_of("/etc/hostname").split()))}
    own_short = {o.split(".")[0] for o in own}
    seen_ips = {}

    def add_ip(ip):
        ip = ip.strip("[]").split("%")[0]
        if keep_ip(ip) or ip.lower() in seen_ips:
            return
        n = len(seen_ips) + 1
        new = f"192.0.2.{min(n, 254)}" if ":" not in ip else f"2001:db8::{n:x}"
        seen_ips[ip.lower()] = new
        rep.append((ip_rx(ip), new, "address", ip))
        parsed = as_ip(ip)
        if parsed is not None and parsed.version == 6:
            # The same address written another way (expanded, or compressed differently).
            for alt in {parsed.compressed, parsed.exploded} - {ip}:
                rep.append((ip_rx(alt), new, "address", alt))

    for ip in sorted(ips, key=len, reverse=True):
        add_ip(ip)
    other = 0
    for name in sorted(names, key=len, reverse=True):
        low = name.lower().rstrip(".")
        if as_ip(low) is not None:
            add_ip(low)
            continue
        if len(low) < 3 or low in GENERIC or PUBLIC_HOSTS.search(low):
            continue
        if low in own or low.split(".")[0] in own_short:
            new = "vm-01.example.lan" if "." in low else "vm-01"
        else:
            other += 1
            new = f"host-{other}.example.lan"
        rep.append((name_rx(name.rstrip(".")), new, "hostname", name.rstrip(".")))
    for d in sorted(domains, key=len, reverse=True):
        # systemd-resolved writes "search ." when there is no search domain: the root names nothing, and
        # replacing it would rewrite every full stop that stands alone.
        if not d.strip(".") or d.lower() in GENERIC or PUBLIC_HOSTS.search(d.lower()):
            continue
        rep.append((label_rx(d), "example.lan", "domain", d))
    for i, mac in enumerate(sorted(macs)):
        if mac.lower() in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        new_mac = f"02:00:00:00:00:{i + 1:02x}"
        rep.append((re.compile(re.escape(mac), re.I), new_mac, "mac", mac))
        # The same MAC inside an EUI-64 IPv6 address (fe80::5054:ff:fe12:3456): only its interface
        # identifier is replaced, so the link-local prefix stays.
        iid = eui64(mac)
        rep.append((re.compile(r"(?<=:)" + re.escape(iid) + r"(?![0-9A-Fa-f:]|:[0-9A-Fa-f])", re.I), eui64(new_mac), "mac", iid))
    for u, new in users.items():
        if u.lower() not in GENERIC:
            rep.append((name_rx(u), new, "user", u))
    for b in blobs:
        rep.append((re.compile(re.escape(b)), "AAAA-ssh-host-key-removed", "ssh_host_key", b))
    for mid in machine_ids:
        rep.append((re.compile(re.escape(mid), re.I), "0" * 32, "machine_id", mid))
    # Discovered IPv6 addresses by value, so any other spelling of one is found too.
    v6 = {as_ip(k): v for k, v in seen_ips.items() if ":" in k}
    return rep, v6


def v6_respell(text, v6):
    """Replaces any spelling of a discovered IPv6 address. Returns (text, count)."""
    n = 0

    def sub(m):
        nonlocal n
        ip = as_ip(m.group(1))
        if ip is not None and ip in v6:
            n += 1
            return v6[ip]
        return m.group(0)
    return IPV6_CANDIDATE.sub(sub, text), n


def tsv_version_columns(fn, text):
    if fn in VERSION_COLUMNS:
        return VERSION_COLUMNS[fn]
    if fn.endswith(".tsv"):
        header = text.split("\n", 1)[0].split("\t")
        return {i for i, h in enumerate(header) if "version" in h.lower()}
    return set()


def generic_network(text):
    """In network files, any address nobody told us about."""
    n = 0

    def a_network(m, v6=False):
        """A short-prefix network literal (`192.168.0.0/16`, `fe80::/10` in ufw's rules) is kept."""
        pm = re.match(r"/(\d{1,3})", m.string[m.end():])
        if not pm or int(pm.group(1)) > 16:
            return False
        try:
            ipaddress.ip_network(m.group(1).split("%")[0] + "/" + pm.group(1), strict=True)
            return True
        except ValueError:
            return False

    def v4(m):
        nonlocal n
        if keep_ip(m.group(1)) or a_network(m):
            return m.group(0)
        n += 1
        return "192.0.2.250"

    def v6(m):
        nonlocal n
        cand = m.group(1)
        ip = as_ip(cand)
        if ip is None or ip.version != 6 or keep_ip(cand) or a_network(m, True):
            return m.group(0)
        n += 1
        return "2001:db8::fa"

    text = IPV4.sub(v4, text)
    text = IPV6_CANDIDATE.sub(v6, text)
    text, k = MAC.subn("02:00:00:00:00:fa", text)
    return text, n + k


def sanitise(root, skip_dirs):
    rep, v6 = build_map()
    counts = Counter()
    files = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        if any(rel == s or rel.startswith(s + os.sep) for s in skip_dirs):
            continue
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            try:
                raw = slurp(path)
            except OSError:
                continue
            if b"\0" in raw[:4096]:
                continue
            text = raw.decode("utf-8", "surrogateescape")
            orig = text
            text, n = USERINFO.subn(r"\1<redacted>@", hide_placeholders(text))
            text = show_placeholders(text)
            counts["url_credentials"] += n
            vcols = tsv_version_columns(fn, text)

            def apply(t, with_addresses=True):
                for rx, new, kind, _orig in rep:
                    if kind == "address" and not with_addresses:
                        continue
                    t, k = rx.subn(new, t)
                    counts[kind] += k
                return t

            if vcols:
                # Version columns keep their dotted quads; every other cell is fully replaced.
                lines = []
                for line in text.split("\n"):
                    cells = line.split("\t")
                    cells = [apply(c, i not in vcols) for i, c in enumerate(cells)]
                    lines.append("\t".join(cells))
                text = "\n".join(lines)
            else:
                text = apply(text)
            text, k = v6_respell(text, v6)
            counts["address"] += k
            if fn in ("passwd", "group") or fn.startswith(("passwd", "group")):
                lines = []
                for line in text.splitlines():
                    f = line.split(":")
                    if fn.startswith("passwd") and len(f) >= 7 and f[2].isdigit() and 1000 <= int(f[2]) < 60000:
                        f[4] = ""
                        counts["gecos"] += 1
                    lines.append(":".join(f))
                text = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
            low = fn.lower() + " " + rel.lower()
            if any(k in low for k in NETWORK_FILES):
                text, k = generic_network(text)
                counts["address_generic"] += k
            if text != orig:
                files += 1
                with open(path, "wb") as f:
                    f.write(text.encode("utf-8", "surrogateescape"))
    with open(os.path.join(root, "meta/sanitise-report.txt"), "w") as f:
        f.write("Replacements made (counts only; the originals are never written):\n")
        for k, v in sorted(counts.items()):
            f.write(f"  {k}: {v}\n")
        f.write(f"files changed: {files}\n")
        f.write(f"identifiers discovered: {len(rep)}\n")


def check(root):
    """The leak check, run last over every file. Each discovered value is searched for as text:
    case-insensitively, anywhere, except that a letter or digit right before or after it means a
    longer token (`kvm1` is not the host `vm1`, `10.0.0.12` is not `10.0.0.1`). So it does not
    share the replacement patterns' boundaries. Hits in Canonical's feed data and in version
    columns are listed but not fatal: they cannot come from this VM."""
    rep, v6 = build_map()
    probes = []
    for _rx, _new, kind, orig in rep:
        if kind == "domain":
            probes.append((kind, label_rx(orig)))  # the same whole-label rule as the replacement
        else:
            probes.append((kind, re.compile(r"(?<![A-Za-z0-9])" + re.escape(orig) + r"(?![A-Za-z0-9])", re.I)))
    fatal, warn = [], []
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            try:
                raw = slurp(path)
            except OSError:
                continue
            text = raw.decode("utf-8", "replace")
            vcols = tsv_version_columns(fn, text)
            if any(as_ip(c) in v6 for c in IPV6_CANDIDATE.findall(text)):
                (warn if rel.startswith("feeds" + os.sep) else fatal).append(f"{rel} (address)")
            for kind, rx in probes:
                m = rx.search(text)
                if not m:
                    continue
                benign = rel.startswith("feeds" + os.sep)
                if not benign and vcols and kind == "address":
                    # Only version cells hold it?
                    benign = all(i in vcols for line in text.split("\n")
                                 for i, c in enumerate(line.split("\t")) if rx.search(c))
                (warn if benign else fatal).append(f"{rel} ({kind})")
    with open(os.path.join(root, "meta/leak-check.txt"), "w") as f:
        f.write(f"values searched for: {len(probes)} (the values themselves are never written)\n")
        f.write("files still holding a discovered value: " + (", ".join(sorted(set(fatal))) or "none") + "\n")
        f.write("in Canonical's data or a version column only (not from this VM): " + (", ".join(sorted(set(warn))) or "none") + "\n")
    if fatal:
        print("leak check: " + ", ".join(sorted(set(fatal))), file=sys.stderr)
        sys.exit(3)


# ------------------------------------------------------------------ summary
def human(n):
    if n is None:
        return "?"
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def top(c, n=8):
    if not c:
        return "none"
    items = sorted(c.items(), key=lambda kv: -kv[1])[:n]
    return ", ".join(f"`{k}` {v}" for k, v in items)


def read(path, limit=4000):
    t = text_of(path)
    return t[:limit] if t else ""


def summary(root, date, runtime):
    o = load(os.path.join(root, "feeds/osv/measure.json"), {}) or {}
    v = load(os.path.join(root, "feeds/vex/measure.json"), {}) or {}
    oh = read(os.path.join(root, "meta/download-osv.txt"), 2000).strip()
    vh = read(os.path.join(root, "meta/download-vex.txt"), 2000).strip()
    osr = dict(l.split("=", 1) for l in read(os.path.join(root, "host/os-release")).splitlines() if "=" in l)
    L = []
    w = L.append
    w(f"# UB-SPIKE results ({date})\n")
    w(f"Collected by `script/ub-spike/collect.sh` on {date} (UTC), in {runtime} s. Host: "
      f"`{osr.get('PRETTY_NAME', '?').strip(chr(34))}`, "
      f"kernel `{read(os.path.join(root, 'host/uname-r')).strip()}`.\n")
    w("Every number below was measured by the script, streaming each archive with Python's `tarfile` and `lzma` "
      "(nothing unpacked to disk). Hostnames and addresses were replaced (`meta/sanitise-report.txt`), and the leak check passed (`meta/leak-check.txt`).\n")
    w("## UB-S01: Measurements\n")
    w("| What | Result | How measured |\n|---|---|---|")
    if o:
        lim = o.get("limits", LIMITS)
        lg = (o.get("largest") or [{}])[0]
        lk = (o.get("largest_kernel_2604") or [{}])
        lk = lk[0] if lk else {}
        flags = []
        if o.get("compressed_bytes", 0) > lim["archive"]:
            flags.append("archive over 512 MiB")
        if lg.get("bytes", 0) > lim["record"]:
            flags.append(f"{sum(1 for x in o.get('largest', []) if x['bytes'] > lim['record'])}+ records over 2 MiB")
        if o.get("records", 0) > lim["records"]:
            flags.append("over a million records")
        if o.get("json_bytes", 0) > lim["json"]:
            flags.append("over 8 GiB of JSON")
        lay = o.get("layout", {})
        w(f"| `osv-all.tar.xz`: sizes, layout, records, largest | {human(o.get('compressed_bytes'))} compressed "
          f"({o.get('compressed_bytes')} B), {human(o.get('decompressed_bytes'))} decompressed; "
          f"{o.get('records')} JSON records ({o.get('unparseable_json')} unparseable), {human(o.get('json_bytes'))} of JSON; "
          f"{o.get('one_file_per_record')}; members by type {top(lay.get('members'))}; top directories {top(lay.get('top'), 6)}; "
          f"largest record `{lg.get('id')}` {human(lg.get('bytes'))}; largest 26.04 kernel record `{lk.get('id', 'none')}` {human(lk.get('bytes')) if lk else ''}. "
          f"Against P2-S10's limits: {'; '.join(flags) if flags else 'all within'} | `meta/download-osv.txt`, `feeds/osv/measure.json` |")
        ep = o.get("ecosystem_prefixes", {})
        er = o.get("ecosystem_records", {})
        pf = o.get("prefixes", {})
        tot = sum(pf.values()) or 1
        share = ", ".join(f"`{k}` {n} ({100 * n / tot:.1f}%)" for k, n in sorted(pf.items(), key=lambda kv: -kv[1]))
        w(f"| Records per ecosystem; UBUNTU-CVE / USN / LSN shares | `{REL}` {er.get(REL, 0)} records ({top(ep.get(REL))}); "
          f"`{PRO}` {er.get(PRO, 0)} records ({top(ep.get(PRO))}). Whole archive: {share}. Withdrawn: {o.get('withdrawn')}. "
          f"Newest `modified`: {o.get('newest_modified')} | `feeds/osv/measure.json` (`ecosystem_records`, `ecosystem_prefixes`, `prefixes`) |")
        p = o.get("pro_2604", {})
        w(f"| Pro fixes' pockets (purl `distro`) | `{PRO}`: {p.get('records', 0)} records, {p.get('records_with_pro_only_fix', 0)} with a Pro-only fix; "
          f"`distro` values {top(p.get('purl_distro'))}; `availability` {top(p.get('availability'))}. All Pro releases' pockets: "
          f"{top(o.get('pro_any_release_distro'))} | each `affected[].package.purl` under `{PRO}` |")
    else:
        w("| `osv-all.tar.xz` | not measured: see `meta/errors.log` | |")
    if v:
        vl = (v.get("largest") or [{}])[0]
        words = ", ".join("`%s`/%s %s" % (x["key"][0], x["key"][1], x["count"]) for x in (v.get("status_words_in_notes") or [])[:12])
        w(f"| `vex-all.tar.xz`: sizes, entries, largest | {human(v.get('compressed_bytes'))} compressed ({v.get('compressed_bytes')} B), "
          f"{human(v.get('decompressed_bytes'))} decompressed; {v.get('documents')} JSON documents ({v.get('unparseable_json')} unparseable); "
          f"members {top(v.get('layout', {}).get('members'))}; top directories {top(v.get('layout', {}).get('top'), 6)}; "
          f"largest `{vl.get('member')}` {human(vl.get('bytes'))} | `meta/download-vex.txt`, `feeds/vex/measure.json` |")
        w(f"| VEX document shape (evidence for the two deciding questions) | Document keys {top(v.get('document_keys'), 12)}. "
          f"Statuses {top(v.get('statuses'))}. Product keys {top(v.get('product_keys'))}. purl types {top(v.get('purl_types'))}; "
          f"qualifier keys {top(v.get('purl_qualifier_keys'))}; `distro` values {top(v.get('purl_distro_values'))}. "
          f"(1) Release: fields mentioning `resolute` or `26.04`: {top(v.get('paths_mentioning_resolute_or_2604'), 6)}; purl versions: {top(v.get('purl_version_release'))}. "
          f"(2) Source package: see product keys and qualifier keys above, and `feeds/vex/documents/`. "
          f"Status words in notes: {words} | "
          f"`feeds/vex/measure.json` (`key_paths`, `status_and_notes_patterns`); the verdict on each question is written in the PR |")
    else:
        w("| `vex-all.tar.xz` | not measured: see `meta/errors.log` | |")
    lic = sorted(set((o.get("licenses") or []) + (v.get("licenses") or [])))
    w(f"| LICENSE | {'found in the archives: ' + ', '.join(f'`{x}`' for x in lic) if lic else 'no LICENSE inside either archive: fetch it by hand (README)'} | `feeds/*/LICENSE-files/` |")
    w("| Import of the real OSV archive on `main`'s importer: time, peak memory | not measured by this script: done on a throwaway branch in the PR, from the downloaded archive | |\n")
    w("Downloads (status, final URL, redirects, bytes, seconds):\n")
    w("```\nOSV " + oh + "\nVEX " + vh + "\n```\n")
    w("## UB-S02: Fixtures captured\n")
    for k, x in (o.get("fixtures") or {}).items():
        w(f"- OSV `{x['id']}` ({human(x['bytes'])}): {x['why']}")
    for k, why in (o.get("fixtures_not_found") or {}).items():
        w(f"- OSV, **not found**: {why}")
    w(f"- VEX: {len(v.get('saved_documents') or [])} documents in `feeds/vex/documents/` (reasons in `feeds/vex/measure.json`, `saved_documents`)")
    for word, where in sorted((v.get("ubuntu_statuses_found") or {}).items()):
        w(f"- VEX status `{word}`: example kept ({'a 26.04 document' if where == '26.04' else '**only from another release**'})")
    for word in v.get("ubuntu_statuses_not_found") or ([] if v else list(UBUNTU_STATUSES)):
        w(f"- VEX status `{word}`: **not found** in any document")
    w("- ESM versions for the dpkg corpus: " + read(os.path.join(root, "versions/esm-note.txt"), 400).strip())
    w("- Packages and kernel: `host/dpkg-query.tsv` (the agent's format), `host/kernel-installed.tsv`, `host/kernel-archive.tsv`, `host/uname-r`, `host/os-release`")
    w("- Evidence: `evidence/` (pro, livepatch, snaps, apt, needrestart); config facts' sources: `config/`; versions: `versions/compare.tsv`; apt output: `apt/`")
    tp = os.path.join(root, "test-packages")
    w(f"- Test packages step: {'ran; see `test-packages/`' if os.path.isdir(tp) else 'not run (no --with-test-packages)'}\n")
    w("## UB-S03: Confirmations\n")
    nr = load(os.path.join(root, "evidence/needrestart/effective-mode.json"), {}) or {}
    w(f"- needrestart effective mode: `{nr.get('effective', '?')}` (hook passes `-m u`: {nr.get('hook_passes_m_u')})")
    w("- SSH start: " + read(os.path.join(root, "confirm/ssh-socket.txt"), 600).replace("\n", "; "))
    w("- curl and minisign components: " + read(os.path.join(root, "confirm/curl-minisign.txt"), 800).replace("\n", "; "))
    w("- Kernel companions of the running kernel: " + read(os.path.join(root, "confirm/kernel-companions.txt"), 800).replace("\n", "; "))
    w("- Pro public status: " + read(os.path.join(root, "evidence/pro/summary.txt"), 600).replace("\n", "; "))
    w("- Reboot flag writers (static check of maintainer scripts and hooks): " + read(os.path.join(root, "confirm/reboot-required.txt"), 800).replace("\n", "; "))
    w("- Kernel metapackage op-works' Packer build installs: **not gathered here** (it is in op-works)\n")
    w("## Errors\n")
    errs = read(os.path.join(root, "meta/errors.log"), 6000).strip()
    w("```\n" + (errs or "none") + "\n```")
    with open(os.path.join(root, "summary.md"), "w") as f:
        f.write("\n".join(L) + "\n")


def read_index(path):
    """An apt index file, decompressed whatever apt stored it as."""
    if path.endswith((".lz4", ".zst")):
        return subprocess.run(["/usr/lib/apt/apt-helper", "cat-file", path], capture_output=True, check=True).stdout
    if path.endswith(".gz"):
        return slurp(path, opener=gzip.open)
    if path.endswith(".xz"):
        return slurp(path, opener=lzma.open)
    if path.endswith(".bz2"):
        return slurp(path, opener=bz2.open)
    return slurp(path)


def trim_index(src, dst, keep):
    """Keeps the stanzas of `keep` packages and five others from an apt index file."""
    raw = read_index(src).decode("utf-8", "replace")
    stanzas = [s for s in raw.split("\n\n") if s.strip()]
    kept = [s for s in stanzas if re.search(r"^Package: (" + "|".join(map(re.escape, keep)) + r")$", s, re.M)] if keep else []
    others = [s for s in stanzas if s not in kept][:5]
    with open(dst, "w") as f:
        f.write(f"# trimmed by ub-spike: {len(kept) + len(others)} of {len(stanzas)} stanzas, {len(raw)} bytes originally\n")
        f.write("\n\n".join(kept + others) + "\n")


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "osv":
        osv(*args)
    elif cmd == "vex":
        vex(*args)
    elif cmd == "aptlists":
        apt_lists(*args)
    elif cmd == "versions":
        versions(*args)
    elif cmd == "needrestart":
        needrestart(*args)
    elif cmd == "redact-json":
        redact_json(*args)
    elif cmd == "sanitise":
        sanitise(args[0], args[1:])
    elif cmd == "check":
        check(*args)
    elif cmd == "summary":
        summary(*args)
    elif cmd == "trim-index":
        trim_index(args[0], args[1], args[2:])
    else:
        sys.exit(f"unknown command {cmd}")


if __name__ == "__main__":
    main()
PYEOF

pyrun() { python3 -I "$PY/ubspike.py" "$@"; }

# ---------------------------------------------------------------------------------------------
# 1. Feeds (UB-S01, UB-S02 OSV and VEX). The only network access of a default run.
# ---------------------------------------------------------------------------------------------
fetch() { # fetch URL DEST INFOFILE HEADERFILE
  # The size is capped twice: by curl, and by the shell's file size limit (512-byte blocks in a
  # POSIX shell), which also bounds wget.
  (
    ulimit -f $((MAX_DOWNLOAD_KIB * 2)) 2>/dev/null
    if [ "$FETCH" = curl ]; then
      curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsS -L --max-redirs 3 --retry 2 \
        --max-filesize $((MAX_DOWNLOAD_KIB * 1024)) \
        -D "$4" -o "$2" -w '%{http_code} %{url_effective} redirects=%{num_redirects} bytes=%{size_download} seconds=%{time_total}\n' \
        "$1" > "$3"
    else
      # wget's --https-only does not cover redirects outside recursive mode, so redirects are
      # refused altogether: a redirect fails the download, and curl is needed then.
      wget --https-only --secure-protocol=TLSv1_2 --max-redirect=0 --tries=3 -S -O "$2" "$1" 2> "$4" &&
        printf 'wget %s bytes=%s (no redirect followed)\n' "$1" "$(wc -c < "$2")" > "$3"
    fi
  )
}

feed() { # feed osv|vex URL LOCALFILE
  feed_dir="$R/feeds/$1"
  if [ -n "$3" ]; then
    feed_file=$3 # read in place: no copy, nothing to fit in /var/tmp
    printf 'local file %s (not downloaded)\n' "$(basename "$3")" > "$R/meta/download-$1.txt"
  else
    feed_file="$DL/$1-all.tar.xz"
    say "downloading $2"
    if ! fetch "$2" "$feed_file" "$R/meta/download-$1.txt" "$R/meta/headers-$1.txt"; then
      note_error "download of $2 failed (over $((MAX_DOWNLOAD_KIB / 1024)) MiB, a redirect wget refused, or a network error; meta/headers-$1.txt)"
      rm -f "$feed_file"
      return 0
    fi
  fi
  sha256sum "$feed_file" | awk '{print $1}' > "$feed_dir/sha256.txt"
  xz -lv "$feed_file" > "$feed_dir/xz-list.txt" 2>&1 || note_error "xz -l failed on $1"
  say "measuring $1 (streaming; a few minutes)"
  t0=$(date +%s)
  if [ "$1" = osv ]; then
    pyrun osv "$feed_file" "$feed_dir" 2> "$feed_dir/analyser.log" || note_error "osv analyser failed (feeds/osv/analyser.log)"
  else
    pyrun vex "$feed_file" "$feed_dir" "$R/feeds/osv/fixture-ids.txt" 2> "$feed_dir/analyser.log" || note_error "vex analyser failed (feeds/vex/analyser.log)"
  fi
  printf '%s\n' "$(( $(date +%s) - t0 ))" > "$feed_dir/analyse-seconds.txt"
}

feed osv "$OSV_URL" "$OSV_FILE"
feed vex "$VEX_URL" "$VEX_FILE"

# ---------------------------------------------------------------------------------------------
# 2. Packages, kernel, os-release (UB-S02 "Packages and kernel", UB-S03 kernel names).
# ---------------------------------------------------------------------------------------------
say "reading packages, kernel and os-release"
H="$R/host"
copyf /etc/os-release "$H/os-release"
copyf /usr/lib/os-release "$H/usr-lib-os-release"
cap "$H/uname-r" uname -r
cap "$H/uname-m" uname -m
# The agent's own command (agent/src/packages), unchanged.
dpkg-query --show --showformat='${db:Status-Status}\t${Package}\t${Architecture}\t${Version}\t${source:Package}\n' \
  > "$H/dpkg-query.tsv" 2>> "$ERRORS" || note_error "dpkg-query failed"
awk -F '\t' '$5 == "linux" || $5 == "linux-signed" || $5 == "linux-meta" || $2 ~ /^linux-/' "$H/dpkg-query.tsv" > "$H/kernel-installed.tsv"
pyrun aptlists "$H" 2>> "$ERRORS" || note_error "reading apt lists failed"
cap "$H/apt-lists.txt" ls -l /var/lib/apt/lists
KREL=$(uname -r)
{
  echo "running release: $KREL"
  # dpkg knows the modules by their merged path, /usr/lib/modules.
  echo "owners of /usr/lib/modules/$KREL and /boot/vmlinuz-$KREL:"
  dpkg-query -S "/usr/lib/modules/$KREL" "/boot/vmlinuz-$KREL" 2>&1 | sed 's/^/  /'
  echo "installed packages named after the running release:"
  awk -F '\t' -v r="$KREL" 'index($2, r) {print "  " $2 " (source " $5 ", " $4 ")"}' "$H/dpkg-query.tsv"
  echo "archive binaries named after the running release (source linux, linux-signed, linux-meta):"
  awk -F '\t' -v r="$KREL" 'NR > 1 && index($1, r) {print "  " $1 " (source " $3 ")"}' "$H/kernel-archive.tsv" | sort -u
  echo "kernel metapackages installed:"
  awk -F '\t' '$5 == "linux-meta" {print "  " $2 " " $4}' "$H/dpkg-query.tsv"
} > "$R/confirm/kernel-companions.txt" 2>&1

# ---------------------------------------------------------------------------------------------
# 3. Evidence sources (UB-S02 "Evidence sources", UB-S03 Pro paths).
# ---------------------------------------------------------------------------------------------
say "reading evidence sources"
E="$R/evidence"
mkdir -p "$E/pro" "$E/livepatch" "$E/snaps" "$E/apt" "$E/needrestart"
# Ubuntu Pro: the public status file only. private/ is never listed or opened; only its own mode.
UA=/var/lib/ubuntu-advantage
if [ -f "$UA/status.json" ]; then pyrun redact-json "$UA/status.json" "$E/pro/status.json"
else echo "absent: $UA/status.json" > "$E/pro/status.json.absent"; fi
{
  printf 'public status file: %s (%s)\n' "$UA/status.json" "$([ -f "$UA/status.json" ] && echo present || echo absent)"
  printf 'private directory (never opened): %s, ' "$UA/private"
  if [ -d "$UA/private" ]; then stat -c 'mode %a owner %U:%G' "$UA/private"; else echo absent; fi
  printf 'attached in status.json: '
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("attached"))' "$E/pro/status.json" 2>/dev/null || echo unknown
} > "$E/pro/summary.txt"
if [ -d "$UA" ]; then
  find "$UA" -maxdepth 3 -path "$UA/private" -prune -o -printf '%M %u:%g %8s %p\n' > "$E/pro/files.txt" 2>> "$ERRORS"
fi
find /run/ubuntu-advantage -maxdepth 2 -printf '%M %u:%g %8s %p\n' > "$E/pro/run-files.txt" 2>&1 || true
copyf /etc/ubuntu-advantage/uaclient.conf "$E/pro/uaclient.conf"
if command -v pro >/dev/null 2>&1; then
  cap "$E/pro/pro-version.txt" pro version
  cap "$E/pro/is-attached.json" isolated pro api u.pro.status.is_attached.v1
else echo "pro is not installed" > "$E/pro/pro-version.txt"; fi
# shellcheck disable=SC2016
cap "$E/pro/dpkg-status.txt" dpkg-query -W -f='${Package} ${Version} ${db:Status-Status}\n' ubuntu-pro-client ubuntu-advantage-tools

# Livepatch.
LP=""
for c in /snap/bin/canonical-livepatch /usr/bin/canonical-livepatch; do [ -x "$c" ] && LP=$c; done
if [ -n "$LP" ]; then
  cap "$E/livepatch/status.json" isolated "$LP" status --format json
  cap "$E/livepatch/status.txt" isolated "$LP" status
else echo "canonical-livepatch is not installed" > "$E/livepatch/status.txt"; fi
cap "$E/livepatch/systemctl-show.txt" systemctl show --no-pager --property=LoadState,ActiveState,UnitFileState -- snap.canonical-livepatch.canonical-livepatchd.service

# Snaps (snapd's state.json holds credentials and is never copied).
if command -v snap >/dev/null 2>&1; then
  cap "$E/snaps/snap-list.txt" snap list
  cap "$E/snaps/snap-list-all.txt" snap list --all
else echo "snap is not installed" > "$E/snaps/snap-list.txt"; fi
cap "$E/snaps/var-lib-snapd-snaps.txt" ls -l /var/lib/snapd/snaps
cap "$E/snaps/systemctl-show.txt" systemctl show --no-pager --property=LoadState,ActiveState,UnitFileState -- snapd.service snapd.socket

# apt sources (deb822 and one-line), never auth.conf.
copyf /etc/apt/sources.list "$E/apt/sources.list"
mkdir -p "$E/apt/sources.list.d"
for f in /etc/apt/sources.list.d/*; do [ -f "$f" ] && copyf "$f" "$E/apt/sources.list.d/$(basename "$f")"; done
cap "$E/apt/keyrings.txt" ls -l /etc/apt/keyrings /etc/apt/trusted.gpg.d /usr/share/keyrings

# needrestart: the files, and the effective mode by ADR 0036 section 8's order.
copyf /etc/needrestart/needrestart.conf "$E/needrestart/needrestart.conf"
mkdir -p "$E/needrestart/conf.d"
for f in /etc/needrestart/conf.d/*; do [ -f "$f" ] && copyf "$f" "$E/needrestart/conf.d/$(basename "$f")"; done
copyf /etc/apt/apt.conf.d/99needrestart "$E/needrestart/99needrestart"
# shellcheck disable=SC2016
cap "$E/needrestart/dpkg-status.txt" dpkg-query -W -f='${Package} ${Version} ${db:Status-Status}\n' needrestart
pyrun needrestart "$R" 2>> "$ERRORS" || note_error "needrestart mode failed"

# ---------------------------------------------------------------------------------------------
# 4. The existing config facts' sources (UB-S02), SSH socket (UB-S03), reboot flag (UB-S03).
# ---------------------------------------------------------------------------------------------
say "reading the config facts' sources"
C="$R/config"
SSHD=""
for c in /usr/sbin/sshd /sbin/sshd; do [ -x "$c" ] && SSHD=$c && break; done
if [ -n "$SSHD" ]; then cap "$C/sshd-T.txt" "$SSHD" -T
else echo "sshd is not installed" > "$C/sshd-T.txt"; fi
for f in /etc/login.defs /etc/default/useradd /etc/pam.d/common-password /etc/security/pwquality.conf \
         /etc/passwd /etc/group /etc/ufw/ufw.conf /etc/default/ufw; do
  copyf "$f" "$C/files$f"
done
for d in /etc/security/pwquality.conf.d /etc/ssh/sshd_config.d; do
  if [ -d "$d" ]; then for f in "$d"/*; do [ -f "$f" ] && copyf "$f" "$C/files$f"; done; fi
done
copyf /etc/ssh/sshd_config "$C/files/etc/ssh/sshd_config"
if [ -d /etc/ufw ]; then for f in /etc/ufw/*.rules /etc/ufw/*.init; do [ -f "$f" ] && copyf "$f" "$C/files$f"; done; fi
cap "$C/apt-config-dump.txt" apt-config dump
cap "$C/apt-config-dump-unattended-off.txt" apt-config -o APT::Periodic::Unattended-Upgrade=0 dump
cap "$C/apt-periodic-files.txt" grep -r . /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/50unattended-upgrades
# The agent's own systemctl show (agent/src/facts/systemd.rs) and is-enabled for the units it reads.
UNITS="ssh.service ssh.socket sshd.service ufw.service firewalld.service nftables.service netfilter-persistent.service unattended-upgrades.service apparmor.service"
# shellcheck disable=SC2086
cap "$C/systemctl-show.txt" systemctl show --no-pager --property=LoadState,ActiveState,UnitFileState -- $UNITS
for u in $UNITS; do printf '%s %s\n' "$u" "$(systemctl is-enabled "$u" 2>&1)"; done > "$C/systemctl-is-enabled.txt"
cap "$C/systemctl-show-ssh-socket.txt" systemctl show --no-pager --property=Listen,Triggers,TriggeredBy,Accept -- ssh.socket ssh.service
cap "$C/systemctl-list-unit-files.txt" systemctl list-unit-files --type=service --plain --no-legend --no-pager --full
if command -v ufw >/dev/null 2>&1; then cap "$C/ufw-status.txt" ufw status verbose; fi
if command -v nft >/dev/null 2>&1; then cap "$C/nft-list-ruleset.txt" nft list ruleset; fi
{
  for f in /etc/sudoers /etc/sudoers.d /etc/sudoers.d/* /usr/bin/sudo /usr/bin/sudo-rs /usr/bin/sudo.ws /usr/lib/cargo/bin/sudo; do
    [ -e "$f" ] || [ -L "$f" ] && stat -c '%a %U:%G %F %N' "$f"
  done
  printf 'sudo resolves to: %s\n' "$(readlink -f "$(command -v sudo 2>/dev/null || echo /nonexistent)")"
  dpkg-query -W -f='${Package} ${Version} ${db:Status-Status}\n' sudo sudo-rs 2>&1
  update-alternatives --query sudo 2>&1 | sed -n '1,12p'
} > "$C/sudoers-permissions.txt" 2>&1

{
  printf 'ssh.service is-enabled: %s; ssh.socket is-enabled: %s; ' "$(systemctl is-enabled ssh.service 2>&1)" "$(systemctl is-enabled ssh.socket 2>&1)"
  printf 'ssh.socket active: %s; ssh.service active: %s\n' "$(systemctl is-active ssh.socket 2>&1)" "$(systemctl is-active ssh.service 2>&1)"
  if [ -f /lib/systemd/system/ssh.socket ] || [ -f /usr/lib/systemd/system/ssh.socket ]; then echo "ssh.socket unit file shipped: yes"; else echo "ssh.socket unit file shipped: no"; fi
  for f in /etc/systemd/system/sockets.target.wants/*ssh*; do [ -e "$f" ] && echo "sockets.target.wants: $(basename "$f")"; done
} > "$R/confirm/ssh-socket.txt" 2>&1

# Reboot flag: today's state, and which hooks and maintainer scripts write it (a static check;
# whether an upgrade really writes it is a by-hand step, README).
{
  printf '/run/reboot-required: %s\n' "$([ -e /run/reboot-required ] && echo present || echo absent)"
  [ -e /run/reboot-required.pkgs ] && sed 's/^/  pkgs: /' /run/reboot-required.pkgs
  printf 'update-notifier hook: %s\n' "$([ -x /usr/share/update-notifier/notify-reboot-required ] && echo present || echo absent)"
  echo "kernel postinst.d hooks:"; for f in /etc/kernel/postinst.d/*; do [ -e "$f" ] && echo "  $(basename "$f")"; done
  echo "maintainer scripts naming reboot-required:"
  grep -l 'reboot-required' /var/lib/dpkg/info/*.postinst /etc/kernel/postinst.d/* 2>/dev/null | sed 's/^/  /'
} > "$R/confirm/reboot-required.txt" 2>&1

# ---------------------------------------------------------------------------------------------
# 5. apt output (UB-S02 "apt output"), curl and minisign (UB-S03).
# ---------------------------------------------------------------------------------------------
apt_outputs() { # apt_outputs DIR
  mkdir -p "$1"
  wait_apt_idle
  # The agent's pending check (agent/src/tasks/apply_updates/apt.rs PENDING_ARGS), plus the lock wait.
  # shellcheck disable=SC2086
  cap "$1/apt-get-simulate-upgrade.txt" apt-get -q $LOCK --simulate -o APT::Ignore-Hold=true -o APT::Get::Upgrade-Allow-New=true upgrade
  # The agent's upgrade (UPGRADE_ARGS) with --assume-no instead of -y: apt prints its plan, the
  # phasing block included, and stops before changing anything. (The agent waits 300 s for the lock.)
  # shellcheck disable=SC2086
  cap_abort "$1/apt-get-upgrade-assume-no.txt" apt-get -q --assume-no $LOCK -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold -o APT::Get::Upgrade-Allow-New=false --no-remove upgrade
  # The same with phased updates always held back, so the block shows whatever this machine's phase.
  # shellcheck disable=SC2086
  cap "$1/apt-get-simulate-upgrade-never-phased.txt" apt-get -q $LOCK --simulate -o APT::Get::Never-Include-Phased-Updates=true upgrade
  # shellcheck disable=SC2086
  cap_abort "$1/apt-get-upgrade-assume-no-never-phased.txt" apt-get -q --assume-no $LOCK -o APT::Get::Never-Include-Phased-Updates=true --no-remove upgrade
}
say "capturing apt output"
apt_outputs "$R/apt"
cap "$R/apt/apt-cache-policy-curl-minisign.txt" apt-cache policy curl minisign
cap "$R/apt/apt-cache-show-curl-minisign.txt" apt-cache show curl minisign
{
  for p in curl minisign; do
    sec=$(apt-cache show "$p" 2>/dev/null | awk -F': ' '/^Section:/ {print $2; exit}')
    fn=$(apt-cache show "$p" 2>/dev/null | awk -F': ' '/^Filename:/ {print $2; exit}')
    comp=$(printf '%s\n' "$fn" | awk -F/ '{print $2}')
    printf '%s: Section %s, pool component %s (%s)\n' "$p" "${sec:-not found}" "${comp:-not found}" "${fn:-no Filename; are the apt lists empty?}"
  done
} > "$R/confirm/curl-minisign.txt" 2>&1

# ---------------------------------------------------------------------------------------------
# 6. OPTIONAL TEST STEP (--with-test-packages). Changes the VM, then undoes the change.
#    Contacts the Ubuntu archive, download.docker.com (or apt.postgresql.org) and the Snap Store.
# ---------------------------------------------------------------------------------------------

if [ "$WITH_TEST" -eq 1 ]; then
  say "OPTIONAL STEP: adding test packages (they are removed at the end)"
  mkdir -p "$T"
  : > "$T/added.txt"
  : > "$T/planned.txt"
  : > "$T/cleanup.log"
  wait_apt_idle
  TEST_STARTED=1
  dpkg_state > "$T/state-start"
  # shellcheck disable=SC2086
  cap "$T/apt-get-update.txt" apt-get -q $LOCK update
  apt-config dump | grep -i -e GzipIndexes -e CompressionTypes -e 'Acquire::Languages' > "$T/apt-index-settings.txt" 2>&1

  # 6a. A vendor repository in one-line form (the stock ubuntu.sources is the deb822 one).
  VENDOR=""
  CODENAME=${VERSION_CODENAME:-resolute}
  if grep -rqs -e 'download\.docker\.com' -e 'apt\.postgresql\.org' /etc/apt/sources.list /etc/apt/sources.list.d/; then
    echo "skipped: this VM already has a Docker or PGDG source, which the default run captured in evidence/apt/" > "$T/vendor-skipped.txt"
    note_error "test step: vendor repository skipped, because one is already configured"
  else
    mkdir -p /etc/apt/keyrings
    for v in docker pgdg; do
      if [ "$v" = docker ]; then
        KEY=/etc/apt/keyrings/ub-spike-docker.asc; LIST=/etc/apt/sources.list.d/ub-spike-docker.list
        KEYURL=https://download.docker.com/linux/ubuntu/gpg
        LINE="deb [arch=amd64 signed-by=$KEY] https://download.docker.com/linux/ubuntu $CODENAME stable"
        PKG=docker-compose-plugin
      else
        KEY=/etc/apt/keyrings/ub-spike-pgdg.asc; LIST=/etc/apt/sources.list.d/ub-spike-pgdg.list
        KEYURL=https://www.postgresql.org/media/keys/ACCC4CF8.asc
        LINE="deb [arch=amd64 signed-by=$KEY] https://apt.postgresql.org/pub/repos/apt $CODENAME-pgdg main"
        PKG=pgdg-keyring
      fi
      VENDOR_FILES="$VENDOR_FILES $KEY $LIST"
      if [ "$FETCH" = curl ]; then curl --proto '=https' --proto-redir '=https' --max-filesize 1048576 -fsSL -o "$KEY" "$KEYURL"
      else wget --https-only --max-redirect=0 -qO "$KEY" "$KEYURL"; fi || { note_error "test step: cannot fetch the $v key"; rm -f "$KEY"; continue; }
      chmod 644 "$KEY"
      printf '%s\n' "$LINE" > "$LIST"
      chmod 644 "$LIST"
      find /var/lib/apt/lists -maxdepth 1 -type f -printf '%f\n' | sort > "$T/lists-before-$v"
      # shellcheck disable=SC2086
      cap "$T/apt-get-update-$v.txt" apt-get -q $LOCK update -o Dir::Etc::sourcelist="$LIST" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
      # Only the list files this update created are deleted again.
      for f in $(find /var/lib/apt/lists -maxdepth 1 -type f -printf '%f\n' | sort | comm -13 "$T/lists-before-$v" -); do VENDOR_LISTS="$VENDOR_LISTS /var/lib/apt/lists/$f"; done
      if grep -q '^0$' "$T/apt-get-update-$v.txt.rc" && apt-cache policy "$PKG" | grep -q 'Candidate: [^(]'; then
        VENDOR=$v; break
      fi
      note_error "test step: the $v repository has nothing for $CODENAME; trying the next"
      rm -f "$KEY" "$LIST"
    done
  fi
  if [ -n "$VENDOR" ]; then
    if install_recorded "$T/install-vendor-$PKG.txt" "$PKG" >> "$T/install.log" 2>&1; then
      mkdir -p "$T/sources.list.d" "$T/lists"
      cp "$LIST" "$T/sources.list.d/"
      for f in $VENDOR_LISTS; do
        [ -f "$f" ] || continue
        case "$f" in
          *Packages*) pyrun trim-index "$f" "$T/lists/$(basename "$f" | sed 's/\.\(gz\|xz\|lz4\|zst\|bz2\)$//')" "$PKG" 2>> "$ERRORS" ;;
          *Release) cp "$f" "$T/lists/" ;;
        esac
      done
      cap "$T/apt-cache-policy-$PKG.txt" apt-cache policy "$PKG"
      dpkg-query --show --showformat='${db:Status-Status}\t${Package}\t${Architecture}\t${Version}\t${source:Package}\n' > "$T/dpkg-query-with-vendor.tsv"
    else note_error "test step: the vendor package was not installed (test-packages/install.log)"; fi
  fi

  # 6b. A phased package: one already pending, or the release version of a phasing package.
  pyrun aptlists "$T" 2>> "$ERRORS"
  PHASED=""
  INSTALLED_LIST=$(awk -F '\t' '$1 == "installed" {print $2}' "$H/dpkg-query.tsv")
  # shellcheck disable=SC2013
  for p in $(awk -F '\t' 'NR > 1 && $3 + 0 < 100 {print $1}' "$T/phased.tsv" | sort -u); do
    if printf '%s\n' "$INSTALLED_LIST" | grep -qxF "$p"; then PHASED="$p (installed; its update is phasing)"; break; fi
  done
  if [ -z "$PHASED" ]; then
    # shellcheck disable=SC2013
    for p in $(awk -F '\t' 'NR > 1 && $3 + 0 < 100 && $5 + 0 < 2048 {print $1}' "$T/phased.tsv" | sort -u | head -n 40); do
      REL=$(apt-cache madison "$p" 2>/dev/null | awk -F'|' -v c="$CODENAME" '$3 ~ c"/" && $3 !~ c"-(updates|security|backports|proposed)" {gsub(/ /, "", $2); print $2; exit}')
      [ -n "$REL" ] || continue
      # shellcheck disable=SC2086
      SIM=$(apt-get -s -q $LOCK --no-install-recommends install "$p=$REL" 2>&1) || continue
      # At most 25 new packages; install_recorded refuses any upgrade, downgrade or removal.
      [ "$(printf '%s\n' "$SIM" | grep -c '^Inst ')" -le 25 ] || continue
      printf '%s\n' "$SIM" | grep -q -e '^Inst [^ ]* \[' -e '^Remv ' && continue
      if install_recorded "$T/install-phased-$p.txt" "$p=$REL" >> "$T/install.log" 2>&1; then
        PHASED="$p (installed at $REL by this step)"
        break
      fi
    done
  fi
  printf '%s\n' "${PHASED:-no phasing package found or installable}" > "$T/phased-package.txt"
  apt_outputs "$T/apt"

  # 6c. A snap, so the snap list is not empty. Every snap it brings (a base such as core) goes too.
  # The intent is recorded before `snap install` runs, so the cleanup undoes an interrupted install.
  if command -v snap >/dev/null 2>&1 && ! snap list hello-world >/dev/null 2>&1; then
    snap list 2>/dev/null | awk 'NR > 1 {print $1}' | sort > "$T/snaps-before"
    SNAPS_PENDING=1
    if snap install hello-world > "$T/snap-install.txt" 2>&1; then
      cap "$T/snap-list.txt" snap list
      cap "$T/snap-list-all.txt" snap list --all
    else note_error "test step: snap install hello-world failed"; fi
  fi

  # 6d. ufw on: allow sshd's ports first, so the SSH session survives; disabled again in cleanup.
  # Each change is recorded before it is made (deleting a rule that is not there is harmless), and a
  # rule that existed before is never recorded, so it is never deleted.
  if command -v ufw >/dev/null 2>&1 && ufw status | grep -q 'Status: inactive'; then
    ufw show added > "$T/ufw-added-before.txt" 2>&1
    PORTS=$(awk '$1 == "port" {print $2}' "$C/sshd-T.txt" | sort -u)
    for p in ${PORTS:-22}; do
      if grep -qx "ufw allow $p/tcp" "$T/ufw-added-before.txt"; then echo "rule for $p/tcp existed; kept" >> "$T/ufw.log"; continue; fi
      UFW_RULES_ADDED="$UFW_RULES_ADDED $p"
      ufw allow "$p/tcp" >> "$T/ufw.log" 2>&1
    done
    UFW_ENABLED_BY_US=1
    if ufw --force enable >> "$T/ufw.log" 2>&1; then
      mkdir -p "$T/ufw"
      for f in /etc/ufw/*.rules /etc/ufw/ufw.conf; do [ -f "$f" ] && cp "$f" "$T/ufw/"; done
      cap "$T/ufw-status.txt" ufw status verbose
      cap "$T/nft-list-ruleset-ufw-on.txt" nft list ruleset
      cap "$T/systemctl-show-ufw-on.txt" systemctl show --no-pager --property=LoadState,ActiveState,UnitFileState -- ufw.service
    fi
  fi
  test_cleanup
fi

# ---------------------------------------------------------------------------------------------
# 7. Version pairs, sanitising, summary, tarball.
# ---------------------------------------------------------------------------------------------
say "comparing versions"
pyrun versions "$R" 2>> "$ERRORS" || note_error "version comparison failed"
{
  echo "script_version=$SCRIPT_VERSION"
  echo "date_utc=$(date -u +%FT%TZ)"
  echo "options: with_test_packages=$WITH_TEST osv_file=${OSV_FILE:+given} vex_file=${VEX_FILE:+given}"
  echo "fetch_tool=$FETCH network_isolation_for_pro_and_livepatch=$ISOLATE"
  echo "python3=$(python3 -V 2>&1) dpkg=$(dpkg-query -W -f='${Version}' dpkg) apt=$(dpkg-query -W -f='${Version}' apt)"
  echo "free_kib_at_start=$FREE_KIB"
} > "$R/meta/run.txt"
say "sanitising"
pyrun sanitise "$R" feeds 2>> "$ERRORS" || note_error "sanitising failed"
RUNTIME=$(( $(date +%s) - STARTED ))
pyrun summary "$R" "$DATE" "$RUNTIME" 2>> "$ERRORS" || note_error "summary failed"
# The leak check runs last, over every file that goes into the tarball (summary.md and the error
# log included). It searches for each discovered value as text, not with the replacement patterns.
if ! pyrun check "$R"; then
  KEEP_OUTPUT=1
  die "a discovered hostname, address or identifier is still in the output; nothing was packed (see $R/meta/leak-check.txt)"
fi
# Packed without the downloaded archives; only what is described in summary.md.
TARBALL="$OUTDIR/ub-spike-$STAMP.tar.gz"
tar -C "$WORK" -czf "$TARBALL" "ub-spike-$STAMP" || die "cannot write $TARBALL"
if [ -n "${SUDO_USER:-}" ]; then chown "$SUDO_USER" "$TARBALL" 2>/dev/null || true; fi
[ "$KEEP_DOWNLOADS" -eq 1 ] && say "the archives are moved beside it at exit (ub-spike-$STAMP-osv-all.tar.xz, -vex-all.tar.xz)"
chmod 644 "$TARBALL"
say "done in ${RUNTIME}s: $TARBALL ($(du -h "$TARBALL" | cut -f1))"
say "review it before sending: tar -xzf $(basename "$TARBALL") && less ub-spike-$STAMP/summary.md"
