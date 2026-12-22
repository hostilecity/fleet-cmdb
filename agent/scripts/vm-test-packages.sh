#!/bin/bash
# Runs in the guest, as root, for the apply_package_updates scenarios of scripts/vm-test.sh
# (P3-AGENT-UPDATES). Test scaffolding only: it builds tiny packages and a local repository, so the
# real upgrade needs no distribution mirror and changes nothing but these packages.
#
#   vm-test-packages.sh build NAME VERSION [POSTINST [CONTROL]]
#                                                       /srv/fvt/debs/NAME_VERSION_all.deb; CONTROL is
#                                                       one more control field, e.g. "Conflicts: x"
#   vm-test-packages.sh repack NAME SUFFIX              the installed package NAME again, with its own files and
#                                                       maintainer scripts and SUFFIX added to its version; prints
#                                                       the file's name (a real libc6 upgrade, #487)
#   vm-test-packages.sh publish DEB...                  the local repository lists exactly these, with a
#                                                       Release file; /srv/fvt/debs/DEB.index, if present, holds
#                                                       more fields for DEB's entry in the index
#
# fvt-demo ships /usr/lib/fvt-demo/sleep, a copy of sleep(1) whose bytes differ per version, so a
# service running it uses an old executable once it is upgraded (what needrestart looks for). It keeps the
# name sleep: Ubuntu 26.04's sleep is uutils' multicall binary, which picks the utility by that name.
#
# For the in-use scenario (FR-2.6, VT-APPLICABILITY): fvt-listen-* ship /usr/libexec/NAME, which listens
# on the TCP address and port it is given, maps the files given after them, and then chroots into
# $FVT_CHROOT if it is set; fvt-lib, fvt-idlelib, fvt-netlib, fvt-lolib, fvt-chrootlib, fvt-ctlib, and fvt-aalib (the AppArmor
# scenario's) ship a shared library (a copy of zlib's) under /usr/lib/fvt whose bytes differ per version; fvt-uselib and fvt-idle ship /usr/libexec/NAME, which maps the given
# file into memory and waits, as a program maps a library.
#
# For the package update scenarios' library check (UB-TASKS): fvt-loadlib ships /usr/libexec/fvt-loadlib,
# which loads the shared library it is given with the dynamic loader (dlopen, through Python's ctypes), as a
# program links a library, and waits. Its own package is never upgraded; the library's is.
set -euo pipefail

case ${1:?} in
    build)
        name=${2:?} version=${3:?} postinst=${4:-} control=${5:-}
        d=$(mktemp -d)
        mkdir -p "$d/DEBIAN"
        printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: vm-test <vm-test@example.com>\nDescription: fleet-agent VM test package\n' \
            "$name" "$version" > "$d/DEBIAN/control"
        [ -z "$control" ] || printf '%s\n' "$control" >> "$d/DEBIAN/control"
        if [ "$name" = fvt-demo ]; then
            mkdir -p "$d/usr/lib/fvt-demo"
            cp "$(readlink -f /usr/bin/sleep)" "$d/usr/lib/fvt-demo/sleep"
            printf '%s' "$version" >> "$d/usr/lib/fvt-demo/sleep"
        fi
        case $name in
            fvt-listen-*)
                mkdir -p "$d/usr/libexec"
                printf '%s\n' '#!/usr/bin/python3' 'import mmap, os, socket, sys, time' \
                    's = socket.socket(socket.AF_INET, socket.SOCK_STREAM)' \
                    's.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)' \
                    's.bind((sys.argv[1], int(sys.argv[2])))' 's.listen()' \
                    'files = [open(p, "rb") for p in sys.argv[3:]]' \
                    'maps = [mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ) for f in files]' \
                    'os.environ.get("FVT_CHROOT") and os.chroot(os.environ["FVT_CHROOT"])' \
                    'time.sleep(86400)' > "$d/usr/libexec/$name"
                chmod 0755 "$d/usr/libexec/$name"
                ;;
            fvt-lib | fvt-idlelib | fvt-netlib | fvt-lolib | fvt-chrootlib | fvt-ctlib | fvt-aalib)
                # A real shared library (a copy of zlib's).
                mkdir -p "$d/usr/lib/fvt"
                cp "$(readlink -f /usr/lib/x86_64-linux-gnu/libz.so.1)" "$d/usr/lib/fvt/lib$name.so.1"
                printf '%s' "$version" >> "$d/usr/lib/fvt/lib$name.so.1"
                ;;
            fvt-loadlib)
                mkdir -p "$d/usr/libexec"
                printf '%s\n' '#!/usr/bin/python3' 'import ctypes, sys, time' \
                    'lib = ctypes.CDLL(sys.argv[1])' 'time.sleep(86400)' > "$d/usr/libexec/$name"
                chmod 0755 "$d/usr/libexec/$name"
                ;;
            fvt-uselib | fvt-idle)
                mkdir -p "$d/usr/libexec"
                printf '%s\n' '#!/usr/bin/python3' 'import mmap, sys, time' \
                    'with open(sys.argv[1], "rb") as f:' '    m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)' \
                    'time.sleep(86400)' > "$d/usr/libexec/$name"
                chmod 0755 "$d/usr/libexec/$name"
                ;;
        esac
        if [ -n "$postinst" ]; then
            printf '#!/bin/sh\nset -e\n%s\n' "$postinst" > "$d/DEBIAN/postinst"
            chmod 0755 "$d/DEBIAN/postinst"
        fi
        mkdir -p /srv/fvt/debs
        dpkg-deb --root-owner-group --build "$d" "/srv/fvt/debs/${name}_${version}_all.deb" > /dev/null
        rm -rf "$d"
        ;;
    repack)
        name=${2:?} suffix=${3:?}
        arch=$(dpkg-query -W -f '${Architecture}' "$name") version=$(dpkg-query -W -f '${Version}' "$name")$suffix
        d=$(mktemp -d)
        mkdir -p "$d/DEBIAN" /srv/fvt/debs
        for file in preinst postinst prerm postrm config templates triggers shlibs symbols conffiles; do
            for info in "/var/lib/dpkg/info/$name:$arch.$file" "/var/lib/dpkg/info/$name.$file"; do
                [ ! -f "$info" ] || cp -p "$info" "$d/DEBIAN/$file"
            done
        done
        dpkg-query -s "$name" | awk -v version="$version" '/^[^ ]/ { skip = /^(Status|Conffiles|Config-Version):/ } skip { next } /^Version:/ { $0 = "Version: " version } { print }' > "$d/DEBIAN/control"
        # Directories come with their files; what the image leaves out (documentation) is left out here too.
        dpkg-query -L "$name" | while read -r path; do
            { [ ! -L "$path" ] && [ ! -f "$path" ]; } || cp -a --parents "$path" "$d"
        done
        chmod 0755 "$d"
        dpkg-deb --root-owner-group -Zgzip -z1 --build "$d" "/srv/fvt/debs/${name}_${version}_$arch.deb" > /dev/null
        rm -rf "$d"
        echo "${name}_${version}_$arch.deb"
        ;;
    publish)
        # FVT_REPO and FVT_SUITE pick another repository: the security-pocket check uses /srv/fvt/secrepo, suite
        # fvt-security (UB-TASKS).
        shift
        repo=${FVT_REPO:-/srv/fvt/repo} suite=${FVT_SUITE:-fvt-updates}
        rm -rf "$repo"
        mkdir -p "$repo"
        for deb in "$@"; do
            cp "/srv/fvt/debs/$deb" "$repo/"
            {
                dpkg-deb -f "$repo/$deb"
                echo "Filename: ./$deb"
                echo "Size: $(stat -c %s "$repo/$deb")"
                echo "SHA256: $(sha256sum "$repo/$deb" | cut -d' ' -f1)"
                # Fields only an archive's index carries, never the package (Phased-Update-Percentage, UB-TASKS).
                [ ! -s "/srv/fvt/debs/$deb.index" ] || cat "/srv/fvt/debs/$deb.index"
                echo
            } >> "$repo/Packages"
        done
        # A Release file, as a real archive has. Its suite is the archive name apt reads: one ending in -security is
        # exempt from phasing (apt's IsSecurityUpdate), so the default is an -updates suite.
        {
            printf 'Origin: fvt\nLabel: fvt\nSuite: %s\nCodename: fvt\nDate: %s\nSHA256:\n' "$suite" "$(date -u -R)"
            printf ' %s %s Packages\n' "$(sha256sum "$repo/Packages" | cut -d' ' -f1)" "$(stat -c %s "$repo/Packages")"
        } > "$repo/Release"
        chmod -R a+rX /srv/fvt
        ;;
    *)
        echo "usage: vm-test-packages.sh build|repack|publish ..." >&2
        exit 2
        ;;
esac
