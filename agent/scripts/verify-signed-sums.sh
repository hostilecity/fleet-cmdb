#!/bin/bash
# Checks a detached OpenPGP signature over a checksum file (UB-AGENT-INSTALL), for the Ubuntu cloud image
# the VM tests boot (.github/workflows/agent-vm.yml):
#
#   scripts/verify-signed-sums.sh SUMS SIGNATURE KEY_FILE FINGERPRINT
#
# KEY_FILE is imported into a keyring of its own (nothing else is trusted), and must hold the primary key
# FINGERPRINT. The signature passes only with a GOODSIG and a VALIDSIG whose primary-key field is
# FINGERPRINT, and with none of REVKEYSIG, EXPKEYSIG, KEYREVOKED, KEYEXPIRED, BADSIG or ERRSIG: gpg still
# prints VALIDSIG, and exits 0, for a signature by a revoked or expired key. Exits 0 when it passes, 1
# otherwise, saying why. scripts/verify-signed-sums-selftest.sh checks it with throwaway keys.
set -euo pipefail

sums=${1:?usage: verify-signed-sums.sh SUMS SIGNATURE KEY_FILE FINGERPRINT}
signature=${2:?usage: verify-signed-sums.sh SUMS SIGNATURE KEY_FILE FINGERPRINT}
key_file=${3:?usage: verify-signed-sums.sh SUMS SIGNATURE KEY_FILE FINGERPRINT}
fingerprint=${4:?usage: verify-signed-sums.sh SUMS SIGNATURE KEY_FILE FINGERPRINT}

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
gpg --batch --quiet --import "$key_file" 2> /dev/null
if ! gpg --batch --with-colons --fingerprint "$fingerprint" 2> /dev/null | grep -qx "fpr:::::::::$fingerprint:"; then
    echo "verify-signed-sums: $key_file does not hold the key $fingerprint" >&2
    exit 1
fi
status=$(gpg --batch --status-fd 1 --verify "$signature" "$sums" 2> "$GNUPGHOME/gpg.log") || true
cat "$GNUPGHOME/gpg.log" >&2
if ! printf '%s\n' "$status" | awk -v k="$fingerprint" '
    $1 != "[GNUPG:]" { next }
    $2 ~ /^(REVKEYSIG|EXPKEYSIG|KEYREVOKED|KEYEXPIRED|BADSIG|ERRSIG)$/ { bad = 1 }
    $2 == "GOODSIG" { good = 1 }
    $2 == "VALIDSIG" && $NF == k { valid = 1 }
    END { exit !(good && valid && !bad) }'; then
    echo "verify-signed-sums: $sums has no good signature by $fingerprint from a key that is neither revoked nor expired:" >&2
    printf '%s\n' "$status" | grep '^\[GNUPG:\]' >&2 || true
    exit 1
fi
echo "verify-signed-sums: $sums: good signature by $fingerprint"
