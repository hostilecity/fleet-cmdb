#!/bin/bash
# Self-test of scripts/verify-signed-sums.sh with throwaway keys, without the network (UB-AGENT-INSTALL): a
# good signature passes; a changed file, a signature by another key, a key file without the pinned key, and a
# signature by a revoked key all fail. Run by .github/workflows/agent-vm.yml before the Ubuntu image is checked.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GNUPGHOME=$tmp/gnupg
mkdir -m 700 "$GNUPGHOME"

newkey() {
    gpg --batch --quiet --passphrase '' --quick-gen-key "$1 <$1@example.com>" ed25519 sign never 2> /dev/null
    gpg --batch --with-colons --list-keys "$1@example.com" | awk -F: '$1 == "fpr" { print $10; exit }'
}
signed() { # signed KEY_FPR FILE
    gpg --batch --quiet --yes --pinentry-mode loopback --passphrase '' -u "$1" -o "$2.gpg" --detach-sign "$2"
}
expect() { # expect pass|fail WHAT ARGS...
    local want=$1 what=$2 got=pass
    shift 2
    "$here/verify-signed-sums.sh" "$@" > "$tmp/out" 2>&1 || got=fail
    if [ "$got" != "$want" ]; then
        cat "$tmp/out" >&2
        echo "verify-signed-sums-selftest: $what: expected $want, got $got" >&2
        exit 1
    fi
    echo "verify-signed-sums-selftest: $what: $got"
}

pinned=$(newkey pinned)
other=$(newkey other)
gpg --batch --armor --export "$pinned" > "$tmp/pinned.asc"
gpg --batch --armor --export "$other" > "$tmp/other.asc"
printf '%064d *image.img\n' 0 > "$tmp/SHA256SUMS"
signed "$pinned" "$tmp/SHA256SUMS"
expect pass "a good signature" "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.gpg" "$tmp/pinned.asc" "$pinned"

cp "$tmp/SHA256SUMS" "$tmp/changed"
cp "$tmp/SHA256SUMS.gpg" "$tmp/changed.gpg"
echo extra >> "$tmp/changed"
expect fail "a changed file" "$tmp/changed" "$tmp/changed.gpg" "$tmp/pinned.asc" "$pinned"

cp "$tmp/SHA256SUMS" "$tmp/byother"
signed "$other" "$tmp/byother"
expect fail "another key's signature" "$tmp/byother" "$tmp/byother.gpg" "$tmp/other.asc" "$pinned"
cat "$tmp/pinned.asc" "$tmp/other.asc" > "$tmp/both.asc"
expect fail "another key's signature, both keys imported" "$tmp/byother" "$tmp/byother.gpg" "$tmp/both.asc" "$pinned"
expect fail "a key file without the pinned key" "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.gpg" "$tmp/other.asc" "$pinned"

# Revoked after signing: gpg still prints VALIDSIG and exits 0, but the check must fail. gpg writes a revocation
# certificate for every key it generates, with its armour line escaped by a colon.
sed 's/^:-----/-----/' "$GNUPGHOME/openpgp-revocs.d/$pinned.rev" | gpg --batch --quiet --import 2> /dev/null
gpg --batch --with-colons --list-keys "$pinned" | grep -q '^pub:r:' || { echo "verify-signed-sums-selftest: could not revoke the throwaway key" >&2; exit 1; }
gpg --batch --armor --export "$pinned" > "$tmp/revoked.asc"
expect fail "a revoked key's signature" "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.gpg" "$tmp/revoked.asc" "$pinned"
grep -Eq 'REVKEYSIG|KEYREVOKED' "$tmp/out" || { cat "$tmp/out" >&2; echo "verify-signed-sums-selftest: the revoked key was not refused as revoked" >&2; exit 1; }
echo "verify-signed-sums-selftest: all cases as expected"
