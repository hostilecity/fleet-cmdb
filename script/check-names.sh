#!/usr/bin/env bash
# Refuses the names #500 retired (docs/decisions/0038-fleet-security.md): the product's old name, "Fleet CMDB", and the
# server's old folder, cmdb/. Server CI runs it on every pull request, whatever the pull request changes.
#
#   script/check-names.sh [repository root]
#
# "fleet-cmdb" with a hyphen is not refused: it still names the container, the image, the volume, the backup units and
# folders, the key derivation in server/config/initializers/encryption.rb and, until it is renamed, the repository.
set -euo pipefail
cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}"

# The records that keep the names they were written with, and this check and the two documents that explain the rename.
history=(':!docs/decisions/00[0-2]*' ':!docs/decisions/003[0-7]*' ':!docs/decisions/phase-3-security-review.md'
  ':!docs/backlog/_original-requirements.md' ':!server/db/migrate')
rename=(':!script/check-names.sh' ':!docs/decisions/0038-fleet-security.md' ':!docs/decisions/README.md' ':!docs/operations/upgrades.md')
failed=0
# refuse WHAT PATTERN PATHSPEC...: git grep exits 0 when it finds the pattern, 1 when it does not, more on an error.
refuse() {
  local what="$1" pattern="$2" found rc=0
  shift 2
  found="$(git grep -nIiP -e "$pattern" -- . "${history[@]}" "${rename[@]}" "$@")" || rc=$?
  [ "$rc" -le 1 ] || exit "$rc"
  if [ "$rc" -eq 0 ]; then
    printf '%s\n%s\n' "$what" "$(cut -c1-200 <<< "$found")" >&2
    failed=1
  fi
}
# The agent's own text (its units, its installer's messages) changes only with an agent release, so agent/ is left out,
# except its README.
refuse 'The product is called "Fleet Security" (#500), not:' 'fleet(\s|&nbsp;|%20|\x{00A0})+cmdb' ':!agent/*/*' ':!agent/Cargo.toml'
# Not preceded by a letter, a digit, "-" or "_": ~/.config/fleet-cmdb/ is right.
refuse 'The server is in server/ (#500), not:' '(?<![\w-])cmdb/'
exit "$failed"
