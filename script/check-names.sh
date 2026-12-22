#!/usr/bin/env bash
# Refuses the names #500 retired (docs/decisions/0038-fleet-security.md): the product's old name, "Fleet CMDB", and the
# server's old folder, cmdb/. Server CI runs it on every pull request, whatever the pull request changes.
#
#   script/check-names.sh [repository root]
#   script/check-names.sh --self-test          that it refuses each form below and accepts the names that stay
#
# The product's name is refused with any space between the words (a line break inside a comment or a paragraph
# included), as "Fleet-CMDB" or "fleet-CMDB", and as "FleetCMDB". The folder is refused as a path (cmdb/app, ../cmdb),
# and without a slash where a command or a workflow names it (cd cmdb, working-directory: cmdb, tar ... cmdb docs/api,
# docker build ... cmdb).
#
# These stay and are not refused: "fleet-cmdb" in lower case (the container, image, volume, backup units and folders, the
# key derivation in server/config/initializers/encryption.rb), and the PostgreSQL role cmdb with its databases cmdb_*.
set -euo pipefail
export LC_ALL=C.UTF-8

scan() { # scan ROOT: prints every refused name in the files git knows, and fails if there is one
  cd "$1"
  git ls-files -z | perl -CSD -0 -ne '
    BEGIN {
      # Records that keep the names they were written with, this check, and the documents that explain the rename.
      $exempt = qr{^(?:docs/decisions/00[0-2]\d-|docs/decisions/003[0-7]-|docs/decisions/phase-3-security-review\.md$
        |docs/backlog/_original-requirements\.md$|server/db/migrate/
        |script/check-names\.sh$|docs/decisions/0038-|docs/decisions/README\.md$|docs/operations/upgrades\.md$
        |\.gitignore$)}x; # ignores an old cmdb/ left in a clone
      # The agent says it in its units and messages until an agent release changes them; its README does not.
      $agent = qr{^agent/(?!README\.md$)};
      $gap = qr{(?:[\s\x{A0}]|&nbsp;|&\#160;|&\#xa0;|%20)}i;
      $wrap = qr{\n[ \t]*(?:\#+|//[/!]?|\*|--|>)?}; # a new line, with its comment mark
      $end = qr{(?![\w-])};
      $product = qr{fleet(?:$gap|$wrap)+cmdb$end|(?-i:Fleet-?(?i:cmdb)|(?i:fleet)-?CMDB)$end}i;
      $folder = qr{(?<![\w-])cmdb/(?!cmdb_)|/cmdb$end|\bcd[ ]+cmdb$end|\bdirectory:[ ]*["\x27]?cmdb$end
        |(?<![\w-])cmdb[ ]docs/|\bdocker[ ]build\b[^\n]*[ ]cmdb[ ]*$}mx;
    }
    chomp;
    next if /$exempt/ || -l || !-f;
    $file = $_;
    open(my $in, "<:raw", $file) or die "$file: $!\n";
    { local $/; $text = <$in> // ""; }
    next if index($text, "\0") >= 0 || $text !~ /cmdb/i;
    utf8::decode($text);
    sub refuse {
      my ($what, $pattern) = @_;
      while ($text =~ /$pattern/g) {
        my $line = 1 + (substr($text, 0, $-[0]) =~ tr/\n//);
        (my $found = $&) =~ s/\s+/ /g;
        print "$file:$line: \"$found\": $what\n";
        $bad = 1;
      }
    }
    refuse("the product is called Fleet Security (#500)", $product) unless $file =~ $agent;
    refuse("the server is in server/ (#500)", $folder);
    END { $? ||= 1 if $bad }
  '
}

# shellcheck disable=SC2016,SC2088 # the texts are meant as they are written
self_test() {
  local dir failed=0 text
  dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # the directory as it is now
  trap "rm -rf '$dir'" EXIT
  git -C "$dir" init -q
  check() { # check refused|accepted TEXT [FILE]
    local file="${3:-a.md}" got=accepted
    mkdir -p "$dir/$(dirname "$file")"
    printf '%b\n' "$2" > "$dir/$file"
    git -C "$dir" add -A
    (scan "$dir") > /dev/null || got=refused
    [ "$got" = "$1" ] || { echo "self-test: $got, not $1: $2 ($file)" >&2; failed=1; }
    rm -f "$dir/$file"
  }
  for text in 'Fleet CMDB' 'fleet  cmdb' 'the Fleet\nCMDB server' '# the Fleet\n# CMDB server' '  // Fleet\n  // CMDB' ' * Fleet\n * CMDB' \
    'Fleet\tCMDB' 'Fleet&nbsp;CMDB' 'Fleet&#160;CMDB' 'Fleet\u00a0CMDB' 'Fleet%20CMDB' 'Fleet-CMDB' 'fleet-CMDB' 'FleetCMDB' \
    'cmdb/app' '`cmdb/`' '../../cmdb/config' 'cd cmdb' 'cd cmdb && bin/ci' 'working-directory: cmdb' 'directory: /cmdb' \
    '"build-$sha/cmdb"' 'tar -cf - cmdb docs/api' 'docker build -t fleet-cmdb:ci cmdb'; do check refused "$text"; done
  for text in 'fleet-cmdb' 'docker exec fleet-cmdb bin/rails' '~/.config/fleet-cmdb/backup.env' 'hostilecity/fleet-cmdb/issues' \
    '/var/backups/fleet-cmdb' '_fleet_cmdb_session' 'the role `cmdb` owns cmdb_production' 'cmdb/cmdb_production' 'ALTER ROLE cmdb CREATEDB' \
    '/cmdb_production' 'the fleet\ncmdb_production' 'psql -U cmdb -d cmdb_production'; do check accepted "$text"; done
  check accepted 'Description=Fleet CMDB agent' agent/src/a.service
  check refused 'the Fleet CMDB agent' agent/README.md
  check refused '../cmdb/config' agent/src/a.rs
  check accepted 'Fleet CMDB, cmdb/app' docs/decisions/0036-a.md
  [ "$failed" -eq 0 ] && echo "self-test: every form is refused or accepted as it should be"
  return "$failed"
}

if [ "${1:-}" = --self-test ]; then self_test; else scan "${1:-$(dirname "${BASH_SOURCE[0]}")/..}"; fi
