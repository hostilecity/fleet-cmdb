# UB-OSV (#382, ADR 0036 section 4): two advisory feeds, Debian's OSV archive and Canonical's Ubuntu OSV archive, each
# with its own imports, freshness, failure counts, held-back notice and manual refresh cool-down.
#
# - advisory_imports.feed: the feed an import belongs to, "debian" or "ubuntu". Every existing row is Debian's (the only
#   feed so far), filled by the column's default, which PostgreSQL stores in the catalog without rewriting a row; the
#   default is then dropped, so a new row says its feed or none. NULL is an upload still queued or importing (its feed is
#   known only once its records are read), or a file with no record for either feed; never a feed refresh.
# - advisory_refresh_attempts.feed: the feed a refresh attempt started, "debian" or "ubuntu", never NULL. Existing rows
#   are Debian's in the same way; the default stays "debian".
#
# Both tables hold a handful of rows (one a refresh), and nothing else locks them for long, so add_column's ACCESS
# EXCLUSIVE lock is short; it gives up if not granted within 3 s, as the other DDL migrations do.
class AddFeedToAdvisoryImports < ActiveRecord::Migration[8.1]
  FEEDS = "feed IN ('debian', 'ubuntu')".freeze

  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :advisory_imports, :feed, :string, limit: 16, default: "debian"
    change_column_default :advisory_imports, :feed, from: "debian", to: nil
    add_check_constraint :advisory_imports, "feed IS NULL OR #{FEEDS}", name: "advisory_imports_feed_valid"
    add_check_constraint :advisory_imports, "origin <> 'feed' OR feed IS NOT NULL", name: "advisory_imports_feed_refresh_has_feed"
    # Freshness, failure counts and the held-back notice read a feed's newest imports by state.
    add_index :advisory_imports, %i[feed state finished_at], name: "index_advisory_imports_on_feed_state_finished_at"

    add_column :advisory_refresh_attempts, :feed, :string, limit: 16, null: false, default: "debian"
    add_check_constraint :advisory_refresh_attempts, FEEDS, name: "advisory_refresh_attempts_feed_valid"
    add_index :advisory_refresh_attempts, %i[feed started_at], name: "index_advisory_refresh_attempts_on_feed_and_started_at"
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    remove_column :advisory_refresh_attempts, :feed
    remove_column :advisory_imports, :feed
  end
end
