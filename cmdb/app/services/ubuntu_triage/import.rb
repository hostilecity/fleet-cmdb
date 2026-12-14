module UbuntuTriage
  # Stores Ubuntu's triage from Canonical's VEX archive (UB-S12, UB-S13; ADR 0036 sections 4 and 5) and audits the import.
  # Debian's tracker import (DebianTriage::Import) is untouched by it: each import reads, replaces and drops only its own
  # tracker's rows.
  #
  # - Only the releases active hosts report are kept (DebianTriage::Releases.in_use("ubuntu"), as for Debian, #135), each in
  #   its pockets (UbuntuTriage.pockets: "resolute", "esm-infra/resolute", "esm-apps/resolute"), so ESM rows are never
  #   dropped because no host reports a pocket. Every pocket is replaced on its own, in this one transaction, so readers
  #   see a pocket's old rows or its new rows, never a mix.
  # - Documents: vex/cve/ documents are read (UbuntuTriage::Document); vex/usn/ documents repeat the CVE documents' fixed
  #   statements and are skipped and counted, as are other documents (the reader counts other files). A document whose bytes name no kept release is skipped
  #   before it is parsed (skipped_other_releases): it cannot hold one of its rows.
  # - The rows are staged with COPY, in batches flushed by row count and by size, so memory holds at most one document and
  #   one batch. A (pocket, source, CVE) given twice (none on 2026-12-08) is stored once, counted as repeated, and when
  #   the copies disagree the less Ignorable one is kept (ADR 0036 section 5's rule for two rows), counted as conflicting.
  # - Truncation guard (as Debian's): a pocket whose stored rows the archive would drop more than
  #   Advisories.config.withdraw_share of keeps its previous rows, and the import is held back with the counts, each pocket
  #   against its own previous count. allowed_drops ({ "esm-apps/resolute" => 40 }) is a ceiling, not a bypass.
  # - A pocket no kept release has is deleted without the guard, and the audit entry says so.
  # - The rows each pocket's replacement adds, or changes in what the triage rules read (status, priority, fixed version),
  #   or drops are handed to the daily coalesced re-triage as TriageSignalChange kind tracker, tracker "ubuntu", in the
  #   import's transaction. Nothing here touches a finding.
  # - A document that cannot be read is a problem (malformed, the first PROBLEM_LIMIT listed); an archive that cannot be
  #   read (a cap, the time limit, corruption: Advisories::Unreadable) stores nothing.
  class Import
    LOCK_KEY = "ubuntu_triage.import".freeze
    BATCH_ROWS = 2_000
    BATCH_BYTES = 2.megabytes
    PROBLEM_LIMIT = 100
    STAGING = "ubuntu_triage_staging".freeze
    COLUMNS = %w[release package cve_id status priority urgency_raw fixed_version reason].freeze
    COPY_ENCODER = PG::TextEncoder::CopyRow.new
    CVE_DOCUMENTS = "vex/cve/".freeze
    USN_DOCUMENTS = "vex/usn/".freeze
    COUNTS = %w[documents statements rows binary_only no_distro other_pockets skipped_usn skipped_other_documents skipped_other_releases
                malformed repeated conflicting].freeze
    NO_HOSTS = "no active host reports a Ubuntu release in the release table (config/triage_releases.yml), so nothing was imported".freeze
    # Most Ignorable last: when two copies of a row disagree, the first in this order is kept (ADR 0036 section 5).
    CAUTION = %w[ignored needed pending needs_triage deferred released not_affected dne].freeze
    # A status column's place in CAUTION, in SQL.
    def self.caution_sql(column) = "array_position(ARRAY[#{CAUTION.map { |status| "'#{status}'" }.join(', ')}]::varchar[], #{column})"

    # Per pocket in the staging table: the distinct rows, all rows, and the rows given twice whose copies disagree.
    TALLY = <<~SQL.squish.freeze
      SELECT release, count(*) AS distinct_rows, sum(n) AS all_rows, count(*) FILTER (WHERE versions > 1)
      FROM (SELECT release, package, cve_id, count(*) AS n, count(DISTINCT (status, priority, fixed_version)) AS versions
            FROM #{STAGING} GROUP BY release, package, cve_id) g GROUP BY release
    SQL
    # A stored row the archive no longer has.
    NOT_STAGED = "NOT EXISTS (SELECT 1 FROM #{STAGING} s WHERE s.release = triage_entries.release AND s.package = triage_entries.package " \
                 "AND s.cve_id = triage_entries.cve_id)".freeze
    # The staged rows of the pocket :pocket, one per (package, CVE): the least Ignorable copy, then the first read.
    PICKED = "SELECT DISTINCT ON (package, cve_id) #{COLUMNS.join(', ')} FROM #{STAGING} WHERE release = :pocket " \
             "ORDER BY package, cve_id, #{caution_sql('status')}, seq".freeze
    INSERT = "INSERT INTO triage_entries (tracker, #{COLUMNS.join(', ')}) SELECT :tracker, #{COLUMNS.join(', ')} FROM (#{PICKED}) p".freeze
    # The rows of the pocket the archive adds, changes in what the triage rules read (status, priority, fixed version), or
    # drops, with :tracker and :pocket bound.
    DIFF = <<~SQL.squish.freeze
      WITH s AS (#{PICKED}),
      e AS (SELECT package, cve_id, status, priority, fixed_version FROM triage_entries WHERE tracker = :tracker AND release = :pocket),
      d AS (SELECT COALESCE(s.cve_id, e.cve_id) AS cve_id, e.package IS NULL AS added, s.package IS NULL AS dropped
            FROM s FULL JOIN e ON e.package = s.package AND e.cve_id = s.cve_id
            WHERE s.package IS NULL OR e.package IS NULL
               OR (s.status, s.priority, s.fixed_version) IS DISTINCT FROM (e.status, e.priority, e.fixed_version))
    SQL
    CHURN = "#{DIFF} SELECT count(*) FILTER (WHERE added), count(*) FILTER (WHERE NOT added AND NOT dropped) FROM d".freeze
    HAND_OVER = "#{DIFF} INSERT INTO triage_signal_changes (id, kind, tracker, cve_id, created_at) " \
                "SELECT #{TriageSignalChange::NEXT_ID}, 'tracker', :tracker, cve_id, now() FROM (SELECT DISTINCT cve_id FROM d) changed " \
                "ON CONFLICT #{TriageSignalChange::CVE_TARGET} #{TriageSignalChange::ON_CONFLICT_SET}".freeze

    # Records an import that stored nothing (the archive could not be downloaded or read), audited, in its own transaction.
    def self.record_failure(reason:, origin:, source:, operator: nil, started_at: Time.current)
      TriageImport.transaction do
        import = TriageImport.create!(tracker: TRACKER, origin:, source:, operator:, state: "failed", reason: reason.truncate(512),
                                      started_at:, finished_at: Time.current)
        Audit.record(actor: operator || Audit::SYSTEM, action: Audit::Actions::ADVISORY_TRIAGE_IMPORT_FAILED, target: import,
                     changes: { "tracker" => TRACKER, "origin" => origin, "source" => source, "reason" => import.reason })
        import
      end
    end

    # Takes the lock Ubuntu's imports are serialised by, until the current transaction ends.
    def self.lock!
      connection = TriageEntry.connection
      connection.execute("SELECT pg_advisory_xact_lock(hashtext(#{connection.quote(LOCK_KEY)}))")
    end

    # origin: "feed" or "file". source: the feed's host and path, or the file name. releases: the releases to keep; by
    # default the Ubuntu releases active hosts report, read under the import's lock. time_limit: seconds for reading.
    def initialize(origin:, source:, operator: nil, etag: nil, last_modified: nil, allowed_drops: {}, releases: nil, time_limit: TIME_LIMIT)
      @origin = origin
      @source = Advisories::Record.clean_text(source, 256) || "unknown"
      @operator = operator
      @validators = { etag:, last_modified: }
      @allowed_drops = allowed_drops.to_h.transform_keys(&:to_s)
      @only = releases
      @time_limit = time_limit
    end

    # reader: Advisories::TarXzReader (UbuntuTriage.reader), not read when no active host reports a Ubuntu release.
    def call(reader)
      started_at = Time.current
      @counts = COUNTS.index_with(0)
      @problems = []
      TriageImport.transaction do
        self.class.lock!
        @releases = (@only || DebianTriage::Releases.in_use(TRACKER)).map(&:to_s).uniq.sort
        @pockets = @releases.flat_map { |release| UbuntuTriage.pockets(release) }.sort
        outcomes = @releases.empty? ? {} : read_and_replace(reader)
        held = outcomes.select { |_, o| o["outcome"] == "held_back" }.keys
        removed = remove_unused
        @counts["releases"] = outcomes
        @counts["removed_releases"] = removed
        @counts["no_hosts"] = true if @releases.empty?
        known = DebianTriage::Releases.trackers.fetch(TRACKER, {}).values.uniq.flat_map { |release| UbuntuTriage.pockets(release) }
        import = TriageImport.create!(tracker: TRACKER, origin: @origin, source: @source, operator: @operator, state: held.any? ? "held_back" : "succeeded",
                                      releases: @pockets - held, removed_releases: (known | removed.keys).sort - @pockets,
                                      counts: @counts, problems: @problems, reason: reason(outcomes, held), **@validators, started_at:, finished_at: Time.current)
        action = held.any? ? Audit::Actions::ADVISORY_TRIAGE_IMPORT_HELD_BACK : Audit::Actions::ADVISORY_TRIAGE_IMPORTED
        Audit.record(actor: @operator || Audit::SYSTEM, action:, target: import,
                     changes: { "tracker" => TRACKER, "origin" => @origin, "source" => @source, "counts" => @counts, "reason" => import.reason,
                                "removed" => removed_note(removed) }.compact)
        import
      end
    end

    private

    def connection = TriageEntry.connection

    def read_and_replace(reader)
      create_staging
      @rows = []
      @bytes = 0
      @needles = @releases.map(&:b)
      reader.time_limit = @time_limit if @time_limit && reader.respond_to?(:time_limit=)
      reader.each { |entry| read(entry) }
      flush
      reader_stats(reader)
      replace_pockets.tap { connection.execute("DROP TABLE #{STAGING}") }
    end

    # Dropped first: an import that raised inside an enclosing transaction (a spec's) leaves it behind.
    def create_staging
      connection.execute("DROP TABLE IF EXISTS #{STAGING}")
      connection.execute(<<~SQL.squish)
        CREATE TEMPORARY TABLE #{STAGING} (release varchar(32) NOT NULL, package varchar(128) NOT NULL, cve_id varchar(32) NOT NULL,
          status varchar(16) NOT NULL, priority varchar(16), urgency_raw varchar(64), fixed_version varchar(256), reason varchar(512),
          seq bigserial) ON COMMIT DROP
      SQL
    end

    def read(entry)
      location = entry.location.to_s
      return @counts["skipped_usn"] += 1 if location.start_with?(USN_DOCUMENTS)
      return @counts["skipped_other_documents"] += 1 unless location.start_with?(CVE_DOCUMENTS)

      @counts["documents"] += 1
      return problem(location, nil, entry.problem) if entry.problem
      # The cheap pre-check (UB-SPIKE): bytes that never name a kept release cannot hold one of its rows.
      return @counts["skipped_other_releases"] += 1 unless @needles.any? { |needle| entry.bytes.include?(needle) }

      result = Document.parse(entry.bytes, releases: @releases)
      result.counts.each { |key, n| @counts[key] += n }
      result.problems.each { |cve_id, message| problem(location, cve_id, message) }
      result.rows.each do |row|
        @rows << [ row.release, row.package, row.cve_id, row.status, row.priority, row.priority_raw, row.fixed_version, row.reason ]
        @bytes += row.package.bytesize + row.fixed_version.to_s.bytesize + row.reason.to_s.bytesize + 64
        flush if @rows.size >= BATCH_ROWS || @bytes >= BATCH_BYTES
      end
    end

    def problem(location, cve_id, message)
      @counts["malformed"] += 1
      @problems << { "location" => location.truncate(256), "id" => cve_id, "problem" => message.to_s.truncate(256) }.compact if @problems.size < PROBLEM_LIMIT
    end

    # The reader's own counts (links and other members it skipped, the largest values estimate), when it has any.
    def reader_stats(reader)
      return unless reader.respond_to?(:stats)

      reader.stats.each { |key, n| @counts[key] = n if n.positive? }
    end

    def flush
      return if @rows.empty?

      @counts["rows"] += @rows.size
      raw = connection.raw_connection
      raw.copy_data("COPY #{STAGING} (#{COLUMNS.join(', ')}) FROM STDIN", COPY_ENCODER) { @rows.each { |row| raw.put_copy_data(row) } }
      @rows.clear
      @bytes = 0
    end

    # Per pocket: how many rows are stored, how many the archive has, how many it would drop, and whether it replaced them
    # or was held back.
    def replace_pockets
      stored = TriageEntry.where(tracker: TRACKER, release: @pockets).group(:release).count
      connection.execute("CREATE INDEX ON #{STAGING} (release, package, cve_id)")
      rows = connection.select_rows(TALLY)
      @counts["repeated"] = rows.sum { |_, distinct, all, _| all.to_i - distinct.to_i }
      @counts["conflicting"] = rows.sum { |*, conflicting| conflicting.to_i }
      incoming = rows.to_h { |release, distinct, _| [ release, distinct.to_i ] }
      dropped = TriageEntry.where(tracker: TRACKER, release: @pockets).where(NOT_STAGED).group(:release).count
      @pockets.to_h do |pocket|
        counts = { "stored" => stored.fetch(pocket, 0), "in_file" => incoming.fetch(pocket, 0), "dropped" => dropped.fetch(pocket, 0) }
        next [ pocket, counts.merge("outcome" => "held_back") ] if too_many_dropped?(pocket, counts)

        counts.merge!(hand_over_changes(pocket))
        TriageEntry.where(tracker: TRACKER, release: pocket).delete_all
        connection.execute(bound(INSERT, pocket))
        [ pocket, counts.merge("outcome" => "replaced") ]
      end
    end

    # SQL with :tracker and :pocket bound.
    def bound(sql, pocket) = TriageEntry.sanitize_sql_array([ sql, { tracker: TRACKER, pocket: } ])

    # Before a pocket's rows are replaced: counts the rows the archive adds and those whose triage changed, and hands every
    # CVE added, changed or dropped to the triage run (TriageSignalChange kind tracker, tracker "ubuntu"), in this
    # transaction. { "added" =>, "changed" => }
    def hand_over_changes(pocket)
      added, changed = connection.select_rows(bound(CHURN, pocket)).first
      connection.execute(bound(HAND_OVER, pocket))
      { "added" => added.to_i, "changed" => changed.to_i }
    end

    def too_many_dropped?(pocket, counts)
      return counts["dropped"] > @allowed_drops.fetch(pocket, 0).to_i if @allowed_drops.any?

      counts["dropped"] > counts["stored"] * Advisories.config.withdraw_share
    end

    # Deletes the rows of every pocket this import does not keep (no active host reports its release, or the release
    # table no longer lists it). Expected, so the truncation guard does not apply. { "esm-apps/noble" => 812 }.
    def remove_unused
      TriageEntry.where(tracker: TRACKER).where.not(release: @pockets).group(:release).count.each_key.sort.to_h do |pocket|
        [ pocket, TriageEntry.where(tracker: TRACKER, release: pocket).delete_all ]
      end
    end

    def removed_note(removed)
      return nil if removed.empty?

      known = DebianTriage::Releases.trackers.fetch(TRACKER, {}).values
      parts = removed.map do |pocket, count|
        why = known.include?(UbuntuTriage.release_of(pocket)) ? "no active host reports its release" : "the release table no longer lists its release"
        "#{pocket} (#{count} entries: #{why})"
      end
      "dropped #{parts.to_sentence}; dropping a release the fleet does not use is expected, so the truncation guard does not apply"
    end

    def reason(outcomes, held)
      return held_reason(outcomes, held) if held.any?

      NO_HOSTS if @releases.empty?
    end

    def held_reason(outcomes, held)
      parts = held.map { |pocket| "#{outcomes[pocket]['dropped']} of #{outcomes[pocket]['stored']} stored #{pocket} entries" }
      "the archive would drop #{parts.to_sentence}, so #{held.size == 1 ? 'that pocket keeps its' : 'those pockets keep their'} previous data"
    end
  end
end
