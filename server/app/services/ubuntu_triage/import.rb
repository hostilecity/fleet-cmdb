module UbuntuTriage
  # Stores Ubuntu's triage from Canonical's VEX archive (UB-S12, UB-S13; ADR 0036 sections 4 and 5) and audits the import.
  # Debian's tracker import (DebianTriage::Import) is untouched by it: each import reads, replaces and drops only its own
  # tracker's rows.
  #
  # - Only the releases active hosts report are kept (DebianTriage::Releases.in_use("ubuntu"), as for Debian, #135), each in
  #   its pockets (UbuntuTriage.pockets: "resolute", "esm-infra/resolute", "esm-apps/resolute"), so ESM rows are never
  #   dropped because no host reports a pocket.
  # - Two steps (review of #460). The archive is read and mapped outside any transaction, into one temporary file of COPY
  #   rows per pocket (21 MB in all for the real archive), each unlinked as soon as it is created, so nothing is left
  #   behind even if the process is killed; no transaction, xid or pooled connection is held for the minutes the read
  #   takes. Then one short transaction takes the lock, checks the guards against the rows read, copies only the pockets
  #   that pass into a staging table, and applies their changes: readers see a pocket's old rows or its new rows, never a
  #   mix. An archive older than one stored meanwhile (two reads at once; review of #460) stores nothing. That step has its own time limit
  #   (STORE_SECONDS, each statement and the whole), apart from the read's wall-clock limit (UbuntuTriage::TIME_LIMIT),
  #   and the read's wall time is recorded (counts "read_seconds") so Data sources can warn before the limit bites.
  # - Only the differences are written: a row the archive no longer has, or whose stored values changed, is deleted, and
  #   a new or changed one inserted, so an unchanged archive writes nearly nothing (review of #460).
  # - Rows and bytes are capped while the file is written (MAX_ROWS, about 3x the real archive's 322,036 rows; MAX_BYTES,
  #   256 MiB, about 12x its 20.7 MB), and every field of a row is bounded (a reason to REASON_BYTES), so an archive past
  #   either cap is refused before any staging table exists and stores nothing: disk, not only memory, is bounded (threat
  #   model U3; second review of #460).
  # - Documents: vex/cve/ documents are read (UbuntuTriage::Document); vex/usn/ documents repeat the CVE documents' fixed
  #   statements and are skipped and counted, as are other documents (the reader counts other files). A document whose bytes name no kept release is skipped
  #   before it is parsed (skipped_other_releases): it cannot hold one of its rows.
  # - The rows are written in batches flushed by row count and by size, so memory holds at most one document and one
  #   batch. A (pocket, source, CVE) given twice (none on 2026-12-08) is stored once, counted as repeated, and when
  #   the copies disagree the less Ignorable one is kept (ADR 0036 section 5's rule for two rows), counted as conflicting.
  # - Truncation guard (as Debian's): a pocket whose stored rows the archive would drop more than
  #   Advisories.config.withdraw_share of keeps its previous rows, and the import is held back with the counts, each pocket
  #   against its own previous count. allowed_drops ({ "esm-apps/resolute" => 40 }) is a ceiling, not a bypass. The
  #   growth guard matches it (reviews of #460): a pocket that would grow by more than that share is held back too, an
  #   empty one included (esm-infra/resolute is empty today), and allowed_growth names a ceiling for a pocket. Both guards
  #   always allow CHANGE_FLOOR rows, so rows a growth let in can always leave at the next genuine import without an
  #   operator. Only a first import (no Ubuntu row stored at all) may fill pockets up to the caps. The guards are checked
  #   from the rows read before anything is staged (a pocket's rows read bound what it can add and drop), so a held-back
  #   pocket is never staged, then again exactly on the staged rows.
  # - A pocket no kept release has is deleted without the guard, and the audit entry says so.
  # - The rows each pocket's replacement adds, or changes in what the triage rules read (status, priority, fixed version),
  #   or drops are handed to the daily coalesced re-triage as TriageSignalChange kind tracker, tracker "ubuntu", in the
  #   import's transaction. Nothing here touches a finding.
  # - A document that cannot be parsed or mapped, for any reason, is a problem (malformed, the first PROBLEM_LIMIT listed)
  #   and the import carries on, as the OSV import does. Writing the rows is not covered by that: a full disk fails the
  #   import (second review of #460). An archive that cannot be read (a cap, the time limit, corruption:
  #   Advisories::Unreadable) stores nothing.
  # - Data sources' counts per pocket and status are stored with the import (counts "stored_statuses"), so its panel
  #   reads no rows.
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
    COUNTS = %w[documents statements rows binary_only no_distro other_pockets encoded_products skipped_usn skipped_other_documents
                skipped_other_releases malformed repeated conflicting].freeze
    # Rows read per import: about 3x the real archive's 322,036 (2026-12-08), sized like the other VEX caps.
    MAX_ROWS = 1_000_000
    # Bytes of rows read per import: about 12x the real archive's 20.7 MB of COPY rows (second review of #460).
    MAX_BYTES = 256.megabytes
    # A row's reason, in bytes (its 512 characters could be 2 KiB), so no row is more than about 1.6 KB.
    REASON_BYTES = 1_024
    FILE_PREFIX = "ubuntu-triage-".freeze
    # The store step's time limit, apart from the read's.
    STORE_SECONDS = 300
    # A pocket may always change by this many rows, beside Advisories.config.withdraw_share of its stored rows.
    CHANGE_FLOOR = 1_000
    PICK = "ubuntu_triage_picked".freeze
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
    # The staged rows, one per (pocket, package, CVE): the least Ignorable copy, then the first read.
    PICKED = "CREATE TEMPORARY TABLE #{PICK} ON COMMIT DROP AS SELECT DISTINCT ON (release, package, cve_id) #{COLUMNS.join(', ')} " \
             "FROM #{STAGING} ORDER BY release, package, cve_id, #{caution_sql('status')}, seq".freeze
    # A stored row the archive no longer has.
    NOT_PICKED = "NOT EXISTS (SELECT 1 FROM #{PICK} p WHERE p.release = triage_entries.release AND p.package = triage_entries.package " \
                 "AND p.cve_id = triage_entries.cve_id)".freeze
    # The rows of the pocket :pocket the archive adds, changes in what the triage rules read (status, priority, fixed
    # version), or drops, with :tracker and :pocket bound.
    DIFF = <<~SQL.squish.freeze
      WITH s AS (SELECT package, cve_id, status, priority, fixed_version FROM #{PICK} WHERE release = :pocket),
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
    # Only the differences (review of #460): every stored row of the pocket that the archive does not have with the same
    # values goes, and every picked row not stored (new, or just deleted as changed) comes in.
    DELETE_CHANGED = <<~SQL.squish.freeze
      DELETE FROM triage_entries e WHERE e.tracker = :tracker AND e.release = :pocket AND NOT EXISTS
        (SELECT 1 FROM #{PICK} p WHERE p.release = e.release AND p.package = e.package AND p.cve_id = e.cve_id
           AND (p.status, p.priority, p.urgency_raw, p.fixed_version, p.reason) IS NOT DISTINCT FROM (e.status, e.priority, e.urgency_raw, e.fixed_version, e.reason))
    SQL
    INSERT_NEW = <<~SQL.squish.freeze
      INSERT INTO triage_entries (tracker, #{COLUMNS.join(', ')}) SELECT :tracker, #{COLUMNS.map { |c| "p.#{c}" }.join(', ')} FROM #{PICK} p
      WHERE p.release = :pocket AND NOT EXISTS
        (SELECT 1 FROM triage_entries e WHERE e.tracker = :tracker AND e.release = p.release AND e.package = p.package AND e.cve_id = p.cve_id)
    SQL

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
    # default the Ubuntu releases active hosts report, read as the import starts. time_limit: seconds for reading.
    def initialize(origin:, source:, operator: nil, etag: nil, last_modified: nil, allowed_drops: {}, allowed_growth: {}, releases: nil, time_limit: TIME_LIMIT)
      @origin = origin
      @source = Advisories::Record.clean_text(source, 256) || "unknown"
      @operator = operator
      @validators = { etag:, last_modified: }
      @allowed_drops = allowed_drops.to_h.transform_keys(&:to_s)
      @allowed_growth = allowed_growth.to_h.transform_keys(&:to_s)
      @only = releases
      @time_limit = time_limit
    end

    # reader: Advisories::TarXzReader (UbuntuTriage.reader), not read when no active host reports a Ubuntu release. The read
    # runs outside any transaction; only the store step holds one.
    def call(reader)
      started_at = Time.current
      @counts = COUNTS.index_with(0)
      @problems = []
      @releases = (@only || DebianTriage::Releases.in_use(TRACKER)).map(&:to_s).uniq.sort
      @pockets = @releases.flat_map { |release| UbuntuTriage.pockets(release) }.sort
      @files = {}
      @read_rows = Hash.new(0)
      self.class.sweep
      read_all(reader) unless @releases.empty?
      store(started_at)
    ensure
      @files&.each_value(&:close)
    end

    # Removes files an import left behind before files were unlinked at once, or if a process died between creating one
    # and unlinking it: any of ours older than the read's limit.
    def self.sweep(dir: Dir.tmpdir, now: Time.current)
      Dir.glob(File.join(dir, "#{FILE_PREFIX}*")).each do |path|
        File.unlink(path) if File.file?(path) && File.mtime(path) < now - TIME_LIMIT
      rescue SystemCallError
        nil # gone meanwhile, or not ours to remove
      end
    end

    private

    def connection = TriageEntry.connection

    # Reads the archive into one file of COPY rows per pocket, outside any transaction.
    def read_all(reader)
      @rows = []
      @bytes = 0
      @needles = @releases.map(&:b)
      read_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      reader.time_limit = @time_limit if @time_limit && reader.respond_to?(:time_limit=)
      reader.each { |entry| read(entry) }
      flush
      @files.each_value(&:flush)
      @counts["read_seconds"] = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - read_started).round
      reader_stats(reader)
    end

    # The short transaction: lock, check the guards, stage the pockets that pass, apply their changes, record and audit.
    def store(started_at)
      TriageImport.transaction do
        self.class.lock!
        newer = newer_import(started_at)
        next newer if newer

        @store_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + STORE_SECONDS
        store_started = @store_deadline - STORE_SECONDS
        outcomes = @releases.empty? ? {} : stage_and_apply
        held = outcomes.select { |_, o| o["outcome"] == "held_back" }.keys
        removed = timed { remove_unused }
        @counts["releases"] = outcomes
        @counts["removed_releases"] = removed
        @counts["no_hosts"] = true if @releases.empty?
        @counts["stored_statuses"] = timed { stored_statuses }
        @counts["store_seconds"] = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - store_started).round(1)
        # The import's own record and audit run with no statement limit (second review of #460): the store is done.
        connection.execute("SET LOCAL statement_timeout TO DEFAULT")
        known = DebianTriage::Releases.trackers.fetch(TRACKER, {}).values.uniq.flat_map { |release| UbuntuTriage.pockets(release) }
        import = TriageImport.create!(tracker: TRACKER, origin: @origin, source: @source, operator: @operator, state: held.any? ? "held_back" : "succeeded",
                                      releases: @pockets - held, removed_releases: (known | removed.keys).sort - @pockets,
                                      counts: @counts, problems: @problems, reason: reason(outcomes, held), **@validators, started_at:, finished_at: Time.current)
        action = held.any? ? Audit::Actions::ADVISORY_TRIAGE_IMPORT_HELD_BACK : Audit::Actions::ADVISORY_TRIAGE_IMPORTED
        Audit.record(actor: @operator || Audit::SYSTEM, action:, target: import,
                     changes: { "tracker" => TRACKER, "origin" => @origin, "source" => @source, "counts" => @counts.except("stored_statuses"),
                                "reason" => import.reason, "removed" => removed_note(removed) }.compact)
        import
      end
    end

    # An import of this tracker that stored data after this one started reading, so from an archive at least as new; this
    # one's may be older, so it stores nothing (second review of #460: two reads can run at once, and the stores are
    # serialised by the lock in the order the reads finish). Nil when there is none.
    def newer_import(started_at)
      TriageImport.where(tracker: TRACKER).stored.where.not("counts ? 'not_modified'")
                  .where(TriageImport.arel_table[:started_at].gt(started_at)).order(:finished_at).last
    end

    # The guards from the rows read, before anything is staged: a pocket's rows read bound what it can add (at most all of
    # them are new) and drop (at least the stored rows it does not have room for). A pocket held here is never staged, and
    # with every pocket held no staging table is built (second review of #460).
    def stage_and_apply
      @stored = timed { TriageEntry.where(tracker: TRACKER, release: @pockets).group(:release).count }
      @first_import = timed { !TriageEntry.where(tracker: TRACKER).exists? }
      early = @pockets.to_h do |pocket|
        counts = { "stored" => @stored.fetch(pocket, 0), "in_file" => @read_rows[pocket], "dropped" => [ @stored.fetch(pocket, 0) - @read_rows[pocket], 0 ].max }
        [ pocket, counts.merge("cause" => held_cause(pocket, counts)) ]
      end
      held, staged = early.partition { |_, o| o["cause"] }.map(&:to_h)
      held.transform_values! { |o| o.merge("outcome" => "held_back") }
      # A pocket with nothing stored and nothing read has nothing to apply (esm-infra/resolute today).
      idle, staged = staged.partition { |_, o| o["stored"].zero? && o["in_file"].zero? }.map(&:to_h)
      held.merge!(idle.transform_values { |o| o.except("cause").merge("added" => 0, "changed" => 0, "written" => 0, "outcome" => "replaced") })
      return held if staged.empty?

      timed { create_staging }
      staged.each_key { |pocket| timed { copy_in(@files[pocket]) } if @files[pocket] }
      timed { connection.execute(PICKED) }
      timed { connection.execute("CREATE INDEX ON #{PICK} (release, package, cve_id)") }
      held.merge(replace_pockets(staged.keys))
    end

    # Runs a step of the store, each statement limited to the time left (SET LOCAL, so it ends with the transaction), and
    # refuses once the store's time is up: nothing is stored then.
    def timed
      left = @store_deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise Advisories::Unreadable, store_too_slow unless left.positive?

      connection.execute("SELECT set_config('statement_timeout', #{connection.quote("#{(left * 1000).ceil}ms")}, true)")
      yield
    rescue ActiveRecord::QueryCanceled
      raise Advisories::Unreadable, store_too_slow
    end

    def store_too_slow = "#{@source} took longer than #{STORE_SECONDS / 60} minutes to store, so nothing was imported"

    # Dropped first: an import that raised inside an enclosing transaction (a spec's) leaves it behind.
    def create_staging
      connection.execute("DROP TABLE IF EXISTS #{PICK}")
      connection.execute("DROP TABLE IF EXISTS #{STAGING}")
      connection.execute(<<~SQL.squish)
        CREATE TEMPORARY TABLE #{STAGING} (release varchar(32) NOT NULL, package varchar(128) NOT NULL, cve_id varchar(32) NOT NULL,
          status varchar(16) NOT NULL, priority varchar(16), urgency_raw varchar(64), fixed_version varchar(256), reason varchar(512),
          seq bigserial) ON COMMIT DROP
      SQL
    end

    def copy_in(file)
      file.flush
      file.rewind
      raw = connection.raw_connection
      raw.copy_data("COPY #{STAGING} (#{COLUMNS.join(', ')}) FROM STDIN") do
        while (chunk = file.read(1.megabyte))
          raw.put_copy_data(chunk)
        end
      end
    end

    def read(entry)
      location = entry.location.to_s
      return @counts["skipped_usn"] += 1 if location.start_with?(USN_DOCUMENTS)
      return @counts["skipped_other_documents"] += 1 unless location.start_with?(CVE_DOCUMENTS)

      @counts["documents"] += 1
      return problem(location, nil, entry.problem) if entry.problem
      # The cheap pre-check (UB-SPIKE): bytes that never name a kept release cannot hold one of its rows. A document with a
      # percent sign is parsed anyway, since a purl may encode the release (review of #460).
      return @counts["skipped_other_releases"] += 1 unless entry.bytes.include?("%") || @needles.any? { |needle| entry.bytes.include?(needle) }

      result = begin
        Document.parse(entry.bytes, releases: @releases)
      rescue StandardError => e
        # A shape the mapping did not anticipate never stops the import (review of #460), as in the OSV import. Only the
        # parse is covered: writing the rows (add, flush) is not, so a full disk fails the import (second review).
        return problem(location, nil, "could not be read (#{e.class.name})")
      end
      add(location, result)
    end

    def add(location, result)
      result.counts.each { |key, n| @counts[key] += n }
      result.problems.each { |cve_id, message| problem(location, cve_id, message) }
      result.rows.each do |row|
        @rows << [ row.release, row.package, row.cve_id, row.status, row.priority, row.priority_raw, row.fixed_version, row.reason&.truncate_bytes(REASON_BYTES, omission: "…") ]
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

    # Writes the batch to its pockets' files, refusing the archive past MAX_ROWS or MAX_BYTES (reviews of #460), checked
    # before each row is written.
    def flush
      return if @rows.empty?

      @counts["rows"] += @rows.size
      raise Advisories::Unreadable, "#{@source} has more than #{MAX_ROWS.to_fs(:delimited)} rows for the kept releases, so nothing was imported" if @counts["rows"] > MAX_ROWS

      @rows.each do |row|
        line = COPY_ENCODER.encode(row)
        @counts["row_bytes"] = @counts.fetch("row_bytes", 0) + line.bytesize
        raise Advisories::Unreadable, "#{@source} has more than #{MAX_BYTES / 1.megabyte} MiB of rows for the kept releases, so nothing was imported" if @counts["row_bytes"] > MAX_BYTES

        file(row.first).write(line)
        @read_rows[row.first] += 1
      end
      @rows.clear
      @bytes = 0
    end

    # A pocket's file, created on its first row and unlinked at once: the open file stays usable, and nothing is left on
    # disk if the process is killed (second review of #460).
    def file(pocket)
      @files[pocket] ||= Tempfile.create([ FILE_PREFIX, ".copy" ], binmode: true).tap { |file| File.unlink(file.path) }
    end

    # Per pocket: how many rows are stored, how many the archive has, how many it would drop, and whether it replaced them
    # or was held back.
    def replace_pockets(pockets)
      rows = timed { connection.select_rows(TALLY) }
      @counts["repeated"] = rows.sum { |_, distinct, all, _| all.to_i - distinct.to_i }
      @counts["conflicting"] = rows.sum { |*, conflicting| conflicting.to_i }
      incoming = rows.to_h { |release, distinct, _| [ release, distinct.to_i ] }
      dropped = timed { TriageEntry.where(tracker: TRACKER, release: pockets).where(NOT_PICKED).group(:release).count }
      pockets.to_h do |pocket|
        counts = { "stored" => @stored.fetch(pocket, 0), "in_file" => incoming.fetch(pocket, 0), "dropped" => dropped.fetch(pocket, 0) }
        cause = held_cause(pocket, counts)
        next [ pocket, counts.merge("cause" => cause, "outcome" => "held_back") ] if cause

        counts.merge!(timed { hand_over_changes(pocket) })
        deleted = timed { connection.exec_delete(bound(DELETE_CHANGED, pocket)) }
        inserted = timed { connection.exec_update(bound(INSERT_NEW, pocket)) }
        [ pocket, counts.merge("written" => deleted + inserted, "outcome" => "replaced") ]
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

    # Data sources' counts, read once here so its panel reads no rows: { pocket => { status => rows } }.
    def stored_statuses
      TriageEntry.where(tracker: TRACKER).group(:release, :status).count.each_with_object({}) do |((pocket, status), n), all|
        (all[pocket] ||= {})[status] = n
      end
    end

    # Why a pocket is held back, "dropped" or "growth", or nil.
    def held_cause(pocket, counts)
      if too_many_dropped?(pocket, counts) then "dropped"
      elsif too_much_growth?(pocket, counts) then "growth"
      end
    end

    # The change a guard always allows: the share of the stored rows, and CHANGE_FLOOR.
    def allowance(counts) = [ counts["stored"] * Advisories.config.withdraw_share, CHANGE_FLOOR ].max

    # Abnormal growth, as the drop guard (reviews of #460), an empty pocket included; only a first import is exempt.
    def too_much_growth?(pocket, counts)
      growth = counts["in_file"] - counts["stored"]
      return growth > @allowed_growth[pocket].to_i if @allowed_growth.key?(pocket)
      return false if @first_import

      growth > allowance(counts)
    end

    def too_many_dropped?(pocket, counts)
      return counts["dropped"] > @allowed_drops.fetch(pocket, 0).to_i if @allowed_drops.any?

      counts["dropped"] > allowance(counts)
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
      parts = held.map do |pocket|
        o = outcomes[pocket]
        if o["cause"] == "dropped" then "drop #{o['dropped']} of #{o['stored']} stored #{pocket} entries"
        else "grow #{pocket} from #{o['stored']} to #{o['in_file']} entries"
        end
      end
      "the archive would #{parts.to_sentence}, so #{held.size == 1 ? 'that pocket keeps its' : 'those pockets keep their'} previous data"
    end
  end
end
