module Advisories
  # Stores the advisories from a Reader (P2-S10, DEC-11), in one transaction, and audits the import.
  #
  # - Idempotent by advisory id and modified: a record whose modified time equals the stored one changes
  #   nothing, and an older one is ignored, so importing the same data twice, or an old archive after a new
  #   one, never moves data backwards. A newer record replaces the advisory and its packages.
  # - A malformed record (Record::Malformed, or a document the Reader could not read) is reported with where
  #   it was and why, and skipped; the valid records still import. This is the choice the spec left to
  #   DEC-11: OSV data is one record per file, so one bad file should not hold back a release's other
  #   advisories. Input that cannot be read at all (Unreadable) imports nothing: the transaction rolls back.
  # - Records with nothing for the fleet's ecosystems are skipped, unless the advisory is stored already: then
  #   the new version replaces it, so an advisory that stops naming a package stops matching it.
  # - Withdrawn advisories are kept and marked. A full import (the scheduled refresh, or FULL=1 for a complete
  #   archive imported by hand) is the whole data set for the ecosystems it has records for: an advisory stored
  #   for one of them that the import does not contain is marked withdrawn as "absent", because OSV moves
  #   withdrawn records out of the ecosystem's archive. That sweep is skipped when any record was malformed,
  #   since the missing advisory may be the one that could not be read.
  # - Every full import is guarded against mass withdrawal (the feed, the rake task, and uploads; P2-S10, P2-S13,
  #   review of #129): the sweep is counted per ecosystem before it writes. If it would withdraw more than
  #   Advisories.config.withdraw_share of an ecosystem's current advisories, or any of them when the import has
  #   fewer than withdraw_min_records records for it, the import raises WithdrawalsRefused with the counts and the
  #   transaction rolls back, unless allowed_withdrawals (an operator's confirmation) names at least that many
  #   for the ecosystem. The rule is the same for every ecosystem; nothing in it is specific to one.
  # - time_limit bounds how long reading and storing may take once the lock is held, and lock_timeout how long
  #   to wait for the lock; past the time limit the import is Unreadable and rolls back. The Ubuntu feed's imports run
  #   with 30 minutes (UB-OSV), about 14x the measured first import, so the Debian refresh is never held behind it for long.
  # - Per feed (UB-OSV, ADR 0036 section 4). An import belongs to one advisory feed (feed: "debian" or "ubuntu") and keeps
  #   only that feed's ecosystems (Advisories::Feeds), so a Ubuntu archive never changes, sweeps or withdraws a Debian
  #   advisory, nor the reverse: a stored advisory with packages of another feed's ecosystems is left alone and counted
  #   (other_feed). An upload (feed: nil) is attributed to the feed of its records' ecosystems; one with records of both
  #   feeds is Unreadable, so nothing is stored.
  # - Livepatch notices (LSN-..., decided here 4) are skipped: counted as skipped_lsn when they name a kept ecosystem, never
  #   as malformed. A refused record (malformed, or oversized: over the reader's bytes or values cap) is also counted per
  #   kept ecosystem it names (malformed_by_ecosystem), which Data sources shows as an error and the host tier as "not
  #   fully checked" (honesty rule 9); one that names none is counted in malformed only. One that may
  #   have named any of them (an archive entry that cannot be read, one cut off, empty or not text, or one over the byte cap
  #   that the reader searched only the start of) is counted as unreadable too, against each ecosystem of the import's
  #   feed that the server shows and the record does not already name (unreadable_by_ecosystem, #485).
  #
  # The result's changed_packages, { "Debian:13" => ["openssl"] }, names every package an added, changed,
  # or withdrawn advisory affects or affected; VulnerabilityMatchJob re-matches them once the import commits (P2-S11).
  class Import
    # all_changed: the ecosystems every package of which is treated as changed (Changed#all).
    Result = Data.define(:import, :changed_packages, :all_changed) do
      def initialize(import:, changed_packages:, all_changed: []) = super
    end

    # The sources an import changed, per ecosystem, for re-matching (P2-S11), bounded (review of #423): past LIMIT
    # distinct names in an ecosystem, it stops collecting them and lists the ecosystem in all, every package of it changed
    # (an explicit state, never a package name: third review of #423), which re-matching reads as every chunk and host
    # on the profiles reading it. So the import's memory no longer grows with the archive's number of packages, and no
    # user-visible cap is added: an archive that changes that much is matched in full, as a first import of a release
    # would be anyway. LIMIT is 10,000, about four times the most a real import changed (2,369 distinct sources, the real
    # Ubuntu archive's first import of Ubuntu:26.04:LTS, 2026-12-12; OSV's Debian archive changes as few). A run's
    # scope then holds at most 10,000 names an ecosystem: 2.6 MB with two ecosystems of 128-character names.
    class Changed
      LIMIT = 10_000

      # all: the ecosystems every package of which is treated as changed, sorted.
      def initialize
        @sets = Hash.new { |hash, key| hash[key] = Set.new }
        @all = Set.new
      end

      def add(ecosystem, package)
        return if @all.include?(ecosystem)

        set = @sets[ecosystem]
        set << package
        return if set.size <= LIMIT

        @all << ecosystem
        @sets.delete(ecosystem)
      end

      def all = @all.sort

      # The named sources of the ecosystems not in all.
      def to_h = @sets.to_h { |ecosystem, packages| [ ecosystem, packages.sort ] }
    end

    BATCH = 500
    # A batch is also stored once its records hold this many range events (review of #423): the per-entry caps bound one
    # entry's parse, not what 500 kept records hold, so a few heavy records (80,000 affected entries each) are stored one
    # or a few at a time, and memory stays bounded whatever the mix. The real archive's heaviest record holds 44 (2026-12-12).
    BATCH_EVENTS = 50_000
    INSERT_SLICE = 5_000
    # Past this largest-record values estimate, the import logs a warning and Data sources says it is near the reader's
    # cap of 1,000,000 (owner decision on #423 item 5: keep the cap, revisit past about 750,000). The real archive's
    # largest is 581,088 (USN-8961-1, 2026-12-08).
    VALUES_WATCH = 750_000
    PROBLEM_LIMIT = 100
    COUNTS = %w[records created updated unchanged older withdrawn absent skipped malformed oversized skipped_lsn rejected_urls].freeze
    LOCK_KEY = "advisories.import".freeze

    # The queued or importing row this import was to finish has been finished meanwhile (AdvisoryUploadPruneJob
    # failed it): nothing is written.
    class Abandoned < StandardError; end

    # A guarded full import would withdraw too many advisories; nothing is written. withdrawals:
    # { "Debian:13" => { "withdraw" => 38_000, "current" => 38_412, "records" => 1 } } for every ecosystem it
    # would withdraw advisories of.
    class WithdrawalsRefused < StandardError
      attr_reader :withdrawals

      def initialize(withdrawals)
        @withdrawals = withdrawals
        parts = withdrawals.map do |ecosystem, w|
          "#{w['withdraw']} of #{w['current']} current #{ecosystem} advisories (the import has #{w['records']} #{w['records'] == 1 ? 'record' : 'records'} for it)"
        end
        super("this full import would mark #{parts.to_sentence} withdrawn, which resolves the findings they produced; nothing was imported")
      end
    end

    # Records a failed import (nothing was stored), audited, in its own transaction. import: a queued or
    # importing row to finish as failed (an upload imported in the background, P2-D06) instead of a new one.
    def self.record_failure(reason:, **)
      record_unimported(state: "failed", action: Audit::Actions::ADVISORY_IMPORT_FAILED, reason:, counts: {}, **)
    end

    # Records a full import the withdrawal guard held back (WithdrawalsRefused): nothing was stored, and it is not
    # a failure (review of #131). Its own state and audit action, advisory.import_held_back, with the counts per
    # ecosystem, so the audit log, Recent imports, and the failure counts tell it apart from a failed import.
    def self.record_held_back(refusal, **)
      record_unimported(state: "held_back", action: Audit::Actions::ADVISORY_IMPORT_HELD_BACK, reason: refusal.message,
                        counts: { "would_withdraw" => refusal.withdrawals }, **)
    end

    def self.record_unimported(state:, action:, reason:, counts:, origin: nil, source: nil, operator: nil, full: false, started_at: Time.current, import: nil, feed: nil)
      AdvisoryImport.transaction do
        outcome = { state:, reason: reason.truncate(512), finished_at: Time.current, counts: }
        if import
          # Locked and checked again: an import finished meanwhile keeps its outcome.
          return import unless import.lock!.in_progress?

          import.update!(outcome)
        else
          import = AdvisoryImport.create!(origin:, source:, full:, operator:, started_at:, feed:, **outcome)
        end
        Audit.record(actor: import.operator || Audit::SYSTEM, action:, target: import,
                     changes: { "feed" => import.feed, "origin" => import.origin, "source" => import.source, "reason" => import.reason, **counts }.compact)
        import
      end
    end
    private_class_method :record_unimported

    # origin: "feed" or "file". source: the name to show and store (the feed's host and path, or the file
    # name), never a credential. record: a queued or importing AdvisoryImport to finish with the result (an
    # upload imported in the background, P2-D06); its origin, source, full, and operator are used. feed: the advisory
    # feed ("debian", "ubuntu"), or nil to take it from the records (an upload).
    def initialize(origin: nil, source: nil, full: false, operator: nil, etag: nil, last_modified: nil, record: nil,
                   allowed_withdrawals: {}, feed: nil)
      raise ArgumentError, "unknown advisory feed #{feed.inspect}" unless feed.nil? || Feeds.key?(feed)

      @given_feed = feed&.to_s
      @allowed_withdrawals = allowed_withdrawals.to_h
      @record = record
      @origin = record&.origin || origin
      @source = record&.source || Record.clean_text(source, 256) || "unknown"
      @full = record ? record.full : full
      @operator = record ? record.operator : operator
      @validators = { etag:, last_modified: }
    end

    # time_limit and lock_timeout: seconds, or nil for none (the feed and the rake task).
    def call(reader, time_limit: nil, lock_timeout: nil)
      started_at = Time.current
      @counts = COUNTS.index_with(0)
      @problems = []
      @unreadable = Hash.new(0) # { ecosystems named => entries that may name others too }
      @changed = Changed.new
      @refilled = {}
      @lost = Hash.new { |hash, ecosystem| hash[ecosystem] = Set.new }
      @seen = Set.new
      @ecosystems = Set.new
      @ecosystem_records = Hash.new(0)
      @feed = @given_feed
      @kept = @feed ? Feeds.ecosystems(@feed) : Ecosystems.imported
      @needles = @kept.to_h { |ecosystem| [ ecosystem, "\"#{ecosystem}\"".b ] }

      AdvisoryImport.transaction do
        connection = AdvisoryImport.connection
        # set_config(..., true) is SET LOCAL: it ends with this transaction.
        connection.execute("SELECT set_config('lock_timeout', #{connection.quote("#{Integer(lock_timeout)}s")}, true)") if lock_timeout
        connection.execute("SELECT pg_advisory_xact_lock(hashtext(#{connection.quote(LOCK_KEY)}))")
        # Each ecosystem's current advisories before this import stores anything: the withdrawal guard's share is
        # of these, so advisories the import adds cannot dilute it (review of #131).
        @current_before = current_by_ecosystem if @full
        @deadline = time_limit && Process.clock_gettime(Process::CLOCK_MONOTONIC) + time_limit
        @time_limit = time_limit
        # One entry's bytes at a time: an archive's entries may be large (48 MiB for Ubuntu's), so only parsed records
        # are batched, by count and by the range events they hold.
        reader.time_limit = time_limit if time_limit && reader.respond_to?(:time_limit=)
        batch = []
        events = 0
        reader.each do |entry|
          check_deadline!
          record = parse(entry)
          next unless record

          batch << record
          events += record.packages.sum { |package| 1 + package.ranges.sum(&:size) }
          next if batch.size < BATCH && events < BATCH_EVENTS

          store(batch)
          batch = []
          events = 0
        end
        store(batch) if batch.any?
        check_deadline!
        count_unreadable!
        reader_stats(reader)
        drop_held!
        sweep_absent if @full && @counts["malformed"].zero?
        first_backports_data! if @full
        @counts["by_ecosystem"] = @ecosystem_records.sort.to_h if @ecosystem_records.any? # Data sources' "22,057 Ubuntu 26.04 LTS"
        changed = @changed.to_h
        all_changed = @changed.all
        @counts["all_changed"] = all_changed if all_changed.any? # past Changed::LIMIT: every host reading them is re-matched
        # changed_packages: what re-matching needs to know this import touched, even after its run (ADR 0028 decision 7).
        outcome = { state: "succeeded", feed: @feed, ecosystems: @ecosystems.to_a.sort, counts: @counts, problems: @problems, **@validators, finished_at: Time.current,
                    changed_packages: changed }
        raise Abandoned, "advisory import #{@record.id} was finished meanwhile" if @record && !@record.lock!.in_progress?

        import = @record ? @record.tap { |r| r.update!(outcome) } : AdvisoryImport.create!(origin: @origin, source: @source, full: @full, operator: @operator, started_at:, **outcome)
        Audit.record(actor: @operator || Audit::SYSTEM, action: Audit::Actions::ADVISORY_IMPORTED, target: import,
                     changes: { "feed" => @feed, "origin" => @origin, "source" => @source, "full" => @full, "ecosystems" => import.ecosystems.join(", "), "counts" => @counts }.compact)
        # Targeted re-matching (P2-S11), after commit; it also evaluates hosts that had no advisory data yet.
        VulnerabilityMatchJob.after_import(changed, all_changed) if changed.any? || all_changed.any? || @ecosystems.any?
        # A changed severity queued its hosts' compliance summaries for a recount, after commit (#193, ADR 0026).
        ComplianceSummaryRecountJob.after_import
        Result.new(import:, changed_packages: changed, all_changed:)
      end
    end

    private

    def check_deadline!
      return unless @deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) > @deadline

      raise Unreadable, "#{@source} took longer than #{@time_limit / 60} minutes to import, so nothing was imported; import it on the server with bin/rails advisories:import"
    end

    def parse(entry)
      @counts["records"] += 1
      raise Record::Malformed, entry.problem if entry.problem

      begin
        Record.parse(entry.bytes, ecosystems: @kept).tap do |record|
          @counts["rejected_urls"] += record.rejected_urls
          if record.skipped_entries.positive?
            @counts["skipped_entries"] = @counts.fetch("skipped_entries", 0) + record.skipped_entries
            by = (@counts["skipped_by_ecosystem"] ||= {})
            record.skipped_by_ecosystem.each { |ecosystem, n| by[ecosystem] = by.fetch(ecosystem, 0) + n }
          end
        end
      rescue StandardError => e
        # A shape Record did not anticipate must not roll back the whole import (review of #103).
        raise e if e.is_a?(Record::Malformed) || e.is_a?(Record::Livepatch)

        raise Record::Malformed, "could not be read (#{e.class.name})"
      end
    rescue Record::Livepatch => e
      @counts[e.kept ? "skipped_lsn" : "skipped"] += 1
      nil
    rescue Record::Malformed => e
      @counts["malformed"] += 1
      @counts["oversized"] += 1 if entry.oversized
      named = entry.named || (entry.bytes ? @needles.filter_map { |ecosystem, needle| ecosystem if entry.bytes.include?(needle) } : [])
      if entry.unreadable? || e.is_a?(Record::Unparsed)
        @counts["unreadable"] = @counts.fetch("unreadable", 0) + 1
        @unreadable[named] += 1
      end
      add_counts("malformed_by_ecosystem", named, 1)
      # ecosystems: the kept ecosystems the record names, so Data sources lists it only under its own (review of #423).
      return if @problems.size >= PROBLEM_LIMIT

      @problems << { "location" => entry.location, "id" => id_of(entry), "problem" => e.message }.merge(named.any? ? { "ecosystems" => named } : {})
      nil
    end

    def add_counts(name, ecosystems, count)
      return if ecosystems.empty?

      by = (@counts[name] ||= {})
      ecosystems.each { |ecosystem| by[ecosystem] = by.fetch(ecosystem, 0) + count }
    end

    # The unreadable entries, beside the ecosystems they name, against each other ecosystem of the feed that hosts are matched as or that has stored advisories
    # (#485; review of #495): a count is cleared only by a full import with data for its ecosystem, so one for a release the
    # feed has nothing for would never go. Once every record is stored: only then is an upload's feed known. One whose
    # records name no feed is counted in the totals only, and is no feed's import.
    def count_unreadable!
      return unless @feed && @unreadable.any?

      matched = Ecosystems.supported.map { |profile| Ecosystems.primary(profile) }
      stored = AdvisoryPackage.where(ecosystem: Feeds.ecosystems(@feed)).distinct.pluck(:ecosystem)
      shown = Feeds.ecosystems(@feed) & (matched | stored)
      @unreadable.each do |named, count|
        %w[malformed_by_ecosystem unreadable_by_ecosystem].each { |name| add_counts(name, shown - named, count) }
      end
    end

    # The members a tar.xz reader skipped (links, devices, unsafe paths, other files), when it skipped any.
    def reader_stats(reader)
      return unless reader.respond_to?(:stats)

      reader.stats.each { |key, n| @counts[key] = n if n.positive? }
      largest = @counts["largest_values"].to_i
      return unless largest > VALUES_WATCH

      Rails.logger.warn("[advisories] #{@source}: its largest record has about #{largest} JSON values, near the reader's cap; " \
                        "revisit the cap (owner item 5 of #423)")
    end

    # The feed of a record or stored advisory's ecosystems: true when it is this import's (and, for an upload, makes it
    # this import's feed), false when another feed's (a feed's import), and Unreadable for an upload with both.
    def own?(ecosystems)
      feeds = ecosystems.filter_map { |ecosystem| Feeds.feed_of(ecosystem) }.uniq
      return true if feeds.empty? || feeds == [ @feed ]
      return false if @given_feed

      raise Unreadable, "#{@source} has records for both #{Feeds::KEYS.map { |key| Feeds.for(key).name }.to_sentence}; split it into one file per distribution, so nothing was imported" if @feed || feeds.size > 1

      @feed = feeds.first
      true
    end

    # The id of a malformed record, when it has a valid one, so the operator can look it up.
    def id_of(entry)
      entry.bytes && Record.id_of(JSON.parse(entry.bytes.dup.force_encoding(Encoding::UTF_8)))
    rescue JSON::ParserError, EncodingError
      nil
    end

    def store(records)
      # The newest version of each id in the batch; an id repeated across batches is compared with what the
      # earlier batch stored, in the same transaction.
      records = records.group_by(&:advisory_id).map { |_, versions| versions.max_by(&:modified_at) }
      existing = Advisory.where(advisory_id: records.map(&:advisory_id)).index_by(&:advisory_id)
      @stored_ecosystems = AdvisoryPackage.where(advisory_id: existing.values.map(&:id)).distinct.pluck(:advisory_id, :ecosystem)
                                          .group_by(&:first).transform_values { |rows| rows.map(&:last).sort }
      @stored_pockets = stored_pockets(existing.values.map(&:id), records)
      changes = records.select do |record|
        stored = existing[record.advisory_id]
        unless own?(record.package_keys.map(&:first)) && (stored.nil? || own?(@stored_ecosystems.fetch(stored.id, [])))
          @counts["other_feed"] = @counts.fetch("other_feed", 0) + 1
          next false
        end

        @seen << record.advisory_id
        record.package_keys.map(&:first).uniq.each do |ecosystem|
          @ecosystems << ecosystem
          @ecosystem_records[ecosystem] += 1
        end
        @newest = [ @newest, record.modified_at ].compact.max
        classify(record, existing[record.advisory_id])
      end
      write(changes, existing) if changes.any?
    end

    # Counts the record and says whether it needs writing. A record as modified as the stored one is written again when
    # it has packages for ecosystems the stored one lacks or lost (an ecosystem this server keeps since then, #274:
    # Debian:14 for trixie's backports); only those ecosystems' packages count as changed (@refilled). Lacking a release
    # kept only for backports that the stored one has is no reason on its own (#304, held!).
    def classify(record, stored)
      outcome =
        if stored.nil? then record.packages.empty? ? "skipped" : "created"
        elsif stored.modified_at > record.modified_at then "older"
        elsif stored.modified_at == record.modified_at && stored.withdrawn_reason != "absent"
          refill?(record, stored) ? "updated" : "unchanged"
        else "updated"
        end
      @counts[outcome] += 1
      @counts["withdrawn"] += 1 if record.withdrawn? && %w[created updated].include?(outcome) && stored&.withdrawn_reason != "withdrawn"
      %w[created updated].include?(outcome)
    end

    # The first full import that keeps a release the fleet's backports can be built from (Backports.complete, #274:
    # Debian:14; #304: Debian:15 after forky's release) changes how every stored backport is matched, not only those
    # whose sources it changed: their sources count as changed.
    def first_backports_data!
      Ecosystems.supported.each do |ecosystem|
        fresh = Ecosystems.backports_releases(ecosystem).select { |from| @ecosystems.include?(from) } - Backports.complete(ecosystem)
        sources = fresh.any? ? Backports.sources(ecosystem) : []
        fresh.each { |from| sources.each { |source| @changed.add(from, source) } }
      end
    end

    def refill?(record, stored)
      ecosystems = record.package_keys.map(&:first).uniq
      had = @stored_ecosystems.fetch(stored.id, [])
      held = held_ecosystems(had - ecosystems)
      held.each { |ecosystem| @lost[ecosystem] << stored.id }
      diff = ((ecosystems.to_set ^ had.to_set) - held) | pockets_changed(record, stored)
      return false if diff.empty?

      @refilled[record.advisory_id] = diff
      true
    end

    # { advisory id => { [ecosystem, package] => pocket } } of the stored rows of ecosystems read for Pro fixes
    # (Ecosystems.pocketed?), for pockets_changed. One read per batch, by the rows' unique index, and none for a batch
    # whose records name no such ecosystem (every Debian batch; review of #461, N3).
    def stored_pockets(ids, records)
      pocketed = records.flat_map { |record| record.packages.map(&:ecosystem) }.uniq.select { |ecosystem| Ecosystems.pocketed?(ecosystem) }
      return {} if ids.empty? || pocketed.empty?

      AdvisoryPackage.where(advisory_id: ids, ecosystem: pocketed).pluck(:advisory_id, :ecosystem, :package, :pocket)
                     .group_by(&:first).transform_values { |rows| rows.to_h { |_, ecosystem, package, pocket| [ [ ecosystem, package ], pocket ] } }
    end

    # The Pro ecosystems whose entries' pockets differ from the stored rows' (UB-MATCH): rows stored before
    # advisory_packages.pocket existed read NULL, so a record as modified as before is written again once, and its Pro
    # sources count as changed, which re-matches their chunks with the pocket.
    def pockets_changed(record, stored)
      had = @stored_pockets.fetch(stored.id, {})
      record.packages.select { |p| Ecosystems.pocketed?(p.ecosystem) && had.key?([ p.ecosystem, p.package ]) && had[[ p.ecosystem, p.package ]] != p.pocket }
            .to_set(&:ecosystem)
    end

    # #304 (review of #309, S2): in a full import, the releases kept only for backports that a stored record has and the
    # incoming one lacks keep their stored rows until the end of the import (held!, drop_held!). An archive with none of
    # that release's data (a mirror without it, or OSV before it publishes the release) must leave backports on their
    # last known data, which then goes stale, never on none, which would resolve their findings. When the import has
    # that release's data, the record's entries for it are really gone, and drop_held! deletes them then. A partial
    # import's record is taken as it is, as before.
    def held_ecosystems(lost) = @full ? (lost & Ecosystems.backports_ecosystems).to_set : Set.new

    # The stored rows of a rewritten record to keep (held_ecosystems); none for a withdrawn record.
    def held!(record, stored_id, old_rows)
      return [] if record.withdrawn?

      held = held_ecosystems(old_rows.map { |row| row["ecosystem"] }.uniq - record.package_keys.map(&:first).uniq)
      held.each { |ecosystem| @lost[ecosystem] << stored_id }
      old_rows.select { |row| held.include?(row["ecosystem"]) }
    end

    # The held rows of the releases this import has data for: deleted, and their packages counted as changed. Those of
    # a release it has none of stay, and are counted (held_entries).
    def drop_held!
      @lost.each do |ecosystem, ids|
        rows = AdvisoryPackage.where(ecosystem:, advisory_id: ids.to_a)
        if @ecosystems.include?(ecosystem)
          rows.distinct.pluck(:package).each { |package| @changed.add(ecosystem, package) }
          rows.delete_all
        else
          @counts["held_entries"] = @counts.fetch("held_entries", 0) + rows.count
        end
      end
    end

    def write(records, existing)
      now = Time.current
      old_keys = AdvisoryPackage.where(advisory_id: existing.values_at(*records.map(&:advisory_id)).compact.map(&:id))
                                .pluck(:advisory_id, :ecosystem, :package).group_by(&:first)
      records.each do |r|
        old = old_keys.fetch(existing[r.advisory_id]&.id, []).map { |_, ecosystem, package| [ ecosystem, package ] }
        held = r.withdrawn? ? Set.new : held_ecosystems(old.map(&:first).uniq - r.package_keys.map(&:first).uniq)
        only = @refilled[r.advisory_id]
        (old.reject { |ecosystem, _| held.include?(ecosystem) } + r.package_keys).each { |ecosystem, package| @changed.add(ecosystem, package) if only.nil? || only.include?(ecosystem) }
      end

      rows = records.map do |r|
        { advisory_id: r.advisory_id, source: @source, summary: r.summary, aliases: r.aliases, severity: r.severity, severity_raw: r.severity_raw,
          cvss_av: r.cvss&.fetch(:av), cvss_pr: r.cvss&.fetch(:pr), cvss_ui: r.cvss&.fetch(:ui),
          reference_url: r.reference_url, published_at: r.published_at, modified_at: r.modified_at, withdrawn_at: r.withdrawn_at,
          withdrawn_reason: (r.withdrawn? ? "withdrawn" : nil), created_at: now, updated_at: now }
      end
      ids = Advisory.upsert_all(rows, unique_by: :advisory_id, returning: %i[id advisory_id], record_timestamps: false,
                                      update_only: rows.first.keys - %i[advisory_id created_at]).rows.to_h(&:reverse)
      hand_to_triage(records, existing, ids)
      columns = %w[advisory_id ecosystem package ranges fixed_version pocket]
      stored_rows = AdvisoryPackage.where(advisory_id: ids.values).pluck(*columns).map { |row| columns.zip(row).to_h }.group_by { |row| row["advisory_id"] }
      AdvisoryPackage.where(advisory_id: ids.values).delete_all
      packages = records.flat_map do |r|
        r.packages.map { |p| { advisory_id: ids.fetch(r.advisory_id), ecosystem: p.ecosystem, package: p.package, ranges: p.ranges, fixed_version: p.fixed_version, pocket: p.pocket } }
      end
      packages += records.flat_map { |r| held!(r, ids.fetch(r.advisory_id), stored_rows.fetch(ids.fetch(r.advisory_id), [])) }.map(&:symbolize_keys)
      # In slices, so one heavy record's rows never make one huge statement (review of #423).
      packages.each_slice(INSERT_SLICE) { |slice| AdvisoryPackage.insert_all(slice) }
    end

    # VT-SIGNALS (#257): a stored advisory is handed to the triage run (VT-S05), in this transaction, when its CVSS vector
    # parts or severity changed, or when its CVE set gained or lost a CVE that is in KEV or in the EPSS high band (rules
    # N1 and N2 key on an advisory's CVEs; review of #269). A new advisory needs no hand-off: its findings are triaged
    # when they are matched.
    def hand_to_triage(records, existing, ids)
      cve_changes = {}
      changed = records.filter_map do |r|
        stored = existing[r.advisory_id] or next
        cve_changes[r.advisory_id] = cves(stored.advisory_id, stored.aliases) ^ cves(r.advisory_id, r.aliases)
        parts = r.cvss ? r.cvss.values_at(:av, :pr, :ui) : [ nil, nil, nil ]
        r.advisory_id if [ stored.cvss_av, stored.cvss_pr, stored.cvss_ui, stored.severity ] != [ *parts, r.severity ]
      end
      signalled = signalled_cves(cve_changes.values.reduce(Set.new, :|))
      changed |= cve_changes.filter_map { |advisory_id, diff| advisory_id if diff.intersect?(signalled) }
      TriageSignalChange.record!(:advisory, advisory_ids: changed.map { |advisory_id| ids.fetch(advisory_id) })
    end

    # An advisory's CVE ids, as the triage looks them up (AdvisoryCves, UB-CVE-IDS).
    def cves(advisory_id, aliases) = AdvisoryCves.of(advisory_id, aliases).to_set

    # Those of the CVEs in KEV or in the EPSS high band.
    def signalled_cves(cves)
      return Set.new if cves.empty?

      (KevEntry.where(cve_id: cves.to_a).pluck(:cve_id) + EpssScore.where(cve_id: cves.to_a, band: "high").pluck(:cve_id)).to_set
    end

    # Marks withdrawn, as absent, the current advisories of the imported ecosystems that this full import did
    # not contain.
    def sweep_absent
      return if @ecosystems.empty?

      # Only advisories no newer than the newest record here: an older archive, or an older download that
      # imports after a newer one, cannot know about advisories published since, so their absence proves
      # nothing (review of #103).
      # Never an advisory that also has packages of another feed's ecosystems (UB-OSV): a Ubuntu import sweeps only Ubuntu's.
      stored = Advisory.current.where(id: AdvisoryPackage.where(ecosystem: @ecosystems.to_a).select(:advisory_id))
                       .where.not(id: AdvisoryPackage.where.not(ecosystem: Feeds.ecosystems(@feed)).select(:advisory_id))
                       .where(modified_at: ..@newest).pluck(:id, :advisory_id)
      absent = stored.reject { |_, advisory_id| @seen.include?(advisory_id) }.map(&:first)
      return if absent.empty?

      check_withdrawals!(absent)

      absent.each_slice(BATCH) do |ids|
        AdvisoryPackage.where(advisory_id: ids).pluck(:ecosystem, :package).each { |ecosystem, package| @changed.add(ecosystem, package) }
        Advisory.where(id: ids).update_all(withdrawn_at: Time.current, withdrawn_reason: "absent", updated_at: Time.current)
      end
      @counts["absent"] = absent.size
    end

    # Refuses a guarded full import that would withdraw too much of an ecosystem (see the class comment), before
    # the sweep writes: raising rolls back the records stored so far too.
    #
    # "current" is the ecosystem's current advisories before this import (@current_before). An allowance (an
    # operator's confirmation) is a ceiling, not a bypass (review of #131): once one is given, each ecosystem may
    # withdraw at most its allowed count (none for an ecosystem it does not name), whatever the thresholds say.
    def check_withdrawals!(absent)
      withdraw = AdvisoryPackage.where(advisory_id: absent, ecosystem: @ecosystems.to_a).group(:ecosystem).distinct.count(:advisory_id)
      withdrawals = withdraw.sort.to_h do |ecosystem, count|
        [ ecosystem, { "withdraw" => count, "current" => @current_before.fetch(ecosystem, 0), "records" => @ecosystem_records[ecosystem] } ]
      end
      too_many = withdrawals.any? do |ecosystem, w|
        next w["withdraw"] > @allowed_withdrawals.fetch(ecosystem, 0).to_i if @allowed_withdrawals.any?

        w["withdraw"] > w["current"] * Advisories.config.withdraw_share || w["records"] < Advisories.config.withdraw_min_records
      end
      raise WithdrawalsRefused, withdrawals if too_many
    end

    def current_by_ecosystem = Advisory.current.joins(:packages).group("advisory_packages.ecosystem").distinct.count(:id)
  end
end
