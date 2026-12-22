class EvaluationRun
  # A re-triage (VT-BUCKETS #259, VT-S05, the epic's VT-M6): after an exploitation signal, an advisory's vector or
  # severity, or Debian's triage changed, the base bucket of the chunk verdicts holding the advisories concerned is
  # recomputed, then the transitions of the hosts on sets holding a chunk whose base bucket or KEV flag changed run
  # (ADR 0028's path), in the run's batches (VulnerabilityMatcher, locked in host id order and sized by lock time).
  #
  # - prepare! (once, as the run fans out) follows TriageSignalChange's claim protocol: it claims pending changes
  #   (oldest first, no lock), recomputes from the current data (VulnerabilityTriage::Base.refresh!, which commits),
  #   records the chunks that changed (triage_run_chunks), and only then releases the claimed rows, outside any
  #   transaction. A run that fails before that releases nothing. kev rows are processed with the advisory rows in one
  #   pass that reads the data after both were claimed, so an alias an advisory import added before a KEV import
  #   committed its CVE is covered by the kev row.
  # - Each host re-triages only the findings of the advisories concerned (VulnerabilityMatcher.retriage!): a signal or
  #   tracker change moves nothing else, so a KEV listing costs a host its few findings of that advisory, not its
  #   thousands. A full run, or one naming more than ADVISORY_LIMIT advisories, runs the hosts' whole transitions.
  # - Which changes: reason "kev" (a KEV import or a KEV clear; started at once) claims kev, kev_all, and advisory;
  #   "daily" (TriageDailyJob, after the daily EPSS import) claims every kind, so EPSS and tracker changes are coalesced
  #   into one run a day; "all" (the migration that adds the buckets, bin/rails vulnerabilities:triage) recomputes
  #   every verdict and every host. A kev_all change (KEV data appeared or was cleared, so rule I5 turns on or off
  #   everywhere) makes the run "all" too.
  # - Staleness starts nothing and rewrites nothing (B1): only stored data changing does.
  # - A failed run can be started again (the Data sources page, EvaluationRun.retry!): a prepared run with batches left
  #   carries on from them; one never split carries on preparing from its checkpoint (#295), claiming nothing again. A
  #   later run covers an earlier one only when it re-runs every host the earlier one would: a full run, which covers
  #   any prepared one (#295: no run carries another's chunks), so latest-wins never drops a host.
  class Triage
    AT_ONCE = %w[kev kev_all advisory].freeze
    REASONS = %w[kev daily all].freeze
    # A page of the claim (#312): the run claims every pending change, this many a transaction.
    CLAIM = 1_000
    CHUNK_BATCH = 5_000
    # Up to this many advisories, the run re-triages only their findings on each host (VulnerabilityMatcher.retriage!,
    # about 1 ms a host); above it (a first tracker import names most of them), each host's transitions run in full,
    # about 80 ms a host at 4,450 findings: 21 thread-hours at a million hosts, as the migration's full run costs. The
    # prepared scope keeps the advisory ids up to this limit only, so it bounds that row; while the run prepares, they
    # are read from its claims, not kept (#295).
    ADVISORY_LIMIT = 20_000

    # Deletes runs' triage_run_sets rows once the current transaction commits (fifth review of #277: up to about
    # 900,000 rows a run at a million hosts, which nothing reads once the run has finished or been superseded, since
    # every run reads only the sets it recorded itself).
    def self.drop_sets(run_ids) = ActiveRecord.after_all_transactions_commit { TriageRunSet.where(evaluation_run_id: run_ids).delete_all }

    # Starts a run once the current transaction commits.
    def self.start_after_commit(reason) = EvaluationRun.after_commit_start("triage", { "reason" => reason })

    def initialize(scope, run_id = nil)
      @scope = scope.to_h.stringify_keys
      @run_id = run_id
    end

    attr_reader :scope, :run_id

    def reason = scope["reason"]
    def full? = scope["full"] == true || reason == "all"
    def prepared? = scope["prepared"] == true
    def chunk_runs = Array(scope["chunk_runs"]).map(&:to_i)
    # The advisories whose findings it re-triages, or nil for every finding of its hosts (a full run, or more than
    # ADVISORY_LIMIT advisories).
    def advisory_ids = full? ? nil : scope["advisory_ids"]&.map(&:to_i)

    # The steps of prepare! (EvaluationRun::Checkpoint, #295).
    STEPS = %w[claim refresh sets].freeze

    # Claims, recomputes, records, releases; returns the scope the run keeps (EvaluationRun#fan_out! stores it too).
    # Crash-safe (review of #277, B2, and its re-checks): the run's id is in its stored scope before anything is recorded
    # under it, each slice's changed chunks are recorded in the transaction that changes them, and the prepared scope is
    # stored before the claims are released. A run whose job died with its worker (Solid Queue fails a killed worker's
    # job without a retry) is resumed by EvaluationRunWatchJob, at most EvaluationRun::RESUMES times in a row with no
    # progress.
    #
    # It carries on from its checkpoint (#295), so a resume, or the retry of a run never split, does not prepare again
    # from the start:
    # - claim: every change pending as the claim starts, a page of CLAIM at a time by keyset (#312, claim!); each page's
    #   rows go into triage_run_claims in the transaction that moves the cursor to its last id (a table, not the scope,
    #   so the scope stays small for Data sources and for every rewrite of it: review of #308), with whether the run is
    #   full, its id and the claim's bound in the scope. A resume carries on after the cursor, up to the same bound. A
    #   change recorded since the claim started (a new row, or one recorded again) has a new id: one above the bound, or
    #   below the cursor, stays pending for the next run, delayed, never lost; one between the two (its id was drawn
    #   before the bound was read, and committed since) is claimed by this run too, which is harmless. Each attempt reads its advisories from the claimed rows that still exist; one
    #   another run released was re-triaged by that run.
    # - refresh: the chunks after the cursor, in id order (in SQL, review of #308), CHUNK_BATCH at a time, the cursor
    #   moving after each; a slice killed part way is recomputed again (it writes only the verdicts that change, and
    #   records its changed chunks and adds to the totals with them, so the totals are exact). The signals barrier is taken again on every attempt,
    #   before the chunks are read. A chunk below the cursor that came to hold an advisory since was matched after the
    #   first barrier, so it read the new signals itself.
    # - sets: the sets holding the recorded chunks, in one statement (idempotent), stored with the prepared scope as the
    #   checkpoint moves past it. Then the claims are released and their rows deleted; a run killed between the two
    #   releases them as it is resumed.
    def prepare!(checkpoint = Checkpoint.detached(STEPS))
      if prepared?
        release_claimed!
        return scope
      end

      claim!(checkpoint)
      advisory_ids = full? ? nil : claimed_advisories
      VulnerabilityMatcher::Chunks.signals_barrier! # every match that read the signals before they changed has committed
      refresh!(checkpoint, advisory_ids) unless checkpoint.done?("refresh")
      checkpoint.step!("sets") do
        record_sets! unless full?
        @scope = scope.merge("prepared" => true, "sets_run" => (@run_id unless full?), "changes" => claims.count, "advisories" => advisory_ids&.size,
                             "advisory_ids" => (advisory_ids.sort if advisory_ids && advisory_ids.size <= ADVISORY_LIMIT),
                             "chunks_changed" => full? ? totals.first : TriageRunChunk.where(evaluation_run_id: @run_id).count, "verdicts_changed" => totals.last)
      end
      release_claimed!
      scope
    end

    # The hosts on sets holding a chunk the run recorded (triage_run_sets, found once by record_sets!): by their current
    # set, and by the set their findings were last moved from, so a host whose current set is gone or unsupported has
    # its kept findings re-triaged too (review of #277, S3b). range: a batch's host ids, on the hosts and inside both
    # subqueries, so each batch reads only its own range (third review of #277: merging the range with this relation
    # replaced the range condition). Each of a batch's rows probes the run's sets by key, so a batch costs its own range,
    # not a scan of every set holding the chunks (fourth review of #277: that was about 250 ms a batch at 20,000 sets,
    # and grows with the sets, up to 900,000 at a million hosts: ADR 0028). Sets are immutable, so the ones found as the
    # run is prepared are all that hold its chunks; a set made later comes with a report, whose own transitions read
    # the refreshed bases.
    def hosts(range = nil)
      base = range ? Host.in_fleet.where(id: range) : Host.in_fleet
      return base if full?

      current, moved_from = [ HostPackageSet, HostVulnerabilityEvaluation ].map do |model|
        on_run_set = TriageRunSet.where(evaluation_run_id: scope["sets_run"].to_i).where(TriageRunSet.arel_table[:package_set_id].eq(model.arel_table[:package_set_id]))
        rows = model.where(on_run_set.arel.exists)
        range ? rows.where(host_id: range) : rows
      end
      # One IN over a UNION, not two INs joined by OR: the planner can make it a semi-join, where an OR of two subqueries
      # too large to hash (a run reaching most of a million hosts) is read again for every host.
      base.where(Host.arel_table[:id].in(Arel::Nodes::Union.new(current.select(:host_id).arel, moved_from.select(:host_id).arel)))
    end

    # Re-classifies the range's hosts: only the findings of its advisories, or (a full run, or too many advisories) every
    # finding through the hosts' transitions. Returns the hosts whose shown vulnerabilities changed.
    def call(range)
      # Not as a prepared statement: a worker's connection runs it for batch after batch, and PostgreSQL's generic plan
      # (from the sixth run on) cannot see how narrow the range is: a sparse run's batch went from 5 ms to 450 ms.
      ids = Host.connection.unprepared_statement { hosts(range).pluck(:id) }
      advisory_ids ? VulnerabilityMatcher.retriage!(ids, advisory_ids:) : VulnerabilityMatcher.match!(ids).changed_host_ids
    end

    # A full run covers a prepared one: it re-runs every host. A run that is not prepared is never covered, not even by
    # a full run, since it may refresh after this one has read the bases (review of #277, re-check S2). Any other run
    # covers none: each records its changed chunks under its own id only (since #295 a retry reopens the run itself,
    # so no run carries another's), so none is sure to re-run every one of another's hosts.
    def covers?(other) = other.is_a?(Triage) && other.prepared? && full?

    def refresh_always? = false

    def prepare_steps = STEPS

    private

    def claim_kinds = reason == "kev" ? AT_ONCE : TriageSignalChange::KINDS

    # The claim step (#312): every change pending as it starts, CLAIM at a time by keyset (after the last id claimed,
    # up to the newest id on its first page, stored in the scope as claim_upto), each page's claims recorded in the
    # transaction that moves the cursor to its last id. A resume carries on after the cursor, up to the same bound, and a
    # kill between pages costs at most the page being claimed. A change recorded since (a new row, or a row recorded
    # again) has a new id: one above the bound, or below the cursor, waits for the next run (an id is drawn before its
    # import commits, so one drawn before the bound was read can land between the two, and this run claims it too). The scope is stored with the first page and
    # with a page that makes the run full (a kev_all change), so other pages write only the cursor.
    def claim!(checkpoint)
      checkpoint.keyset!("claim", TriageRunClaim) do |after|
        first = after.nil?
        # A run preparing again from the start (another step list) keeps the bound it stored.
        upto = scope["claim_upto"] || TriageSignalChange.last_id(kinds: claim_kinds)
        @scope = scope.merge("chunk_runs" => (chunk_runs + [ @run_id ]).compact.uniq, "full" => full?, "claim_upto" => upto) if first
        page = TriageSignalChange.claim(kinds: claim_kinds, limit: CLAIM, after:, upto:)
        TriageRunClaim.insert_all(page.map { |row| { evaluation_run_id: @run_id, triage_signal_change_id: row.id } }) if page.any?
        made_full = !full? && page.any? { |row| row.kind == "kev_all" }
        @scope = scope.merge("full" => true) if made_full
        [ page.last&.id, page.size == CLAIM, (scope if first || made_full) ]
      end
    end

    def claims = TriageRunClaim.where(evaluation_run_id: @run_id)

    # The advisories the claimed rows that still exist name.
    def claimed_advisories
      rows = TriageSignalChange.where(id: claims.select(:triage_signal_change_id)).pluck(:cve_id, :advisory_id)
      advisories_for(rows.filter_map(&:first).uniq, rows.filter_map(&:last).uniq)
    end

    # The base refresh over the chunks after the cursor. Its totals are exact across attempts (review of #308): each
    # refresh transaction adds what it changed to the run's verdicts_changed and chunks_changed, and records its changed
    # chunks, before it commits, so a slice killed part way and repeated changes nothing more and counts nothing more,
    # and a run that prepares again from the start (another step list) never counts a verdict twice.
    def refresh!(checkpoint, advisory_ids)
      after = checkpoint.after("refresh")
      # A run of advisories binds them as one array, not an IN list (#312, review of #316: 14 to 159 ms against 265 to
      # 676 ms for 100,000 advisories).
      rows = full? ? ChunkEvaluation.all : ChunkMatch.where("chunk_matches.advisory_id = ANY($1::bigint[])")
      rows = rows.where(package_chunk_id: (after + 1)..) if after
      rows = rows.distinct.order(:package_chunk_id)
      base = VulnerabilityTriage::Base
      chunk_ids = full? ? rows.pluck(:package_chunk_id) : base.bound_rows(rows.select(:package_chunk_id), base.advisory_bind(advisory_ids)).map(&:first)
      changed = lambda do |ids, verdicts|
        record_chunks(ids) unless full?
        add_totals!(ids.size, verdicts)
      end
      checkpoint.pages!("refresh", chunk_ids, CHUNK_BATCH) { |slice| VulnerabilityTriage::Base.refresh!(slice, advisory_ids:, on_changed: changed) }
    end

    TOTALS_SQL = <<~SQL.squish.freeze
      UPDATE evaluation_runs SET scope = scope || jsonb_build_object(
        'chunks_changed', COALESCE((scope ->> 'chunks_changed')::bigint, 0) + :chunks,
        'verdicts_changed', COALESCE((scope ->> 'verdicts_changed')::bigint, 0) + :verdicts)
      WHERE id = :run
    SQL

    # Inside a refresh transaction: adds to the run's totals (the run's row, in the scope's two keys only).
    def add_totals!(chunks, verdicts)
      EvaluationRun.connection.exec_update(EvaluationRun.sanitize_sql_array([ TOTALS_SQL, { chunks:, verdicts:, run: @run_id.to_i } ]))
    end

    # The totals as stored, every attempt's: [chunks, verdicts]. For a full run, which records no chunks, a chunk counts
    # once for each ecosystem it is evaluated in (one, but for a chunk two releases share); a run of advisories counts
    # its recorded chunks instead.
    def totals = (EvaluationRun.where(id: @run_id).pick(Arel.sql("scope -> 'chunks_changed'"), Arel.sql("scope -> 'verdicts_changed'")) || [ 0, 0 ]).map(&:to_i)

    # Releases the rows the run claimed, once its prepared scope is stored, and deletes its claims (the claim
    # protocol's step 3, outside any transaction).
    def release_claimed!
      ids = claims.pluck(:triage_signal_change_id)
      return if ids.empty?

      TriageSignalChange.release!(ids)
      claims.delete_all
    end

    # One GIN lookup a CVE (#312): an overlap (aliases && ARRAY[...]) with thousands of CVEs is estimated to match
    # every advisory, so it was a sequential scan, about 7 s a slice of 5,000 on 150,000 advisories (146 s for a first
    # tracker import's 100,000 CVEs, on every attempt); this takes about 0.03 s a slice.
    # The aliases are searched for every form of the CVE (AdvisoryCves.forms, UB-CVE-IDS): a USN names its CVEs as
    # UBUNTU-CVE-… aliases. Still one GIN lookup a CVE: an overlap with that CVE's few forms.
    ALIASES_SQL = "SELECT a.id FROM unnest(?::varchar[]) AS c(cve) JOIN advisories a ON a.aliases && #{AdvisoryCves.forms_sql('c.cve')}".freeze

    # The advisories naming the CVEs (by id or alias, in any of the CVE's forms), and those named directly.
    def advisories_for(cves, advisories)
      return advisories if cves.empty?

      named = cves.each_slice(5_000).flat_map do |slice|
        by_alias = Advisory.connection.select_values(Advisory.sanitize_sql_array([ ALIASES_SQL, PG::TextEncoder::Array.new.encode(slice) ]))
        Advisory.where(advisory_id: slice.flat_map { |cve| AdvisoryCves.forms(cve) }).pluck(:id) + by_alias.map(&:to_i)
      end
      (named + advisories).uniq
    end

    # Inside a refresh slice's transaction; a retried slice records its chunks again, which changes nothing.
    def record_chunks(ids)
      ids.each_slice(5_000) { |slice| TriageRunChunk.insert_all(slice.map { |id| { evaluation_run_id: @run_id, package_chunk_id: id } }) }
    end

    def recorded_runs = chunk_runs.presence || [ 0 ]

    SETS_SQL = <<~SQL.squish.freeze
      INSERT INTO triage_run_sets (evaluation_run_id, package_set_id)
      SELECT :run, id FROM package_sets
      WHERE chunk_ids && ARRAY(SELECT package_chunk_id FROM triage_run_chunks WHERE evaluation_run_id IN (:runs))::bigint[]
      ON CONFLICT DO NOTHING
    SQL

    # Finds the sets holding the recorded chunks once, through the sets' GIN index, before the prepared scope is
    # stored (so a fan-out run again records them again, idempotently), and analyses the table, so the batches' plans
    # see how many there are.
    def record_sets!
      connection = TriageRunSet.connection
      connection.exec_update(TriageRunSet.sanitize_sql_array([ SETS_SQL, { run: @run_id, runs: recorded_runs } ]))
      connection.execute("ANALYZE triage_run_sets")
    end
  end
end
