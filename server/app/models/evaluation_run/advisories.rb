class EvaluationRun
  # An advisory import (Advisories::Import; scope packages { "Debian:13" => ["openssl"] } and the import's id), matched
  # by chunk (#196, ADR 0028). An import that changed more than Advisories::Import::Changed::LIMIT sources of an
  # ecosystem lists it in the scope's all, ["Ubuntu:26.04:LTS"], instead (third review of #423): every package of it
  # changed, an explicit state and never a package name, so every chunk and host on the profiles reading it is matched
  # again:
  #
  # - prepare! (once, as the run fans out, after the import committed; a resume carries on from its checkpoint, #295):
  #   the chunks that hold a changed source are matched again, for each ecosystem they are evaluated in, and then every other evaluation is moved to the newest
  #   import if no import since its stamp changed one of its sources (VulnerabilityMatcher::Chunks.restamp!, decision
  #   7). Without that, every other chunk in use would look stale after each import and be matched again on its next
  #   use. The rule reads what each import changed (AdvisoryImport#changed_packages), so it holds when an earlier
  #   import's run was superseded and never prepared, or when two runs prepare out of order.
  # - hosts (#273): an import's run (its scope has changed_after, the bound VulnerabilityMatchJob.after_import drew in
  #   the import's transaction) batches the hosts on sets holding a chunk whose verdicts changed after the bound
  #   (ChunkEvaluation#verdicts_version), by the set they are on and by the set their findings were last moved from, and
  #   every host whose last evaluation is missing or was "no advisory data", since the import may have brought its first
  #   data. Their transitions run in full: they only read verdicts, and a host whose findings do not change writes
  #   nothing. An import that changes an advisory's text, aliases, or a range no installed version is in changes no
  #   verdict, and re-matches no host. The sets are found once, as the run splits, one GIN probe a changed chunk, and
  #   stored in advisory_run_sets; the batches probe them by key (review of #332).
  #
  # Why that misses no host (#273): a host's findings move only when its set's verdicts or not-evaluated lists change
  # (resolutions included: a finding resolves when its verdict goes, keep_only included, #274), and every match writes
  # a chunk whose verdicts changed with a new verdicts_version, drawn after it read the data (Chunks#write). So a
  # chunk changed by the import's data has a number above the bound, whichever match changed it: this run's, or a host's
  # own report in between, even one that read an older stamp before the import committed. A match repeated after a kill
  # finds its rows equal and keeps the number. A run that supersedes others takes the lowest of their bounds as it
  # splits (absorb_bounds), so a chunk changed by a superseded import's data is still covered; when one of them has no
  # bound, it splits under the rule below. Once split, it supersedes only runs whose bound is at or above its own
  # (covers_after_split?). The one read of advisory data that is not a verdict is where a backport's finding whose
  # verdict went is left open rather than resolved, while a release it can be built from tracks nothing for its source
  # (VulnerabilityMatcher::Run#resolved): such a finding is looked at again when a verdict on its set changes, not on
  # every import of its source. That is rare and leaves it open, the cautious way (ADR 0034).
  #
  # A re-match because how packages are matched changed (matching_scope, backports_scope) has no bound and keeps the
  # rule from before #273: the hosts on a set holding a chunk with a changed source. One exception (ADR 0034, decision 5):
  # RematchDebianKernelTools (#465) gives its run a bound, because it draws it while the container migrates, before any
  # process matches with the new table. Do not copy it where a process may already be matching the new way, as when
  # an operator starts the re-match on a running server: a chunk it changed first would be below the bound, and its hosts missed. A chunk matched against the data
  # before the import (by a report in flight while it committed) is matched again before any host uses it, by the
  # transitions' check that every chunk is current with the newest import.
  class Advisories
    # The scope of a re-match started because how packages of sources are matched changed, not their advisories
    # (#270: a row added to config/signed_sources.yml; bin/rails vulnerabilities:rematch): the same work as an import
    # that changed them, labelled for its progress line. nil when no source is given, or no profile is left.
    #
    # Which profiles (UB-MATCH, from the review of #420): with profile, that supported profile alone. Otherwise each
    # supported profile gets the sources its family's signed-source rows map to (SignedSources.sources), plus every
    # source no family's rows map, so a re-match after a Debian-only row change (SOURCES=shim) stays Debian's, and one
    # for a source no row maps (a row just removed, or an ordinary source) reaches every profile, since the family it
    # mattered to is not known. A row removed or changed for a source another family still maps (Ubuntu's linux-signed
    # row while Debian maps linux) is not seen here: SOURCES=linux then reaches only the family still mapping it, and the
    # other's chunks keep their old mapped verdicts, so pass profile for the family whose row changed (review of #461,
    # S4; docs/operations/health-and-jobs.md).
    #
    # Supersession (covers?): imports are per feed, so an import names one family's ecosystems. A re-match scope naming
    # profiles of both families (SOURCES=linux: Debian's linux-signed-amd64 and Ubuntu's linux-signed both map to linux)
    # is therefore never superseded by an import, only by a later re-match that covers it; a failed one stays failed on
    # Data sources until it is retried or re-run. A scope of one family's profile is superseded by that feed's import of
    # the same sources, as before.
    def self.matching_scope(sources, profile: nil)
      sources = Array(sources).compact_blank.uniq.sort
      return nil if sources.empty?
      raise ArgumentError, "#{profile} is not a profile of the fleet (#{Ecosystems.supported.join(', ')})" if profile && !Ecosystems.supported.include?(profile)

      mapped = Ecosystems.supported.index_with { |each| SignedSources.sources(each) }
      unmapped = sources - mapped.values.flatten
      packages = (profile ? { profile => sources } : mapped.transform_values { |own| (sources & own) | unmapped }).reject { |_, list| list.empty? }
      packages.empty? ? nil : { "packages" => packages.transform_values(&:sort), "reason" => "matching" }
    end

    # The scope of a re-match of every stored backport (#274: bin/rails vulnerabilities:rematch_backports, and the first
    # full import that keeps Debian:14): the advisory sources they are matched as (Backports.sources), under each
    # ecosystem the fleet's backports are built from, so only the chunks holding a backport are matched again (touches).
    # nil when no backport is stored.
    def self.backports_scope
      packages = Ecosystems.supported.filter_map do |ecosystem|
        from = Ecosystems.backports_from(ecosystem) or next
        sources = Backports.sources(ecosystem)
        [ from, sources ] if sources.any?
      end
      packages.any? ? { "packages" => packages.to_h, "reason" => "matching" } : nil
    end

    # Chunks matched between two moves of the checkpoint (#295): 5 matching transactions of
    # VulnerabilityMatcher::Chunks::BATCH.
    MATCH_PAGE = 1_000

    # Deletes runs' advisory_run_sets rows once the current transaction commits (nothing reads them once a run has
    # finished or been superseded), as Triage.drop_sets.
    def self.drop_sets(run_ids) = ActiveRecord.after_all_transactions_commit { AdvisoryRunSet.where(evaluation_run_id: run_ids).delete_all }

    def initialize(scope, run_id = nil)
      @all = Array(scope["all"]).sort
      @packages = scope["packages"].to_h.transform_values { |sources| Array(sources) }.except(*@all)
      @changed_after = scope["changed_after"]&.to_i
      @run_id = run_id
    end

    # packages: the named sources changed, { ecosystem => [sources] }, of the ecosystems not in all. all: the ecosystems
    # every package of which changed. changed_after: the run's bound (#273), or nil for the rule from before it (every
    # chunk with a changed source).
    attr_reader :packages, :all, :changed_after

    # The bound to split with when this run supersedes the runs of others (EvaluationRun#fan_out!): the lowest of theirs
    # and its own, so the hosts on a chunk a superseded import's data changed are batched. nil when this run or one of
    # them has none: the run then splits under the rule from before #273 (every chunk with a changed source), which
    # covers both, so a failed re-match without a bound is superseded as before (review of #332).
    def absorb_bounds(others)
      bounds = [ changed_after, *others.map(&:changed_after) ]
      bounds.all? ? bounds.min : nil
    end

    # The steps of prepare! (EvaluationRun::Checkpoint): the chunks of each chunk ecosystem it touches, in turn (a
    # backport's touches share the ecosystem of the chunks holding it, #274), then the restamp.
    def prepare_steps = [ *touches.map(&:first).uniq.sort.map { |ecosystem| "match:#{ecosystem}" }, "restamp" ]

    # Carries on from the checkpoint (#295): each ecosystem's chunks are read after its cursor, in id order, and matched
    # MATCH_PAGE at a time, the cursor moving after each page. Matching with force is idempotent, so a page killed part
    # way is matched again whole. A chunk that came to hold a source after the cursor passed its id is new, and its own
    # report's match reads the newest data. Each attempt reads the newest stamp before any advisory data (review of
    # #308): pages matched before a resume keep their older stamp, which never claims newer data than was matched (a
    # page stamped later is not stamped back, VulnerabilityMatcher::Chunks#newer), and the restamp moves them on only
    # where no import since changed their sources; otherwise they are matched again on their next use.
    def prepare!(checkpoint = Checkpoint.detached(prepare_steps))
      stamp = AdvisoryImport.newest_succeeded_id # before any advisory data is read
      touches.group_by(&:first).sort.each do |ecosystem, list|
        name = "match:#{ecosystem}"
        next if checkpoint.done?(name)

        after = checkpoint.after(name)
        evaluated = list.map { |_, sources, backports| evaluations_touched(ecosystem, sources, backports) }
                        .reduce(:or).then { |rows| after ? rows.where(package_chunk_id: (after + 1)..) : rows }.order(:package_chunk_id).pluck(:package_chunk_id)
        checkpoint.pages!(name, evaluated, MATCH_PAGE) { |slice| VulnerabilityMatcher::Chunks.ensure!(slice, ecosystem, stamp:, force: true) }
      end
      checkpoint.step!("restamp") { VulnerabilityMatcher::Chunks.restamp!(stamp) }
    end

    # The hosts to batch, those of range only when given (a batch's: inside every subquery, so it reads only its own
    # range, as Triage#hosts). A run with a bound takes them as one IN over a UNION with the hosts never evaluated, not an
    # OR of two subqueries: PostgreSQL re-reads an OR'd subquery too large to hash for every host (review of #332: the
    # split's read of 300,000 hosts did not finish in 10 minutes that way).
    def hosts(range = nil)
      base = range ? Host.in_fleet.where(id: range) : Host.in_fleet
      return base.where(id: affected_hosts).or(base.where(UNEVALUATED)) unless changed_after

      unevaluated = (range ? Host.where(id: range) : Host.all).where(UNEVALUATED).select(:id).arel
      base.where(Host.arel_table[:id].in(Arel::Nodes::Union.new(changed_hosts(range), unevaluated)))
    end

    # Matches the range's affected hosts; returns the hosts whose shown vulnerabilities changed.
    def call(range)
      # Not as a prepared statement, as Triage#call: a generic plan cannot see how narrow the range is.
      ids = Host.connection.unprepared_statement { hosts(range).pluck(:id) }
      VulnerabilityMatcher.match!(ids).changed_host_ids
    end

    # A later import of the same sources (or more) makes an older run redundant: it finds the same hosts, and
    # matches the newer advisories. A run with a bound (#273) takes the lowest bound of those it supersedes as it splits,
    # or none when one has none (absorb_bounds). Per ecosystem: one all-changed covers any sources of it; only all
    # covers all (third review of #423), so a run superseding another keeps "all" whenever either has it, and an
    # all-changed run is never superseded by one naming sources, nor by one all-changed on another ecosystem. An import
    # names one feed's ecosystems, so it never covers a re-match spanning both families (matching_scope).
    def covers?(other)
      other.is_a?(Advisories) && (other.all - all).empty? &&
        other.packages.all? { |ecosystem, sources| all.include?(ecosystem) || (sources - packages.fetch(ecosystem, [])).empty? }
    end

    # Whether this run, split already, still covers another (EvaluationRun#fan_out! again: a resume, a retry, or a second
    # fan-out, finding a covered run whose row became visible after the split). Its hosts are fixed then, so it covers
    # only a run whose bound is at or above its own (review of #332); a run without a bound covers as covers? says.
    def covers_after_split?(other)
      covers?(other) && (changed_after.nil? || (!other.changed_after.nil? && other.changed_after >= changed_after))
    end

    # Records the package sets holding a chunk whose verdicts changed after the bound (#273, review of #332), once, as the
    # run splits (EvaluationRun#split!, in its transaction): one probe of the sets' GIN index a changed chunk, so the cost
    # follows the chunks and the sets they reach, not sets times chunks. Then analyses the table, so the batches' plans
    # see how many there are. A run without a bound records none.
    def record_sets!
      return unless changed_after && @run_id

      connection = AdvisoryRunSet.connection
      connection.exec_update(AdvisoryRunSet.sanitize_sql_array([ SETS_SQL, { run: @run_id.to_i, after: changed_after } ]))
      connection.execute("ANALYZE advisory_run_sets")
    end

    # An import that changed advisories can change severities with no finding changing state (P2-D05).
    def refresh_always? = all.any? || packages.values.any?(&:present?)

    private

    # [chunk profile, sources, backports] for the profiles that read a changed ecosystem (VulnerabilityMatcher::Chunks.touches):
    # a change in Debian:13 touches its chunks with those sources, and one in Debian:14 only Debian:13's chunks with a
    # backport of them (#274), so an advisory naming only Debian:14 (a CVE in code only newer series have) re-matches the
    # hosts holding a backport of its source, not every host with the source.
    # An all-changed ecosystem's touches have sources VulnerabilityMatcher::Chunks::ALL.
    def touches = VulnerabilityMatcher::Chunks.touches(VulnerabilityMatcher::Chunks.changes(packages, all))

    # The profile's evaluations of a chunk the change touches: every one of them when every source changed and the
    # profile reads the ecosystem for its own packages (not only for backports).
    def evaluations_touched(ecosystem, sources, backports)
      evaluations = ChunkEvaluation.where(ecosystem:)
      VulnerabilityMatcher::Chunks::ALL == sources && !backports ? evaluations : evaluations.where(package_chunk_id: changed_chunks(ecosystem, sources, backports))
    end

    # With the signed-template sources built from them (SignedSources): a change to linux's advisories is one to
    # linux-signed-amd64's images.
    def changed_chunks(ecosystem, sources, backports) = VulnerabilityMatcher::Chunks.entries_of(sources, ecosystem, backports).select(:package_chunk_id)

    # host_package_sets rows on a set holding a chunk with a changed source (the source index, or the partial index
    # for backports, then the GIN index). For a profile reading an all-changed ecosystem, every set holding a chunk
    # evaluated for that profile (third review of #423): every host on it, never every host in the fleet, and never none.
    def affected_hosts
      list = touches
      return HostPackageSet.none.select(:host_id) if list.empty?

      every, named = list.partition { |_, sources, _| VulnerabilityMatcher::Chunks::ALL == sources }
      own, backports = named.partition { |_, _, backport| !backport }
      sets = own.any? ? [ PackageSet.holding_sources(own.flat_map { |_, sources, _| sources }.uniq) ] : []
      sets += every.map do |profile, _, backport|
        PackageSet.holding_chunks(evaluations_touched(profile, VulnerabilityMatcher::Chunks::ALL, backport).select(:package_chunk_id))
      end
      sets += backports.map { |ecosystem, sources, _| PackageSet.holding_chunks(changed_chunks(ecosystem, sources, true)) }
      sets.map { |set| HostPackageSet.where(package_set_id: set) }.reduce(:or).select(:host_id)
    end

    public :affected_hosts # AdvisoryUploadImportJob#matching counts them for the upload's page

    SETS_SQL = <<~SQL.squish.freeze
      INSERT INTO advisory_run_sets (evaluation_run_id, package_set_id)
      SELECT DISTINCT :run, sets.id FROM chunk_evaluations changed
      CROSS JOIN LATERAL (SELECT id FROM package_sets WHERE chunk_ids @> ARRAY[changed.package_chunk_id]) sets
      WHERE changed.verdicts_version > :after
      ON CONFLICT DO NOTHING
    SQL

    # The hosts on a set the run recorded (record_sets!): by the set they are on, and by the set their findings were last
    # moved from, so a host that is not evaluated now has the findings it keeps triaged from the new bases (as
    # Triage#hosts, review of #277, S3b). Each row probes the run's sets by key, so a batch costs its own range. Sets are
    # immutable, so those found at the split are all that hold the changed chunks; a set made later comes with a report,
    # whose own transitions read the new verdicts. One IN over a UNION, so the planner can make it a semi-join.
    def changed_hosts(range)
      current, moved_from = [ HostPackageSet, HostVulnerabilityEvaluation ].map do |model|
        on_run_set = AdvisoryRunSet.where(evaluation_run_id: @run_id.to_i).where(AdvisoryRunSet.arel_table[:package_set_id].eq(model.arel_table[:package_set_id]))
        rows = model.where(on_run_set.arel.exists)
        (range ? rows.where(host_id: range) : rows).select(:host_id).arel
      end
      Arel::Nodes::Union.new(current, moved_from)
    end

    # Hosts with no evaluation that had advisory data: none at all, or "no advisory data". A correlated NOT EXISTS, an
    # anti-join on the evaluations' host_id index, so it stays cheap per batch and over the fleet whatever work_mem
    # is; NOT IN (subquery) falls back to scanning every evaluation for each host once its hash no longer fits
    # (review of #204).
    UNEVALUATED = <<~SQL.squish.freeze
      NOT EXISTS (SELECT 1 FROM host_vulnerability_evaluations evaluations
                  WHERE evaluations.host_id = hosts.id AND evaluations.reason IS DISTINCT FROM 'no_advisory_data')
    SQL
  end
end
