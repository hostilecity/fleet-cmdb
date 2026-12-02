class EvaluationRun
  # An advisory import (Advisories::Import; scope packages { "Debian:13" => ["openssl"] } and the import's id), matched
  # by chunk (#196, ADR 0028):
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
  #   verdict, and re-matches no host.
  #
  # Why that misses no host (#273): a host's findings move only when its set's verdicts or not-evaluated lists change
  # (resolutions included: a finding resolves when its verdict goes, keep_only included, #274), and every match writes
  # a chunk whose verdicts changed with a new verdicts_version, drawn after it read the data (Chunks#write). So a
  # chunk changed by the import's data has a number above the bound, whichever match changed it: this run's, or a host's
  # own report in between, even one that read an older stamp before the import committed. A match repeated after a kill
  # finds its rows equal and keeps the number. A run that supersedes others takes the lowest of their bounds as it
  # splits (absorb_bounds), so a chunk changed by a superseded import's data is still covered.
  #
  # A re-match because how packages are matched changed (matching_scope, backports_scope) has no bound and keeps the
  # rule from before #273: the hosts on a set holding a chunk with a changed source. A chunk matched against the data
  # before the import (by a report in flight while it committed) is matched again before any host uses it, by the
  # transitions' check that every chunk is current with the newest import.
  class Advisories
    # The scope of a re-match started because how packages of sources are matched changed, not their advisories
    # (#270: a row added to config/signed_sources.yml), in every supported ecosystem: the same work as an import that
    # changed them, labelled for its progress line. nil when no ecosystem is supported or no source is given.
    def self.matching_scope(sources)
      sources = Array(sources).compact_blank.uniq.sort
      return nil if sources.empty? || Ecosystems.supported.empty?

      { "packages" => Ecosystems.supported.index_with { sources }, "reason" => "matching" }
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

    def initialize(scope)
      @packages = scope["packages"].to_h.transform_values { |sources| Array(sources) }
      @changed_after = scope["changed_after"]&.to_i
    end

    # changed_after: the run's bound (#273), or nil for the rule from before it (every chunk with a changed source).
    attr_reader :packages, :changed_after

    # The bound to split with when this run supersedes the runs of others (EvaluationRun#fan_out!): the lowest of theirs
    # and its own, so the hosts on a chunk a superseded import's data changed are batched. nil without a bound.
    # covers? lets a run with a bound supersede only runs with one.
    def absorb_bounds(others) = changed_after && [ changed_after, *others.map(&:changed_after) ].min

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
        evaluated = list.map { |_, sources, backports| ChunkEvaluation.where(ecosystem:, package_chunk_id: changed_chunks(ecosystem, sources, backports)) }
                        .reduce(:or).then { |rows| after ? rows.where(package_chunk_id: (after + 1)..) : rows }.order(:package_chunk_id).pluck(:package_chunk_id)
        checkpoint.pages!(name, evaluated, MATCH_PAGE) { |slice| VulnerabilityMatcher::Chunks.ensure!(slice, ecosystem, stamp:, force: true) }
      end
      checkpoint.step!("restamp") { VulnerabilityMatcher::Chunks.restamp!(stamp) }
    end

    # The hosts to batch, those of range only when given (a batch's: inside every subquery, so it reads only its own
    # range, as Triage#hosts).
    def hosts(range = nil)
      base = range ? Host.in_fleet.where(id: range) : Host.in_fleet
      affected = changed_after ? base.where(Host.arel_table[:id].in(changed_hosts(range))) : base.where(id: affected_hosts)
      affected.or(base.where(UNEVALUATED))
    end

    # Matches the range's affected hosts; returns the hosts whose shown vulnerabilities changed.
    def call(range)
      # Not as a prepared statement, as Triage#call: a generic plan cannot see how narrow the range is.
      ids = Host.connection.unprepared_statement { hosts(range).pluck(:id) }
      VulnerabilityMatcher.match!(ids).changed_host_ids
    end

    # A later import of the same sources (or more) makes an older run redundant: it finds the same hosts, and
    # matches the newer advisories. One with a bound (#273) covers only runs with one, whose bound it takes as it
    # splits (absorb_bounds); a run without one (a matching re-match) batches every host on a chunk with a changed source,
    # and covers either kind.
    def covers?(other)
      other.is_a?(Advisories) && other.packages.all? { |ecosystem, sources| (sources - packages.fetch(ecosystem, [])).empty? } &&
        (changed_after.nil? || !other.changed_after.nil?)
    end

    # An import that changed advisories can change severities with no finding changing state (P2-D05).
    def refresh_always? = packages.values.any?(&:present?)

    private

    # [chunk ecosystem, sources, backports] for the fleet's ecosystems (VulnerabilityMatcher::Chunks.touches): a change
    # in Debian:13 touches its chunks with those sources, and one in Debian:14 only its chunks with a backport of them
    # (#274), so an advisory naming only Debian:14 (a CVE in code only newer series have) re-matches the hosts holding a
    # backport of its source, not every host with the source.
    def touches = VulnerabilityMatcher::Chunks.touches(packages).select { |ecosystem, _, _| Ecosystems.supported?(ecosystem) }

    # With the signed-template sources built from them (SignedSources): a change to linux's advisories is one to
    # linux-signed-amd64's images.
    def changed_chunks(ecosystem, sources, backports) = VulnerabilityMatcher::Chunks.entries_of(sources, ecosystem, backports).select(:package_chunk_id)

    # host_package_sets rows on a set holding a chunk with a changed source (the source index, or the partial index
    # for backports, then the GIN index).
    def affected_hosts
      list = touches
      return HostPackageSet.none.select(:host_id) if list.empty?

      own, backports = list.partition { |_, _, backport| !backport }
      sets = own.any? ? [ PackageSet.holding_sources(own.flat_map { |_, sources, _| sources }.uniq) ] : []
      sets += backports.map { |ecosystem, sources, _| PackageSet.holding_chunks(changed_chunks(ecosystem, sources, true)) }
      sets.map { |set| HostPackageSet.where(package_set_id: set) }.reduce(:or).select(:host_id)
    end

    # The hosts on a set holding a chunk whose verdicts changed after the bound (#273): by the set they are on, and by the
    # set their findings were last moved from, so a host that is not evaluated now has the findings it keeps triaged from
    # the new bases (as Triage#hosts, review of #277, S3b). Each row probes its set by key for an overlap with the changed
    # chunks, which are read once a statement (the verdicts_version index), so a batch costs its own range, not a scan
    # of every set holding them; one IN over a UNION, so the planner can make it a semi-join.
    def changed_hosts(range)
      changed = ChunkEvaluation.where(ChunkEvaluation.arel_table[:verdicts_version].gt(changed_after)).select(:package_chunk_id)
      current, moved_from = [ HostPackageSet, HostVulnerabilityEvaluation ].map do |model|
        on_changed = PackageSet.where("package_sets.id = #{model.table_name}.package_set_id")
                               .where("package_sets.chunk_ids && ARRAY(#{changed.to_sql})::bigint[]")
        rows = model.where(on_changed.arel.exists)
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
