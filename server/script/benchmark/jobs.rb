module FleetBenchmark
  # bin/benchmark jobs: times the background work whose cost grows with the fleet, through the real code, and prints
  # the median and spread of REPEAT runs with the per-host (or per-row) cost, so a fleet-wide figure can be
  # extrapolated. Work that writes is rolled back where the measurement allows it (liveness, retention, task jobs); CIS
  # evaluation and vulnerability matching are idempotent on seeded data, so they run for real. A measurement's setup (a
  # healthy fleet for liveness) runs in the same rolled-back transaction, outside the timing.
  class Jobs
    def initialize(repeat: 3, samples: 200, only: nil)
      @repeat = repeat
      @samples = samples
      @only = only
    end

    def call
      print_profiles
      puts format("%-72s %10s %10s %10s %8s %12s", "job", "median ms", "min ms", "max ms", "units", "ms per unit")
      measurements.each do |name, (units, work, setup, warm)|
        next if @only && !name.include?(@only)

        work.call if warm # the first run may write what later runs do not (the seed's resolved findings reopen), so it is not timed

        times = Array.new(@repeat) { setup ? rolled_back { setup.call && time(&work) } : time(&work) }
        median = FleetBenchmark.median(times)
        puts format("%-72s %10.1f %10.1f %10.1f %8d %12.3f", name, median, times.min, times.max, units, median / [ units, 1 ].max)
      end
    end

    private

    def time
      started = FleetBenchmark.clock
      yield
      (FleetBenchmark.clock - started) * 1000
    end

    def rolled_back
      result = nil
      ApplicationRecord.transaction do
        result = yield
        raise ActiveRecord::Rollback
      end
      result
    end

    # Every active host heartbeated within the last 50 seconds and is online, as in a healthy fleet.
    def fresh_heartbeats
      ApplicationRecord.connection.execute("UPDATE host_liveness SET liveness_status = 'online', last_seen_at = now() - random() * interval '50 seconds'")
    end

    def bench_hosts = Host.where("name LIKE 'bench-%'").where.not(name: "bench-0000000")

    def measurements
      active = Host.active.count
      cis_hosts = bench_hosts.order(:id).limit(@samples).pluck(:id)
      package_hosts = bench_hosts.where(id: VulnerabilityFinding.select(:host_id)).order(:id).limit(@samples).pluck(:id)
      {
        # Both start from a healthy fleet (rolled back afterwards). Steady: nothing changes. Mass: evaluated 20 minutes later,
        # so every host goes offline at once, as after a server outage.
        "liveness evaluation, steady (per active host)" => [ active, -> { Liveness.evaluate! }, -> { fresh_heartbeats } ],
        "liveness evaluation, all go offline (per host)" => [ active, -> { Liveness.evaluate!(now: Time.current + 20.minutes) }, -> { fresh_heartbeats } ],
        "CIS evaluation, every rule (per host)" => [ cis_hosts.size, -> { CisEvaluation.evaluate!(cis_hosts) }, nil, true ],
        # Transitions only: the warm run matches the chunks (ADR 0028), as the first host on a set does.
        "vulnerability matching, every package (per host)" => [ package_hosts.size, -> { VulnerabilityMatcher.match!(package_hosts) }, nil, true ],
        **matching_measurements,
        **triage_measurements(package_hosts),
        **decision_measurements(package_hosts),
        **risk_measurements(package_hosts),
        # Row deletes: the tables that are not partitioned, and the legacy partition of a converted table (ADR 0027).
        "retention prune, row deletes (rolled back; per row deleted)" => [ retention_rows, -> { rolled_back { Retention.prune! } } ],
        # Partitions past the window detached and dropped, each host's newest row moved forward first (ADR 0027).
        "retention retire partitions (rolled back; per partition)" => [ retired["partitions"], -> { rolled_back { Retention.retire! } } ],
        "retention dry run (counts only)" => [ 1, -> { Retention.prune!(dry_run: true) && Retention.retire!(dry_run: true) } ],
        "task expiry and leases (per run)" => [ 1, -> { rolled_back { TaskLeases.expire! && TaskLeases.lapse! } } ]
      }
    end

    # Per matching profile the seed's hosts use (Debian:13, and Ubuntu:26.04:LTS with a Ubuntu share; UB-SEED): every chunk
    # matched again, and an advisory import of one changed source in that profile's ecosystem alone, so a Ubuntu import
    # can be seen not to re-match Debian chunks (UB-MATCH). Its units are the chunks and hosts of the profiles reading it.
    def matching_measurements
      source = [ FleetSimulator::Phase2.source_name(1) ]
      profiles = ChunkEvaluation.distinct.order(:ecosystem).pluck(:ecosystem)
      profiles = [ "Debian:13" ] if profiles.empty?
      # A Debian-only seed keeps the names it had before UB-SEED.
      label = ->(profile) { profiles == [ "Debian:13" ] ? "" : " #{profile}" }
      profiles.each_with_object({}) do |profile, all|
        ecosystem = Ecosystems.primary(profile) || profile
        readers = Ecosystems.readers(ecosystem).map(&:first)
        scope = { "packages" => { ecosystem => source } }
        holding = PackageChunkEntry.where("COALESCE(source, name) IN (?)", source).select(:package_chunk_id)
        chunks = ChunkEvaluation.where(ecosystem: readers, package_chunk_id: holding).count
        targeted = Host.in_fleet.where(id: HostPackageSet.where(package_set_id: PackageSet.holding_sources(source)).select(:host_id))
                       .where(id: HostVulnerabilityEvaluation.where(ecosystem: readers).select(:host_id))
        all["vulnerability matching#{label.(profile)}, every chunk again (per chunk)"] =
          [ ChunkEvaluation.where(ecosystem: profile).count, -> { rolled_back { VulnerabilityMatcher::Chunks.ensure!(ChunkEvaluation.where(ecosystem: profile).pluck(:package_chunk_id), profile, force: true) } } ]
        all["advisory import#{label.(profile)}: one changed source, chunks (per chunk)"] = [ chunks, -> { rolled_back { EvaluationRun::Advisories.new(scope).prepare! } } ]
        all["advisory import#{label.(profile)}: one changed source (per affected host)"] = [ targeted.count, lambda {
          work = EvaluationRun::Advisories.new(scope)
          work.prepare!
          work.call(Host.minimum(:id)..Host.maximum(:id))
        }, nil, true ]
        all.merge!(kernel_measurement(profile, ecosystem, label.(profile)))
      end
    end

    # UB-MATCH: an import's run for one changed kernel advisory, as ADR 0034 runs it (rolled back): the bound drawn, a
    # new advisory for the profile's ecosystem naming linux with a fix above the newest kernel the seed's hosts hold
    # (a signed image is matched as linux, SignedSources), then the run's prepare (the chunks holding linux matched
    # again), its split (the sets holding a chunk numbered above the bound) and the transitions of those sets' hosts.
    # Its units are the hosts the run reaches. Only for a profile whose hosts hold a kernel (the Ubuntu template has the
    # archive's kernel pair; the Debian template's simulated packages have none).
    def kernel_measurement(profile, ecosystem, label)
      entries = PackageChunkEntry.where("COALESCE(source, name) IN (?)", SignedSources.reported(%w[linux], profile))
                                 .where(package_chunk_id: ChunkEvaluation.where(ecosystem: profile).select(:package_chunk_id))
      scheme = PackageVersions.for(Ecosystems.manager(profile))
      newest = entries.distinct.pluck(:version).max { |a, b| scheme.compare(scheme.parse(a), scheme.parse(b)) }
      return {} unless newest

      reached = nil
      run = lambda do
        bound = ChunkEvaluation.next_version
        advisory = Advisory.create!(advisory_id: "BENCH-KERNEL-#{profile.tr(':', '-')}", source: "benchmark", summary: "A kernel advisory changed by the benchmark",
                                    aliases: [ "CVE-2099-9999999" ], severity: "high", modified_at: Time.current)
        advisory.packages.create!(ecosystem:, package: "linux", ranges: [ [ { "introduced" => "0" }, { "fixed" => "#{newest}+bench1" } ] ], fixed_version: "#{newest}+bench1")
        scope = { "packages" => { ecosystem => %w[linux] }, "changed_after" => bound }
        record = EvaluationRun.create!(kind: "advisories", scope:)
        work = EvaluationRun::Advisories.new(scope, record.id)
        work.prepare!
        work.record_sets!
        ids = work.hosts.order(:id).pluck(:id)
        reached = ids.size
        ids.each_slice(1_000) { |slice| work.call(slice.first..slice.last) }
        true
      end
      rolled_back { run.call } # untimed: counts the hosts it reaches, for the units
      { "advisory import#{label}: one changed kernel advisory, its run (per affected host)" => [ reached, -> { rolled_back { run.call } } ] }
    end

    # The distinct chunks and verdict rows of each profile, printed once (UB-MATCH's "full match" line).
    def print_profiles
      ChunkEvaluation.group(:ecosystem).order(:ecosystem).count.each do |profile, chunks|
        puts format("profile %-24s %8d chunks %10d verdicts %10d hosts", profile, chunks, ChunkMatch.where(ecosystem: profile).count,
                    HostVulnerabilityEvaluation.where(ecosystem: profile).count)
      end
    end

    # VT-BUCKETS #259: a KEV listing of one CVE every package host has (the seed's advisories name CVE-2099-...), a day's
    # tracker changes, every verdict's base, and the summary recount. Rolled back, so each run starts from the seed.
    TRIAGE_CVE = "CVE-2099-0000100".freeze # source 1's first advisory: no fix, on every package host
    TRACKER_CVES = 100

    def triage_measurements(package_hosts)
      advisory = Advisory.where("aliases @> ARRAY[?]::varchar[]", TRIAGE_CVE).pick(:id)
      return {} unless advisory

      chunks = ChunkMatch.where(advisory_id: advisory).distinct.pluck(:package_chunk_id)
      sets = PackageSet.where("chunk_ids && ARRAY[?]::bigint[]", chunks).select(:id)
      hosts = Host.in_fleet.where(id: HostPackageSet.where(package_set_id: sets).select(:host_id)).order(:id).limit(@samples).pluck(:id)
      list = -> { KevEntry.insert_all([ { cve_id: TRIAGE_CVE, date_added: Date.current } ]) }
      tracker = Advisory.where("advisory_id LIKE 'BENCH-%'").order(:id).limit(TRACKER_CVES).pluck(:id)
      tracker_chunks = ChunkMatch.where(advisory_id: tracker).distinct.pluck(:package_chunk_id)
      verdicts = ChunkMatch.count
      kev_verdicts = ChunkMatch.where(advisory_id: advisory).count
      tracker_verdicts = ChunkMatch.where(advisory_id: tracker).count
      {
        "triage: one KEV CVE, base of its verdicts (per verdict)" => [ kev_verdicts, -> { rolled_back { list.call && VulnerabilityTriage::Base.refresh!(chunks, advisory_ids: [ advisory ]) } } ],
        "triage: one KEV CVE, its hosts' transitions (per affected host)" => [ hosts.size, lambda {
          rolled_back { list.call && VulnerabilityTriage::Base.refresh!(chunks, advisory_ids: [ advisory ]) && VulnerabilityMatcher.retriage!(hosts, advisory_ids: [ advisory ]) }
        } ],
        "triage: #{TRACKER_CVES} changed tracker CVEs, base (per verdict)" => [ tracker_verdicts, -> { rolled_back { VulnerabilityTriage::Base.refresh!(tracker_chunks, advisory_ids: tracker) } } ],
        "triage: every verdict's base again (per verdict)" => [ verdicts, -> { rolled_back { VulnerabilityTriage::Base.refresh!(ChunkEvaluation.pluck(:package_chunk_id)) } } ],
        "summary counts, host_compliance_counts (per package host)" => [ package_hosts.size, lambda {
          # Every bucket column read, and the exposure and work (VT-SCORES #262), so no part of the function is planned
          # away; uncached, so each run counts again.
          sql = ApplicationRecord.sanitize_sql_array([ "SELECT sum(vuln_fix + vuln_attention + vuln_low_risk + vuln_ignorable + vuln_kev_open + cis_passed " \
                                                       "+ COALESCE(exposure_points, 0) + COALESCE(work_items, 0) + vuln_attention_undecided) " \
                                                       "FROM host_compliance_counts(ARRAY[?]::bigint[])", package_hosts ])
          ApplicationRecord.uncached { ApplicationRecord.connection.select_value(sql) }
        } ]
      }
    end

    # VT-OVERRIDES #261: finding decisions. A control on one advisory every package host has (the seed's TRIAGE_CVE, in
    # Low risk) on each sampled host, or decisions on DECISION_ADVISORIES advisories of each, inserted in the rolled-back
    # transaction; the transitions with them, the re-triage a decision runs, and the hourly sweep with nothing due and
    # with every control suspended by a KEV listing. The evidence is recorded as critical, so only a KEV listing or a high
    # EPSS band can make it worse.
    DECISION_ADVISORIES = 100

    def decision_measurements(package_hosts)
      advisory = Advisory.where("aliases @> ARRAY[?]::varchar[]", TRIAGE_CVE).pick(:id)
      return {} unless advisory && package_hosts.any?

      operator = Operator.first || Operator.create!(google_uid: "bench-decisions", email: "bench@example.com")
      many = Advisory.where("advisory_id LIKE 'BENCH-%'").order(:id).limit(DECISION_ADVISORIES).pluck(:id)
      decide = lambda do |pairs|
        now = Time.current
        rows = pairs.map do |host_id, advisory_id|
          { host_id:, advisory_id:, kind: "control", confirmed: true, reason: "benchmark control in place", expires_on: Date.current + 30, created_by_id: operator.id,
            evidence: { "bucket" => "low_risk", "rule" => "L5", "severity" => "critical", "kev" => false, "epss_band" => nil }, created_at: now, updated_at: now }
        end
        rows.each_slice(5_000) { |slice| FindingDecision.insert_all(slice) }
        true
      end
      one = -> { decide.call(package_hosts.map { |id| [ id, advisory ] }) }
      grid = -> { decide.call(package_hosts.product(many)) }
      {
        "decisions: transitions, a control on every host (per host)" => [ package_hosts.size, -> { VulnerabilityMatcher.match!(package_hosts) }, one ],
        "decisions: re-triage of the decided advisory (per host)" => [ package_hosts.size, -> { VulnerabilityMatcher.retriage!(package_hosts, advisory_ids: [ advisory ]) }, one ],
        "decisions: hourly sweep, #{package_hosts.size * many.size} active, none due (per decision)" => [ package_hosts.size * many.size, -> { FindingDecisions::Lifecycle.sweep! }, grid ],
        "decisions: hourly sweep, a KEV listing suspends every host's control (per decision)" => [ package_hosts.size, -> { FindingDecisions::Lifecycle.sweep! }, lambda {
          one.call && KevEntry.insert_all([ { cve_id: TRIAGE_CVE, date_added: Date.current } ])
        } ],
        "decisions: the form's candidates, 50 hosts (per host)" => [ FindingDecisions::MAX_HOSTS, lambda {
          FindingDecisions::Candidates.load(Advisory.find(advisory), [ package_hosts.first, *FindingDecisions::Candidates.other_host_ids(Advisory.find(advisory), except: package_hosts.first) ])
        } ]
      }
    end

    # VT-RISK-PAGE #263: the daily totals (one sum over the summaries, and the decisions in force through their index),
    # with no decision and with RISK_DECISIONS decisions (RISK_ADVISORIES on each of the first hosts with findings, half
    # accepted risks and half controls) inserted in the rolled-back transaction; and the quick wins (one index-only scan
    # of the open Fix available findings), per finding read. Both rolled back.
    RISK_DECISIONS = 100_000
    RISK_ADVISORIES = 50

    def risk_measurements(package_hosts)
      return {} if package_hosts.empty?

      operator = Operator.first || Operator.create!(google_uid: "bench-decisions", email: "bench@example.com")
      advisories = Advisory.where("advisory_id LIKE 'BENCH-%'").order(:id).limit(RISK_ADVISORIES).pluck(:id)
      hosts = VulnerabilityFinding.where(advisory_id: advisories).distinct.order(:host_id).limit(RISK_DECISIONS / [ advisories.size, 1 ].max).pluck(:host_id)
      decisions = lambda do
        now = Time.current
        hosts.each_slice(200) do |slice|
          rows = slice.product(advisories).each_with_index.map do |(host_id, advisory_id), i|
            { host_id:, advisory_id:, kind: i.even? ? "accepted" : "control", confirmed: i.odd?, reason: "benchmark decision", expires_on: Date.current + 30,
              created_by_id: operator.id, evidence: {}, created_at: now, updated_at: now }
          end
          FindingDecision.insert_all(rows)
        end
        true
      end
      active = Host.active.count
      fix = VulnerabilityFinding.where(bucket: VulnerabilityTriage::BUCKETS.fetch("fix")).count
      {
        "risk: daily totals, no decision (per active host)" => [ active, -> { rolled_back { VulnerabilityDailyTotals.build!(day: Date.current) } } ],
        "risk: daily totals, #{hosts.size * advisories.size} decisions (per decision)" => [ hosts.size * advisories.size,
                                                                                            -> { VulnerabilityDailyTotals.build!(day: Date.current) }, decisions ],
        "risk: quick wins (per Fix available finding)" => [ fix, -> { rolled_back { VulnerabilityQuickWins.build! } } ]
      }
    end

    def retention_rows = @retention_rows ||= Retention.prune!(dry_run: true).values.sum

    # What one retirement run would do, summed over the tables: partitions, rows in them, and rows moved forward.
    def retired
      @retired ||= Retention.retire!(dry_run: true).values.each_with_object(Hash.new(0)) { |r, sum| r.each { |k, v| sum[k] += v } }.tap do |r|
        puts "retirement due: #{r['partitions']} partitions, #{r['rows']} rows dropped, #{r['moved']} kept rows moved forward"
      end
    end
  end
end
