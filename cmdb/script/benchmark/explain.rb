module FleetBenchmark
  # bin/benchmark explain: runs each probe (a hot path of the application, called through its real code) inside a
  # transaction that is rolled back, captures every statement it sends, and prints EXPLAIN (ANALYZE, BUFFERS) figures
  # for each: execution time, shared buffers hit and read, rows, and the sequential scans of large tables, which are the
  # statements that grow with the fleet. Writes are explained too, inside the same rolled-back transaction.
  class Explain
    SEQ_SCAN_ROWS = 10_000 # a sequential scan reading more rows than this is flagged

    def initialize(only: nil, verbose: false)
      @only = only
      @verbose = verbose
      @conn = ApplicationRecord.connection
    end

    def call
      probes.each do |name, probe|
        next if @only && !name.include?(@only)

        listening_packages if name.include?("listening") # its setup, not the page's
        statements = capture(&probe)
        total = statements.sum { |s| explain(s).fetch(:ms) }
        puts format("== %-58s %3d statements, %9.1f ms in the database", name, statements.size, total)
        statements.each { |sql| print_plan(sql) }
      end
    end

    private

    def sample_host = @sample_host ||= Host.where("name LIKE 'bench-%'").where.not(name: "bench-0000000").order(:id).first
    def package_host = @package_host ||= Host.where(id: VulnerabilityFinding.select(:host_id)).where.not(name: "bench-0000000").order(:id).first

    # A busy host's "Listening on the network" packages (#280): 200 of the package host's packages with findings, read
    # once before the probes, as the controller reads them from the host's row.
    def listening_packages = @listening_packages ||= VulnerabilityFinding.where(host_id: package_host.id).distinct.order(:package).limit(200).pluck(:package)

    def probes
      {
        "liveness evaluation (every minute)" => -> { Liveness.evaluate! },
        "fleet list /hosts (one page view)" => lambda {
          list = FleetList.new
          hosts = list.hosts.to_a
          FleetList.counts
          FleetList.tags
          FleetCompliance.rows_for(hosts.select { |h| h.enrollment_state == "active" })
          FleetCompliance.totals
        },
        # The one sort without an index (ADR 0026, #192): the first page, and the page after it.
        "fleet list sorted by last seen (first and second page)" => lambda {
          first = FleetList.new(sort: "last_seen").hosts.to_a
          FleetList.new(sort: "last_seen", after: first.last.id.to_s).hosts.to_a
        },
        # VT-SCORES (#262): the Exposure and Work sorts, each an expression index read in order; the first page and the
        # page after it.
        "fleet list sorted by exposure and by work (first and second page each)" => lambda {
          %w[exposure work].each do |sort|
            first = FleetList.new(sort:).hosts.to_a
            FleetList.new(sort:, after: first.last.id.to_s).hosts.to_a
          end
        },
        # #335: the bucket and severity filters, moved from the Compliance page to the fleet list, read the summaries only
        # (the first page and the filtered count of each).
        "fleet list ?vulns=low_risk and ?vulns=critical (first page and count each)" => lambda {
          %w[low_risk critical].each do |vulns|
            list = FleetList.new(vulns:)
            list.hosts.to_a
            list.total
          end
        },
        # UB-DASH (#392): the distribution filter, each value, on the summary's indexed copy (first page and filtered count),
        # and the Distribution sort (first page and the page after it).
        "fleet list ?distribution= each value (first page and the grouped strip each)" => lambda {
          FleetDistributions.values.each_key do |distribution|
            list = FleetList.new(distribution:)
            list.hosts.to_a
            list.total(FleetList.tallies(by_distribution: true)) # the strip's count, grouped, answers "of N" (review of #437)
          end
        },
        "fleet list sorted by distribution (first and second page)" => lambda {
          first = FleetList.new(sort: "distribution").hosts.to_a
          FleetList.new(sort: "distribution", after: first.last.id.to_s).hosts.to_a
        },
        "compliance ?distribution= each value (rows and the grouped totals each)" => lambda {
          FleetDistributions.values.each_key do |distribution|
            c = FleetCompliance.new(distribution:)
            c.rows
            c.total(FleetCompliance.cis_totals)
          end
        },
        # UB-DASH: the active hosts per distribution and per release, from the summaries, for Data sources' rows.
        "data sources host counts (per distribution and per tracker release)" => lambda {
          Ecosystems.host_counts
          TriageDataSources.active_os_counts
        },
        "compliance /compliance (one page view)" => lambda {
          c = FleetCompliance.new
          FleetCompliance.cis_totals
          c.rows
          FleetCompliance.tags
        },
        # The per-host recount the summary triggers run at commit (ADR 0026), with the fix counts (#256): the counts
        # function alone, then the refresh that writes them.
        "compliance summary recount of one package host (counts with the fix flag, buckets, and exposure)" => lambda {
          ids = "ARRAY[#{package_host.id}]::bigint[]"
          ApplicationRecord.connection.select_all("SELECT * FROM host_compliance_counts(#{ids})")
          ApplicationRecord.connection.select_all("SELECT host_compliance_summaries_refresh(#{ids})")
        },
        # VT-RISK-PAGE (#263): the Risk page's reads, a fixed number of statements whatever the fleet size: one sum over the
        # summaries, the daily totals, the two leaderboards and their rows, the quick wins, the longest run, and the
        # decisions due.
        "risk /risk (one page view)" => lambda {
          risk = FleetRisk.new
          risk.totals
          risk.days
          risk.rows
          risk.quick_wins
          risk.longest_run
          risk.due_counts
          risk.due
        },
        "task list /tasks (one page view)" => lambda {
          list = TaskList.new
          list.state_counts
          list.page
          list.batch_sizes
        },
        "audit log /audit (one page view)" => -> { AuditLog::Records.for(AuditLog.new.page.entries) },
        "audit log, filtered to one host" => -> { AuditLog.new(host_id: sample_host.id.to_s).page },
        "retention prune (first batch of each table)" => lambda {
          Retention.targets.each do |target|
            Retention.send(:expired_scope, target, Time.current - Setting.retention_window).limit(Retention::DEFAULT_BATCH_SIZE).pluck(:id)
          end
        },
        "advisory import: chunks and hosts with a changed source" => lambda {
          sources = [ FleetSimulator::Phase2.source_name(1) ]
          PackageChunkEntry.where("COALESCE(source, name) IN (?)", sources).distinct.pluck(:package_chunk_id)
          HostPackageSet.where(package_set_id: PackageSet.holding_sources(sources)).pluck(:host_id)
        },
        "packages tab /hosts/:id/packages (one page)" => lambda {
          list = HostPackageList.new(package_host.id, page: "9")
          list.total
          list.packages
          list.open_findings
        },
        "vulnerabilities tab /hosts/:id/vulnerabilities (state and bucket counts, bucket sections, work, one page)" => lambda {
          VulnerabilityFinding.where(host_id: package_host.id).group(:state, :bucket).count # the state counts and the bucket strip (#260)
          open = VulnerabilityFinding.where(host_id: package_host.id).joins(:advisory).preload(:advisory).where(state: %w[open reopened]) # the plain table, as the tab (#302)
          HostTriageSections.new(open, host_id: package_host.id, untriaged: 0) # Fix available, Needs attention, the rule rows, their triage inputs
          HostVulnerabilityWork.new(package_host.id) # work remaining and 30-day progress
        },
        "vulnerabilities tab ?rule=I2 and ?signal=network (VT-HOST-TAB, one page each)" => lambda {
          open = VulnerabilityFinding.where(host_id: package_host.id).joins(:advisory).preload(:advisory).where(state: %w[open reopened])
          HostTriageSections.new(open, host_id: package_host.id, rule: "I2", untriaged: 0)
          HostTriageSections.new(open.where(advisories: { cvss_av: "N", cvss_pr: "N", cvss_ui: "N" }), host_id: package_host.id, untriaged: 0)
        },
        "vulnerabilities tab ?signal=listening (#280: the host's listener evidence, then one page)" => lambda {
          VulnerabilityTriage::HostFacts.listener_evidence(package_host.id) # one read of host_applicability by its key
          open = VulnerabilityFinding.where(host_id: package_host.id).joins(:advisory).preload(:advisory).where(state: %w[open reopened])
          listening = open.where("vulnerability_findings.package = ANY (?::varchar[])", PG::TextEncoder::Array.new.encode(listening_packages))
          HostTriageSections.new(listening, host_id: package_host.id, untriaged: 0)
        },
        "CIS evaluation of one host (after a config snapshot)" => -> { CisEvaluation.evaluate!([ sample_host.id ]) },
        "vulnerability matching of one host (after a package snapshot)" => -> { VulnerabilityMatcher.match!([ package_host.id ]) },
        "task expiry and lease jobs (every minute)" => -> { TaskLeases.expire! && TaskLeases.lapse! },
        "host page /hosts/:id" => lambda {
          host = sample_host
          host.inventory_snapshots.order(received_at: :desc, id: :desc).limit(26).to_a
          host.status_events.order(occurred_at: :desc, id: :desc).limit(20).to_a
          AuditEntry.for_target(host).order(occurred_at: :desc, id: :desc).limit(20).to_a
        }
      }
    end

    # The statements a block sends, with binds inlined, in a transaction that is rolled back.
    def capture
      statements = []
      callback = lambda do |_name, _start, _finish, _id, event|
        next if %w[SCHEMA TRANSACTION].include?(event[:name])

        sql = event[:sql]
        next if sql.match?(/\A\s*(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE|EXPLAIN|SET|SHOW)/i)

        statements << inline(sql, event[:type_casted_binds])
      end
      ApplicationRecord.transaction do
        ActiveSupport::Notifications.subscribed(callback, "sql.active_record") do
          ApplicationRecord.uncached { yield }
        end
        raise ActiveRecord::Rollback
      end
      statements.uniq
    end

    def inline(sql, binds)
      binds = binds.respond_to?(:call) ? binds.call : binds
      return sql if binds.blank?

      sql.gsub(/\$(\d+)/) { @conn.quote(binds[Regexp.last_match(1).to_i - 1]) }
    end

    def explain(sql)
      @plans ||= {}
      @plans[sql] ||= begin
        plan = nil
        ApplicationRecord.transaction do
          plan = JSON.parse(@conn.select_value("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) #{sql}")).first
          raise ActiveRecord::Rollback
        end
        root = plan.fetch("Plan")
        { ms: plan.fetch("Execution Time"), hit: root["Shared Hit Blocks"].to_i, read: root["Shared Read Blocks"].to_i, rows: root["Actual Rows"].to_i,
          node: root["Node Type"], seq: seq_scans(root) }
      rescue ActiveRecord::StatementInvalid => e
        { ms: 0.0, hit: 0, read: 0, rows: 0, node: "error: #{e.message.lines.first.strip.truncate(80)}", seq: [] }
      end
    end

    def seq_scans(node, found = [])
      if node["Node Type"] == "Seq Scan" && node["Actual Rows"].to_i * node["Actual Loops"].to_i + node["Rows Removed by Filter"].to_i > SEQ_SCAN_ROWS
        found << "#{node['Relation Name']} (#{node['Actual Rows'].to_i + node['Rows Removed by Filter'].to_i} rows read)"
      end
      Array(node["Plans"]).each { |child| seq_scans(child, found) }
      found
    end

    def print_plan(sql)
      p = explain(sql)
      flag = p[:seq].any? ? "  SEQ SCAN #{p[:seq].join(', ')}" : ""
      puts format("  %9.2f ms %8d hit %7d read %8d rows  %-14s %s%s", p[:ms], p[:hit], p[:read], p[:rows], p[:node].to_s.truncate(14), sql.squish.sub(%r{ /\*.*\*/\z}, "").truncate(@verbose ? 2000 : 110), flag)
    end
  end
end
