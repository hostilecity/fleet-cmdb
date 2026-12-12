# Seeds a scale dataset for bin/benchmark (see docs/operations/benchmark.md). Development and test databases only.
#
# One template host is created through the real code paths: a heartbeat, an inventory report, a config report, and a
# package report through FleetBenchmark::Api (in process, the real controllers), then CIS evaluation and vulnerability
# matching. Its rows are then copied in SQL (generate_series) to HOSTS hosts, with the history a host accumulates
# over the retention window. So the data has the shapes and sizes the application writes, at a scale the API could
# not reach in a reasonable time.
#
# Every seeded host is named bench-NNNNNNN and tagged "benchmark"; its credential is FleetBenchmark.credential(i).
#
# A mixed fleet (UB-SEED, ADR 0036): with --ubuntu-share PERCENT, that share of the hosts run Ubuntu 26.04 LTS, and with
# --pro-share PERCENT that share of the Ubuntu hosts have Ubuntu Pro with esm-infra and esm-apps (Amendment 1). Each
# distribution has a template host of its own, built through the API as the Debian one is (Ubuntu's os-release and
# package listing, Ubuntu advisories, its own CIS results and matching profile), and every host is copied from its
# distribution's template (FleetSimulator::Phase2.distribution, the same in SQL). The Debian template is host 0; the
# others are the first host of their distribution. With no share, the seed is exactly what it was before.
module FleetBenchmark
  class Seed
    DEFAULTS = {
      hosts: 100_000,
      package_hosts: 10_000,  # hosts that also get the template's package rows, findings, and package snapshots
      inventory_snapshots: 6, # per host, spread over the retention window (a stable-field change every two weeks)
      config_snapshots: 3,
      package_snapshots: 4,   # per package host
      package_variants: 1,    # distinct package sets the package hosts are spread over (ADR 0028; 1: every host the template's)
      status_events: 12,
      receipts: 12,           # per host and report type; an agent sends 96 inventory receipts a day
      audit_entries: 4,       # per host, besides those the template's tasks write
      task_hosts: 10_000,     # hosts that get finished tasks
      tasks_per_host: 2,
      queued_tasks: 1_000,    # hosts with one queued task each, among the first hosts
      # More simulated advisories per source package (VT-FIXABLE #256), so a package host has a realistic number of open
      # findings: 5 gives about 4,450 (the epic's example host has 3,765), most with no fix. 0: the simulator's 450.
      advisories_per_source: 0,
      ubuntu_share: 0,        # percent of the hosts that run Ubuntu 26.04 LTS (UB-SEED)
      pro_share: 0            # percent of the Ubuntu hosts with Ubuntu Pro, esm-infra and esm-apps (ADR 0036 Amendment 1)
    }.freeze

    def initialize(**options)
      @o = DEFAULTS.merge(options.compact)
      @conn = ApplicationRecord.connection
      raise ArgumentError, "--ubuntu-share and --pro-share are percentages from 0 to 100" unless [ @o[:ubuntu_share], @o[:pro_share] ].all? { |v| v.between?(0, 100) }
      raise ArgumentError, "--pro-share needs --ubuntu-share" if @o[:pro_share].positive? && @o[:ubuntu_share].zero?
    end

    def call
      refuse_production!
      log "seeding #{@o.inspect}"
      phase("template") { template }
      phase("hosts and credentials") { hosts }
      phase("current state") { current_state }
      phase("packages") { packages }
      phase("history") { history }
      phase("tasks and audit") { tasks_and_audit }
      phase("analyze") { run_sql("ANALYZE") }
      report_sizes
    end

    private

    def refuse_production!
      raise "bin/benchmark seed refuses to run in production" if Rails.env.production?
      # Some phases update rows in bulk; on an empty database they can only touch what the seed wrote (review of #188).
      raise "bin/benchmark seed needs an empty database: reset it first (bin/rails db:schema:load)" if Host.exists? || Task.exists?
    end

    def log(message) = puts("[seed] #{message}")

    def phase(name)
      started = FleetBenchmark.clock
      yield
      log format("%-22s %8.1f s", name, FleetBenchmark.clock - started)
    end

    def run_sql(sql) = @conn.execute(sql)

    def ubuntu? = @o[:ubuntu_share].positive?

    def shares = @o.slice(:ubuntu_share, :pro_share)

    # The template hosts, through the real API and jobs: the Debian one as host 0, then one for each other distribution
    # the shares give, as the first host of it.
    def template
      log FleetSimulator::Phase2.prepare!(ubuntu: ubuntu?)
      log more_advisories if @o[:advisories_per_source].positive?
      @templates = { debian: template_host(0, :debian) }
      @template_indexes = template_indexes
      @template_indexes.each { |distribution, index| @templates[distribution] = template_host(index, distribution) }
      @template = @templates[:debian]
      @templates.each { |distribution, id| log template_line(distribution, id) }
    end

    # { ubuntu: 2, ubuntu_pro: 20 }: the first host of each distribution other than Debian, among the seeded hosts.
    def template_indexes
      return {} unless ubuntu?

      wanted = FleetSimulator::Phase2::DISTRIBUTIONS - [ :debian ]
      (1..@o[:hosts]).each_with_object({}) do |index, found|
        distribution = FleetSimulator::Phase2.distribution(index, **shares)
        found[distribution] ||= index if wanted.include?(distribution)
        break found if found.size == wanted.size
      end
    end

    def template_host(index, distribution)
      name = format("bench-%07d", index)
      # The Debian template records a mixed seed's shares, so queries and load send each host its own reports.
      tags = [ FleetBenchmark::TAG, *(shares.map { |key, value| "#{key.to_s.tr('_', '-')}-#{value}" } if index.zero? && ubuntu?) ]
      host = Host.create!(name:, hostname: "#{name}.example.lan", tags:)
      Host.where(id: host.id).update_all(enrollment_state: "active")
      plaintext = FleetBenchmark.credential(index)
      key_id, secret = plaintext.split(".")
      AgentCredential.create!(host:, key_id:, secret_digest: AgentApi.digest(secret))
      api = Api.new
      payloads = Payloads.new(shares)
      api.post!("/api/v1/heartbeat", payloads.heartbeat(index), credential: plaintext)
      api.post!("/api/v1/reports/inventory", payloads.inventory(index, distribution:), credential: plaintext)
      api.post!("/api/v1/reports/config", payloads.config(index, distribution:), credential: plaintext)
      api.post!("/api/v1/reports/packages", payloads.packages(index, distribution:), credential: plaintext)
      FleetSimulator::Phase2.evaluate!([ host.id ])
      host.id
    end

    # What a template ended up with, said plainly, so what UB-CIS, UB-AGENT-EVIDENCE or UB-PRO have not built yet shows.
    def template_line(distribution, id)
      results = CisResult.where(host_id: id).group(:result).count.sort.map { |result, n| "#{n} #{result}" }.join(", ")
      profile = HostVulnerabilityEvaluation.where(host_id: id).pick(:ecosystem) || "none"
      line = "#{distribution} template host #{id}: #{HostPackageSet.find_by!(host_id: id).package_count} packages, CIS results #{results.presence || 'none'}, " \
             "#{VulnerabilityFinding.where(host_id: id).count} findings, matched on #{profile}"
      return line if distribution == :debian

      ignored = HostConfig.where(host_id: id).pick(:ignored_keys).to_a & FleetSimulator::Phase2::PRO_FACTS.keys
      line += "; its Pro facts were #{ignored.any? ? 'ignored, as the server does not know them yet (UB-AGENT-EVIDENCE)' : 'stored'}"
      line += "; no Ubuntu CIS rules yet (UB-CIS), so every result is not_applicable" unless CisResult.where(host_id: id).where.not(result: "not_applicable").exists?
      line += "; not on a +pro profile yet (UB-PRO)" if distribution == :ubuntu_pro && !profile.include?("+pro")
      line + pro_only_caveat(id)
    end

    # ADR 0036: a fix only in Ubuntu Pro is Needs attention (N3) on a host that cannot install it. Until UB-TRIAGE-RULES and
    # UB-PRO, the triage puts these findings in a safer bucket, so the seed says which, and no measurement quotes it.
    def pro_only_caveat(id)
      pro_only = VulnerabilityFinding.where(host_id: id, advisory_id: Advisory.where("advisory_id LIKE 'SIMU-PRO-%'").select(:id)).where.not(state: "resolved")
      names = VulnerabilityTriage::BUCKETS.invert
      safer = pro_only.where("bucket IS DISTINCT FROM ?", VulnerabilityTriage::BUCKETS.fetch("attention")).group(:bucket).count
      return "" if safer.empty?

      triaged = safer.sort_by { |bucket, _| bucket.to_i }.map { |bucket, n| "#{n} #{VulnerabilityTriage::BUCKET_NAMES.fetch(names[bucket], 'untriaged')}" }.join(", ")
      "; its Pro-only findings are triaged #{triaged}, not Needs attention (N3, ADR 0036), until UB-TRIAGE-RULES and UB-PRO"
    end

    def template_ids = @templates.values.join(",")

    # The template a seeded host is copied from (index_sql: its number), as SQL. Without a share, the Debian template's id.
    def template_of(index_sql)
      return @template.to_s if @templates.size == 1

      "(CASE #{FleetSimulator::Phase2.distribution_sql(index_sql, **shares)} " \
        "#{@templates.map { |distribution, id| "WHEN '#{distribution}' THEN #{id}" }.join(' ')} END)"
    end

    # advisories_per_source more advisories for every simulated source (BENCH-<source>-<n>, ids no real record uses), each
    # affecting every version below 3.0-1, so they match every package the template has. One in twenty names a fix (the
    # first advisory of every fourth source), as most of a real Debian host's findings have none; the severities cycle.
    # With a Ubuntu share, the same again for Ubuntu:26.04:LTS (BENCH-U-..., fixed in 3.0-1ubuntu0.1) under the same CVE
    # ids, as one CVE is published by both distributions.
    def more_advisories
      n = @o[:advisories_per_source]
      ecosystems = { "Debian:13" => [ "BENCH-%03d-%02d", "3.0-1" ] }
      ecosystems[FleetSimulator::Phase2::UBUNTU] = [ "BENCH-U-%03d-%02d", "3.0-1ubuntu0.1" ] if ubuntu?
      records = ecosystems.flat_map do |ecosystem, (id, fixed)|
        Array.new(FleetSimulator::Phase2::SOURCES) do |source|
          Array.new(n) do |i|
            events = [ { "introduced" => "0" }, ({ "fixed" => fixed } if i.zero? && (source % 4).zero?) ].compact
            # Each names a CVE id no real record uses (CVE-2099-...), so the triage probes can list one in KEV (VT-BUCKETS #259).
            { "id" => format(id, source, i), "aliases" => [ format("CVE-2099-%07d", (source * 100) + i) ], "modified" => "2026-11-01T00:00:00Z",
              "summary" => "Benchmark advisory #{i} for #{FleetSimulator::Phase2.source_name(source)}",
              "database_specific" => { "severity" => %w[low medium high critical unknown][(source + i) % 5] },
              "affected" => [ { "package" => { "ecosystem" => ecosystem, "name" => FleetSimulator::Phase2.source_name(source) },
                                "ranges" => [ { "type" => "ECOSYSTEM", "events" => events } ] } ] }
          end
        end.flatten
      end
      Dir.mktmpdir("benchmark-osv-") do |dir|
        records.each { |record| File.write(File.join(dir, "#{record['id']}.json"), JSON.generate(record)) }
        Advisories::Import.new(origin: "file", source: "benchmark").call(Advisories::Reader.new(dir))
      end
      "imported #{records.size} more benchmark advisories (#{n} per source#{' and ecosystem' if ubuntu?})"
    end

    # Hosts bench-0000001.. as pending (the database's rule for new hosts), then active and online, each with a credential.
    def hosts
      n = @o[:hosts]
      run_sql(<<~SQL)
        INSERT INTO hosts (name, hostname, tags, enrollment_state, created_at, updated_at)
        SELECT 'bench-' || lpad(i::text, 7, '0'), 'bench-' || lpad(i::text, 7, '0') || '.example.lan',
               ARRAY['#{FleetBenchmark::TAG}', 'rack-' || (i % 50)]::varchar[], 'pending', now() - interval '120 days', now()
        FROM generate_series(1, #{n}) i#{" WHERE i NOT IN (#{@template_indexes.values.join(',')})" if @template_indexes.any?}
      SQL
      t = Host.find(@template)
      run_sql(<<~SQL)
        UPDATE hosts SET enrollment_state = 'active', first_seen_at = now() - interval '100 days', agent_version = #{q(t.agent_version)},
               agent_schema_version = #{t.agent_schema_version}, task_catalog_version = #{t.task_catalog_version.to_i},
               task_types_supported = #{q_array(t.task_types_supported)}, task_types_enabled = #{q_array(t.task_types_enabled)},
               task_services_allowed = #{q_array(t.task_services_allowed)}, task_capabilities_reported_at = now()
        WHERE name LIKE 'bench-%' AND id NOT IN (#{template_ids})
      SQL
      # Online, each heard from within the last 50 seconds (#192: the heartbeat state is in host_liveness).
      run_sql(<<~SQL)
        INSERT INTO host_liveness (host_id, liveness_status, last_seen_at, agent_reported_at)
        SELECT id, 'online', now() - random() * interval '50 seconds', now() FROM hosts WHERE name LIKE 'bench-%' AND id NOT IN (#{template_ids})
      SQL
      run_sql(<<~SQL)
        INSERT INTO agent_credentials (host_id, key_id, secret_digest, state, created_at, updated_at)
        SELECT h.id, split_part(c.plaintext, '.', 1), encode(sha256(convert_to(split_part(c.plaintext, '.', 2), 'UTF8')), 'hex'), 'active', now(), now()
        FROM hosts h CROSS JOIN LATERAL (SELECT #{FleetBenchmark.credential_sql("substr(h.name, 7)::int")} AS plaintext) c
        WHERE h.name LIKE 'bench-%' AND h.id NOT IN (#{template_ids})
      SQL
    end

    # The template's current rows, once per host.
    def current_state
      copy("host_inventories", "host_id", "stable, volatile, warnings, stable_hash, gen_random_uuid(), schema_version, collected_at, received_at, created_at, updated_at",
           columns: "stable, volatile, warnings, stable_hash, report_id, schema_version, collected_at, received_at, created_at, updated_at")
      copy("host_configs", "host_id", "facts, content_hash, state_counts, manifest_version, ignored_keys, gen_random_uuid(), schema_version, collected_at, received_at, created_at, updated_at",
           columns: "facts, content_hash, state_counts, manifest_version, ignored_keys, report_id, schema_version, collected_at, received_at, created_at, updated_at")
      copy("host_package_sets", "host_id",
           "manager, unsupported_reason, package_count, content_hash, warnings, gen_random_uuid(), schema_version, collected_at, received_at, created_at, updated_at, skipped, package_set_id",
           columns: "manager, unsupported_reason, package_count, content_hash, warnings, report_id, schema_version, collected_at, received_at, created_at, updated_at, skipped, package_set_id")
      copy("cis_results", "host_id", "cis_rule_id, cis_rule_version_id, NULL, result, observed, reason, evaluated_at, changed_at",
           columns: "cis_rule_id, cis_rule_version_id, config_snapshot_id, result, observed, reason, evaluated_at, changed_at")
      copy("host_vulnerability_evaluations", "host_id", "ecosystem, state, reason, detail, not_evaluated, not_evaluated_count, evaluated_at, created_at, updated_at",
           columns: "ecosystem, state, reason, detail, not_evaluated, not_evaluated_count, evaluated_at, created_at, updated_at")
    end

    # Package sets and findings for the first package_hosts hosts (ADR 0028). With package_variants above 1, the hosts are
    # spread over that many distinct sets derived from the template's, as ADR 0028's prototype was: each upgrades 1 to 12
    # of the template's source packages (to the one newer version each, as a security update is the same everywhere)
    # and adds up to 2 of 20 hand-installed tools, so the sets share most of their chunks.
    def packages
      @variants = variant_sets
      n = "substr(h.name, 7)::int"
      variant = ->(index_sql) { variant_of(index_sql) }
      run_sql(<<~SQL)
        UPDATE host_package_sets hps SET package_set_id = #{variant.(n)}, content_hash = md5((#{variant.(n)})::text),
               package_count = (SELECT package_count FROM package_sets s WHERE s.id = #{variant.(n)})
        FROM hosts h WHERE h.id = hps.host_id AND h.name LIKE 'bench-%' AND h.id NOT IN (#{template_ids}) AND #{n} <= #{@o[:package_hosts]}
      SQL
      # The other hosts report an empty package list, so they have no packages and no findings, as before ADR 0028.
      run_sql(<<~SQL)
        UPDATE host_package_sets hps SET package_set_id = #{PackageStore.store!([])}, package_count = 0, content_hash = md5('empty')
        FROM hosts h WHERE h.id = hps.host_id AND h.name LIKE 'bench-%' AND h.id NOT IN (#{template_ids}) AND #{n} > #{@o[:package_hosts]}
      SQL
      limit = "AND substr(h.name, 7)::int <= #{@o[:package_hosts]}"
      copy("vulnerability_findings", "host_id",
           "advisory_id, package, architecture, state, resolution, first_seen_at, resolved_at, reopened_at, last_source, last_installed_version, last_fixed_version, " \
           "bucket, bucket_rule, kev, created_at, updated_at",
           columns: "advisory_id, package, architecture, state, resolution, first_seen_at, resolved_at, reopened_at, last_source, last_installed_version, last_fixed_version, " \
                    "bucket, bucket_rule, kev, created_at, updated_at",
           where: limit)
      # Some resolved findings too, as upgrades leave them: a fifth of the open ones, resolved 30 to 120 days ago.
      run_sql(<<~SQL)
        UPDATE vulnerability_findings SET state = 'resolved', resolution = 'fixed', resolved_at = now() - (30 + (id % 90)) * interval '1 day',
               bucket = NULL, bucket_rule = NULL, kev = NULL
        WHERE id % 5 = 0 AND host_id IN (SELECT id FROM hosts WHERE name LIKE 'bench-%' AND id NOT IN (#{template_ids}))
      SQL
    end

    # The package set of seeded host index_sql (plus offset, for its snapshots), as SQL: one of its distribution's
    # variants. A Pro host has the Ubuntu packages, so the Ubuntu templates share their sets.
    def variant_of(index_sql, offset = "0")
      pick = ->(ids) { "(ARRAY[#{ids.join(',')}]::bigint[])[1 + (#{index_sql} + #{offset}) % #{ids.size}]" }
      return pick.(@variants.fetch(:debian)) if @variants.size == 1

      "(CASE #{FleetSimulator::Phase2.distribution_sql(index_sql, **shares)} WHEN 'debian' THEN #{pick.(@variants.fetch(:debian))} " \
        "ELSE #{pick.(@variants.fetch(:ubuntu))} END)"
    end

    # { debian: ids, ubuntu: ids }: each template's set, then package_variants - 1 variants of it, stored through
    # PackageStore (the Ubuntu ones from whichever Ubuntu template there is; Pro does not change the packages).
    def variant_sets
      random = Random.new(196)
      @templates.slice(:debian, :ubuntu, :ubuntu_pro).to_a.uniq { |distribution, _| distribution == :debian }.to_h do |distribution, id|
        family = distribution == :debian ? :debian : :ubuntu
        [ family, variants_of(HostPackageSet.find_by!(host_id: id).package_set_id, random, family) ]
      end.tap { |sets| log "#{sets.values.sum(&:size)} package sets: #{PackageChunk.count} chunks, #{PackageChunkEntry.count} chunk entries" }
    end

    # An upgraded package's version: Debian's binNMU suffix (+b1), as before UB-SEED; on Ubuntu, a rebuild as Ubuntu numbers
    # one, its ubuntu revision bumped (1.4-1ubuntu0.1 -> 1.4-1ubuntu0.2) or, without one, "build1" appended.
    def self.upgraded(version, family)
      return "#{version}+b1" if family == :debian

      version.match?(/ubuntu[0-9.]*[0-9]\z/) ? version.sub(/(\d+)\z/) { (Regexp.last_match(1).to_i + 1).to_s } : "#{version}build1"
    end

    def variants_of(template, random, family)
      base = PackageStore.packages(template)
      sources = base.map { |p| p.source || p.name }.uniq.sort
      variants = Array.new(@o[:package_variants] - 1) do
        upgraded = sources.sample(random.rand(1..12), random:).to_set
        list = base.map { |p| upgraded.include?(p.source || p.name) ? p.with(version: self.class.upgraded(p.version, family)) : p }
        list += Array.new(random.rand(0..2)) { AgentApi::PackageReport::Package.new("bench-tool-#{random.rand(20)}", "amd64", "1.0-1", nil) }
        PackageStore.store!(list.uniq(&:key))
      end
      [ template, *variants ]
    end

    def history
      window = Setting.retention_window.to_i
      partitions_back(window)
      bench = "h.name LIKE 'bench-%'"
      # Spread over 1.2 windows, so some rows are past the window and retention has work to do.
      spread = ->(count) { "now() - (s::float / #{count}) * #{(window * 1.2).to_i} * interval '1 second'" }
      # Materialised, for the reason given in #copy.
      # Each template's newest row; every host takes its own template's.
      template_row = lambda do |table|
        "WITH t AS MATERIALIZED (SELECT DISTINCT ON (host_id) * FROM #{table} WHERE host_id IN (#{template_ids}) ORDER BY host_id, received_at DESC)"
      end
      from_template = "t.host_id = #{template_of('substr(h.name, 7)::int')}"
      run_sql(<<~SQL)
        #{template_row.('inventory_snapshots')}
        INSERT INTO inventory_snapshots (host_id, stable, warnings, stable_hash, report_id, collected_at, received_at, stored_at)
        SELECT h.id, t.stable, t.warnings, md5(h.id::text || s), gen_random_uuid(), #{spread.(@o[:inventory_snapshots])}, #{spread.(@o[:inventory_snapshots])},
               #{spread.(@o[:inventory_snapshots])}
        FROM hosts h JOIN t ON #{from_template} CROSS JOIN generate_series(1, #{@o[:inventory_snapshots]}) s WHERE #{bench}
      SQL
      # A third of the hosts are stable: their inventory has not changed within the window, so every one of their snapshots
      # is older than it and the newest is kept however old (Retention's keep_newest_per_host).
      run_sql(<<~SQL)
        UPDATE inventory_snapshots SET received_at = received_at - #{window} * interval '1 second', collected_at = collected_at - #{window} * interval '1 second',
               stored_at = stored_at - #{window} * interval '1 second'
        WHERE host_id % 3 = 0 AND host_id NOT IN (#{template_ids})
      SQL
      run_sql(<<~SQL)
        #{template_row.('config_snapshots')}
        INSERT INTO config_snapshots (host_id, facts, content_hash, state_counts, manifest_version, report_id, collected_at, received_at, stored_at)
        SELECT h.id, t.facts, md5(h.id::text || s), t.state_counts, t.manifest_version, gen_random_uuid(), #{spread.(@o[:config_snapshots])}, #{spread.(@o[:config_snapshots])},
               #{spread.(@o[:config_snapshots])}
        FROM hosts h JOIN t ON #{from_template} CROSS JOIN generate_series(1, #{@o[:config_snapshots]}) s WHERE #{bench}
      SQL
      run_sql(<<~SQL)
        #{template_row.('package_snapshots')}
        INSERT INTO package_snapshots (host_id, manager, unsupported_reason, package_count, content_hash, package_set_id, warnings, report_id, collected_at, received_at,
                                       skipped, stored_at)
        SELECT h.id, t.manager, t.unsupported_reason, t.package_count, md5(h.id::text || s),
               #{variant_of('substr(h.name, 7)::int', 's')}, t.warnings, gen_random_uuid(),
               #{spread.(@o[:package_snapshots])}, #{spread.(@o[:package_snapshots])}, t.skipped, #{spread.(@o[:package_snapshots])}
        FROM hosts h JOIN t ON #{from_template} CROSS JOIN generate_series(1, #{@o[:package_snapshots]}) s
        WHERE #{bench} AND substr(h.name, 7)::int BETWEEN 1 AND #{@o[:package_hosts]}
      SQL
      %w[inventory_report_receipts config_report_receipts package_report_receipts].each do |table|
        run_sql(<<~SQL)
          INSERT INTO #{table} (host_id, report_id, received_at)
          SELECT h.id, gen_random_uuid(), #{spread.(@o[:receipts])} FROM hosts h CROSS JOIN generate_series(1, #{@o[:receipts]}) s WHERE #{bench}
        SQL
      end
      run_sql(<<~SQL)
        INSERT INTO host_status_events (host_id, from_status, to_status, reason, occurred_at, stored_at)
        SELECT h.id, CASE WHEN s % 2 = 0 THEN 'online' ELSE 'stale' END, CASE WHEN s % 2 = 0 THEN 'stale' ELSE 'online' END,
               CASE WHEN s % 2 = 0 THEN 'evaluation' ELSE 'heartbeat' END, #{spread.(@o[:status_events])}, #{spread.(@o[:status_events])}
        FROM hosts h CROSS JOIN generate_series(1, #{@o[:status_events]}) s WHERE #{bench}
      SQL
      @templates.each do |distribution, template|
        rule = history_rule(distribution, template)
        mine = @templates.size == 1 ? "" : "AND #{template_of('substr(h.name, 7)::int')} = #{template}"
        run_sql(<<~SQL) if rule
          INSERT INTO cis_result_changes (host_id, cis_rule_id, cis_rule_version_id, from_result, to_result, reason, occurred_at)
          SELECT h.id, #{rule.id}, #{rule.current_version_id}, CASE WHEN s % 2 = 0 THEN 'pass' ELSE 'fail' END,
                 CASE WHEN s % 2 = 0 THEN 'fail' ELSE 'pass' END, NULL, #{spread.(@o[:config_snapshots])}
          FROM hosts h CROSS JOIN generate_series(1, #{@o[:config_snapshots]}) s WHERE #{bench} #{mine}
        SQL
      end
    end

    # The rule whose history a distribution's hosts get: Debian's as before UB-SEED (the first rule); for Ubuntu, the
    # first rule its template evaluated as anything but not_applicable, or none (no history for a rule that cannot apply).
    def history_rule(distribution, template)
      return CisRule.order(:id).first if distribution == :debian

      CisRule.where(id: CisResult.where(host_id: template).where.not(result: "not_applicable").select(:cis_rule_id)).order(:id).first
    end

    # The history tables are partitioned by time (ADR 0027): partitions for the past the seed writes into, as a server
    # that has run that long has them, so its rows do not land in the default partitions. A row's stored_at is when it
    # was received, as for every row retention has not moved forward. Stable hosts' snapshots go back 2.2 windows, and
    # audit entries back to the oldest seeded one.
    def partitions_back(window)
      now = Time.current
      history = Partitions::TABLES.keys - [ "inventory_snapshots", Partitions::AUDIT ]
      Partitions.ensure!(from: now - (window * 1.2).seconds - 1.day, tables: history)
      Partitions.ensure!(from: now - (window * 2.2).seconds - 1.day, tables: [ "inventory_snapshots" ])
      Partitions.ensure!(from: now - [ @o[:audit_entries] * 20, @o[:tasks_per_host] * 7, 90 ].max.days - 1.day, tables: [ Partitions::AUDIT ])
    end

    # Finished tasks (queued, claimed, running, then succeeded, as the database requires), their audit trail, and the
    # entries enrollment and reports leave.
    def tasks_and_audit
      operator = Operator.find_or_create_by!(google_uid: "benchmark") { |o| o.email = "benchmark@example.com"; o.name = "Benchmark" }
      type = "refresh_reports"
      catalog = TaskCatalog.current
      batch_ids = run_sql(<<~SQL).values.flatten
        INSERT INTO task_batches (operator_id, task_type, parameters, selection_method, selected_host_ids, excluded_hosts, confirmed_host_count, catalog_version, catalog_digest, created_at)
        SELECT #{operator.id}, '#{type}', '{}', 'explicit', ARRAY[1]::bigint[], '[]', 25, #{catalog.version}, #{q(catalog.digest)}, now() - (b % 90) * interval '1 day'
        FROM generate_series(1, #{[ (@o[:task_hosts] * @o[:tasks_per_host] / 25.0).ceil, 1 ].max}) b RETURNING id
      SQL
      task_hosts = "SELECT id, row_number() OVER (ORDER BY id) AS n FROM hosts WHERE name LIKE 'bench-%' AND id NOT IN (#{template_ids}) ORDER BY id LIMIT #{@o[:task_hosts]}"
      run_sql(<<~SQL)
        INSERT INTO tasks (task_batch_id, host_id, task_type, parameters, state, timeout_seconds, expires_at, created_at, updated_at)
        SELECT (ARRAY[#{batch_ids.join(',')}]::bigint[])[1 + ((h.n * #{@o[:tasks_per_host]} + s) / 25) % #{batch_ids.size}], h.id, '#{type}', '{}', 'queued', 600,
               now() - (s * 7) * interval '1 day' + interval '24 hours', now() - (s * 7) * interval '1 day', now()
        FROM (#{task_hosts}) h CROSS JOIN generate_series(1, #{@o[:tasks_per_host]}) s
      SQL
      seeded = "task_batch_id = ANY (ARRAY[#{batch_ids.join(',')}]::bigint[])"
      run_sql("UPDATE tasks SET state = 'claimed', claimed_at = created_at, lease_expires_at = created_at + interval '5 minutes' WHERE #{seeded}")
      run_sql("UPDATE tasks SET state = 'running', started_at = created_at, lease_expires_at = created_at + interval '15 minutes' WHERE #{seeded}")
      run_sql(<<~SQL)
        UPDATE tasks SET state = 'succeeded', finished_at = created_at + interval '1 minute', exit_status = 0, output = 'reports sent',
               result_report_id = gen_random_uuid(), result_digest = md5(id::text) || md5(id::text), result_received_at = created_at + interval '1 minute'
        WHERE #{seeded}
      SQL
      run_sql(<<~SQL)
        INSERT INTO tasks (task_batch_id, host_id, task_type, parameters, state, timeout_seconds, expires_at, created_at, updated_at)
        SELECT #{batch_ids.first}, h.id, '#{type}', '{}', 'queued', 600, now() + interval '24 hours', now(), now()
        FROM (#{task_hosts.sub("LIMIT #{@o[:task_hosts]}", "LIMIT #{@o[:queued_tasks]}")}) h
      SQL
      run_sql(<<~SQL)
        INSERT INTO audit_entries (actor_type, actor_id, action, target_type, target_id, changeset, occurred_at)
        SELECT CASE WHEN a.action = 'task.created' THEN 'operator' ELSE 'host' END, CASE WHEN a.action = 'task.created' THEN #{operator.id} ELSE t.host_id END,
               a.action, 'Task', t.id, jsonb_build_object('state', jsonb_build_array(NULL, a.action)), t.created_at
        FROM tasks t CROSS JOIN (VALUES ('task.created'), ('task.claimed'), ('task.started'), ('task.succeeded')) a(action)
        WHERE t.#{seeded}
      SQL
      run_sql(<<~SQL)
        INSERT INTO audit_entries (actor_type, actor_id, action, target_type, target_id, changeset, occurred_at)
        SELECT 'system', NULL, (ARRAY['host.enrolled', 'host.first_inventory', 'host.updated', 'host.report_requested'])[1 + s % 4], 'Host', h.id,
               '{}'::jsonb, now() - (s * 20) * interval '1 day'
        FROM hosts h CROSS JOIN generate_series(1, #{@o[:audit_entries]}) s WHERE h.name LIKE 'bench-%'
      SQL
    end

    # Copies the rows of table of each host's template to every seeded host (subject to where), replacing host_id.
    def copy(table, host_column, select, columns:, where: "")
      # The template rows are materialised first: read from the table being filled, they would be scanned again for every
      # host, and each scan reads the pages written so far.
      run_sql(<<~SQL)
        WITH t AS MATERIALIZED (SELECT * FROM #{table} WHERE #{host_column} IN (#{template_ids}))
        INSERT INTO #{table} (#{host_column}, #{columns})
        SELECT h.id, #{select.split(', ').map { |c| c.include?('(') || c == 'NULL' ? c : "t.#{c}" }.join(', ')}
        FROM hosts h JOIN t ON t.#{host_column} = #{template_of('substr(h.name, 7)::int')}
        WHERE h.name LIKE 'bench-%' AND h.id NOT IN (#{template_ids}) #{where}
      SQL
    end

    def report_sizes
      rows = run_sql(<<~SQL).to_a
        SELECT c.relname AS table, c.reltuples::bigint AS rows, pg_total_relation_size(c.oid) AS total_bytes, pg_relation_size(c.oid) AS heap_bytes,
               pg_indexes_size(c.oid) AS index_bytes
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 25
      SQL
      log "table sizes (bytes per row = total / rows):"
      rows.each do |r|
        per_row = r["rows"].to_i.positive? ? r["total_bytes"].to_i / r["rows"].to_i : 0
        log format("  %-34s %12d rows %10s total %10s heap %10s indexes %7d B/row", r["table"], r["rows"], human(r["total_bytes"]), human(r["heap_bytes"]),
                   human(r["index_bytes"]), per_row)
      end
      log "database: #{human(run_sql('SELECT pg_database_size(current_database())').first.values.first)}"
    end

    def human(bytes) = ActiveSupport::NumberHelper.number_to_human_size(bytes.to_i)
    def q(value) = @conn.quote(value)
    def q_array(values) = "ARRAY[#{values.map { |v| q(v) }.join(',')}]::varchar[]"
  end
end
