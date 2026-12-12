# UB-CIS-COUNTS' benchmark (#415): the rules list and a version page read from the kept per-rule fleet counts against
# the count from cis_results they replace, and what keeping the counts costs an evaluation. Development and benchmark
# databases only; run after `bin/benchmark seed` and `script/benchmark/ub_cis_skip.rb prepare`:
#
#   bin/rails runner script/benchmark/ub_cis_counts.rb fill       # every host's results, copied from two evaluated hosts
#   bin/rails runner script/benchmark/ub_cis_counts.rb readers    # the rules list and a version page, kept and scanned
#   bin/rails runner script/benchmark/ub_cis_counts.rb evaluate   # evaluation with the triggers on and off, and the fold
#   bin/rails runner script/benchmark/ub_cis_counts.rb os         # a host's os change (its results move key), on and off
#   bin/rails runner script/benchmark/ub_cis_counts.rb reconcile  # the daily reconcile, with no drift and with some
#
# fill evaluates the first Debian and the first Ubuntu host, copies their rows to every other host of the same
# platform with the triggers off (the hosts are copies of one template, so their results would be the same), then
# times rules:rebuild_counts, which is what the upgrade's backfill does. evaluate and os switch only this feature's
# triggers off and on (ALTER TABLE ... DISABLE TRIGGER) and rebuild the counts at the end.
abort "refusing to run in production" if Rails.env.production?
$stdout.sync = true

module UbCisCountsBenchmark
  RESULT_TRIGGERS = %w[cis_rule_counts_results_insert cis_rule_counts_results_update cis_rule_counts_results_delete].freeze
  OS_TRIGGERS = %w[cis_rule_counts_inventory_update].freeze
  SAMPLE = 2_000
  UBUNTU = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }.freeze
  ROUNDS = 4

  module_function

  def connection = ActiveRecord::Base.connection

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def timed
    started = clock
    yield
    clock - started
  end

  def median(values) = values.sort[values.size / 2]

  def ms(seconds) = (seconds * 1000).round(1)

  def deltas = connection.select_value("SELECT count(*) FROM cis_rule_count_deltas").to_i

  def sql(*statement) = ActiveRecord::Base.sanitize_sql_array(statement)

  def triggers(table, names, enabled)
    action = enabled ? "ENABLE" : "DISABLE"
    names.each { |name| connection.execute("ALTER TABLE #{connection.quote_table_name(table)} #{action} TRIGGER #{connection.quote_column_name(name)}") }
  end

  def fill
    ids = Host.in_fleet.order(:id).pluck(:id)
    templates = [ ids.find(&:odd?), ids.find(&:even?) ] # Debian and Ubuntu 26.04 (ub_cis_skip.rb prepare)
    CisEvaluation.evaluate!(templates)
    connection.execute("SET session_replication_role = replica")
    templates.each do |template|
      connection.execute(sql(<<~SQL.squish, template, template, template % 2))
        INSERT INTO cis_results (host_id, cis_rule_id, cis_rule_version_id, config_snapshot_id, result, observed, reason, evaluated_at, changed_at)
        SELECT h.id, r.cis_rule_id, r.cis_rule_version_id, NULL, r.result, r.observed, r.reason, r.evaluated_at, r.changed_at
          FROM hosts h CROSS JOIN cis_results r
         WHERE r.host_id = ? AND h.id <> ? AND h.id % 2 = ? AND h.enrollment_state <> 'retired'
      SQL
    end
    connection.execute("SET session_replication_role = DEFAULT")
    connection.execute("VACUUM ANALYZE cis_results")
    result = nil
    seconds = timed { result = CisRuleCounts.rebuild! }
    rows = connection.select_value("SELECT count(*) FROM cis_rule_fleet_counts")
    puts "fill: cis_results #{CisResult.count} rows; rebuild (the backfill) #{result.hosts} hosts in #{result.batches} batches, #{seconds.round(1)} s; " \
         "cis_rule_fleet_counts #{rows} rows, cis_rule_count_hosts #{connection.select_value('SELECT count(*) FROM cis_rule_count_hosts')} rows"
  end

  # Each reader the median of 5 after one warm-up, with the query cache off: kept (folded), kept with the deltas of a
  # SAMPLE-host first evaluation not folded yet, and the count from cis_results (the reader before #415).
  def readers
    rule = CisRule.includes(:current_version).find_by!(key: "ubuntu-2604-ssh-root-login-off")
    ids = CisRule.ids
    reads = { "rules list" => -> { RuleList.new.all_rows }, "version page count" => -> { CisPlatformCounts.using_version(rule, rule.current_version) },
              "counting statement alone" => -> { CisRuleCounts.read(ids) || CisPlatformCounts.scan(ids, versions: false) } }
    CisRuleCounts.fold!
    measure(reads, "kept, folded")
    with_unfolded_deltas { measure(reads, "kept, #{deltas} deltas not folded") }
    CisRuleCounts.singleton_class.prepend(Module.new { def read(*) = nil })
    measure(reads, "counted from cis_results (the fallback while the backfill runs)")
  end

  def measure(reads, label)
    reads.each do |name, read|
      ActiveRecord::Base.uncached do
        read.call
        times = Array.new(5) { timed { read.call } }
        puts "readers: #{name}, #{label}: median #{ms(median(times))} ms (min #{ms(times.min)}, max #{ms(times.max)})"
      end
    end
  end

  def sample = Host.in_fleet.where("id % 50 = 7 OR id % 50 = 8").order(:id).limit(SAMPLE).pluck(:id)

  # The sample's results deleted, then a first evaluation of the sample (every row inserted), left unfolded.
  def with_unfolded_deltas
    ids = sample
    CisResult.where(host_id: ids).delete_all
    CisRuleCounts.fold!
    CisEvaluation.evaluate!(ids)
    yield
    CisRuleCounts.fold!
  end

  # Time spent inside this feature's trigger functions since the last reset, from pg_stat_user_functions
  # (track_functions = pl, set for this session; the run is a superuser's on a benchmark database).
  def function_seconds
    connection.execute("SELECT pg_stat_force_next_flush()")
    connection.select_value("SELECT coalesce(sum(total_time), 0) FROM pg_stat_user_functions WHERE funcname IN ('cis_rule_counts_results', 'cis_rule_counts_host')").to_f / 1000
  end

  def reset_function_times
    connection.execute("SELECT pg_stat_reset_single_function_counters(p.oid) FROM pg_proc p WHERE p.proname IN ('cis_rule_counts_results', 'cis_rule_counts_host')")
  end

  # A first evaluation (every row inserted) and a re-evaluation with nothing changed, of SAMPLE hosts, with this
  # feature's triggers on and off in turn (the order alternating each round), ROUNDS times; the time inside the trigger
  # functions on each run with them on (wall times on a shared machine are too noisy for a few per cent); and the fold
  # of a first evaluation's deltas.
  def evaluate
    connection.execute("SET track_functions = 'pl'")
    ids = sample
    chunks = (ids.size.to_f / CisEvaluation.send(:chunk_cap, CisEvaluation.send(:rules_per_host, nil))).ceil
    times = Hash.new { |hash, key| hash[key] = [] }
    folds = []
    ROUNDS.times do |round|
      (round.even? ? [ true, false ] : [ false, true ]).each do |on|
        triggers(:cis_results, RESULT_TRIGGERS, on)
        CisResult.where(host_id: ids).delete_all
        CisRuleCounts.fold!
        connection.execute("VACUUM ANALYZE cis_results")
        before = deltas
        reset_function_times
        times[[ :first, on ]] << timed { CisEvaluation.evaluate!(ids) }
        times[[ :first_trigger, on ]] << function_seconds
        made = deltas - before
        reset_function_times
        times[[ :steady, on ]] << timed { CisEvaluation.evaluate!(ids) }
        times[[ :steady_trigger, on ]] << function_seconds
        next unless on

        seconds = timed { CisRuleCounts.fold! }
        folds << [ made, seconds ]
      end
    end
    triggers(:cis_results, RESULT_TRIGGERS, true)
    %i[first steady].each do |kind|
      on = median(times[[ kind, true ]])
      off = median(times[[ kind, false ]])
      inside = median(times[[ :"#{kind}_trigger", true ]])
      puts "evaluate: #{kind == :first ? 'first evaluation' : 're-evaluation, nothing changed'}, #{ids.size} hosts in #{chunks} chunks, median of #{ROUNDS}: " \
           "triggers on #{on.round(2)} s, off #{off.round(2)} s (#{ms(on / ids.size)} and #{ms(off / ids.size)} ms a host); " \
           "inside the triggers #{inside.round(3)} s (#{ms(inside / chunks)} ms a chunk, #{(inside / on * 100).round(1)}% of the run)"
    end
    made, seconds = folds.min_by(&:last)
    puts "evaluate: a first evaluation appended #{made} deltas (#{(made.to_f / chunks).round} a chunk); folding them took #{ms(seconds)} ms (#{ms(seconds / chunks)} ms a chunk)"
    rebuild
  end

  # 200 Debian hosts change os one at a time to Ubuntu 26.04 and back, each moving its results between keys.
  def os
    connection.execute("SET track_functions = 'pl'")
    ids = Host.in_fleet.where("id % 2 = 1").order(:id).limit(200).pluck(:id)
    debian = connection.select_value("SELECT stable -> 'os' FROM host_inventories WHERE host_id = #{ids.first}")
    set = ->(id, os) { connection.execute(sql("UPDATE host_inventories SET stable = jsonb_set(stable, '{os}', ?::jsonb) WHERE host_id = ?", os, id)) }
    times = Hash.new { |hash, key| hash[key] = [] }
    ROUNDS.times do
      [ true, false ].each do |on|
        triggers(:host_inventories, OS_TRIGGERS, on)
        reset_function_times
        times[on] << timed { ids.each { |id| set.(id, UBUNTU.to_json) } }
        times[:inside] << function_seconds if on
        ids.each { |id| set.(id, debian) }
      end
    end
    triggers(:host_inventories, OS_TRIGGERS, true)
    on = median(times[true]) / ids.size
    off = median(times[false]) / ids.size
    inside = median(times[:inside]) / ids.size
    puts "os: a host's os change, median of #{ROUNDS}: triggers on #{ms(on)} ms, off #{ms(off)} ms a host, #{ms(inside)} ms inside the trigger " \
         "(its #{CisResult.where(host_id: ids.first).count} results move key)"
    rebuild
  end

  # The daily reconcile (CisRuleCounts.reconcile!), each the median of 3: with nothing to heal, and with drift made by
  # hand in both directions on 100 keys' counts and 1,000 hosts' key rows (triggers off for those writes).
  def reconcile
    CisRuleCounts.fold!
    quiet = Array.new(3) { timed { CisRuleCounts.reconcile! } }
    puts "reconcile: nothing to heal, median of 3: #{median(quiet).round(1)} s (min #{quiet.min.round(1)}, max #{quiet.max.round(1)})"
    drifted = Array.new(3) do
      connection.execute("UPDATE cis_rule_fleet_counts SET hosts = hosts + (CASE WHEN random() < 0.5 THEN -1 ELSE 1 END) WHERE ctid IN (SELECT ctid FROM cis_rule_fleet_counts WHERE cis_rule_id IS NOT NULL LIMIT 100)")
      connection.execute("SET session_replication_role = replica")
      connection.execute("UPDATE cis_rule_count_hosts SET reported = NOT reported WHERE host_id IN (SELECT host_id FROM cis_rule_count_hosts ORDER BY host_id LIMIT 1000)")
      connection.execute("SET session_replication_role = DEFAULT")
      result = nil
      seconds = timed { result = CisRuleCounts.reconcile! }
      puts "reconcile: drift healed: #{result.synced} host keys synced, #{result.corrected.size} counts corrected in #{seconds.round(1)} s"
      seconds
    end
    puts "reconcile: with drift, median of 3: #{median(drifted).round(1)} s; differences afterwards: #{CisRuleCounts.differences.size}"
  end

  def rebuild
    seconds = timed { CisRuleCounts.rebuild! }
    puts "rebuild: #{seconds.round(1)} s; differences from cis_results: #{CisRuleCounts.differences.size}"
  end
end

command = ARGV.first.to_s
abort "Usage: bin/rails runner script/benchmark/ub_cis_counts.rb fill|readers|evaluate|os|reconcile" unless %w[fill readers evaluate os reconcile].include?(command)
UbCisCountsBenchmark.public_send(command)
