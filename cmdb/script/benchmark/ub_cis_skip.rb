# UB-CIS-SKIP's benchmark (#406, #412): CIS evaluation and its readers on a fleet half Debian 13 and half Ubuntu 26.04,
# with both starter rule files. Development and benchmark databases only; run after `bin/benchmark seed`:
#
#   bin/rails runner script/benchmark/ub_cis_skip.rb prepare     # half the hosts Ubuntu 26.04, both rule files imported
#   bin/rails runner script/benchmark/ub_cis_skip.rb evaluate    # a first evaluation of every host, then a steady sample
#   bin/rails runner script/benchmark/ub_cis_skip.rb readers     # the rules list and a version page's counts, timed
#   bin/rails runner script/benchmark/ub_cis_skip.rb prune       # CisEvaluation::StaleRows over the old rows (after #406)
#   bin/rails runner script/benchmark/ub_cis_skip.rb reset       # every CIS result and change deleted
#
# prepare and reset write with triggers off, so on code with #415 they end with rules:rebuild_counts.
# Each command also runs on the code before #406 (prune excepted), so the same database measures both. Until UB-SEED
# (#401) gives `bin/benchmark seed` an Ubuntu share, `prepare` makes one by giving every host with an even id Ubuntu
# 26.04's os-release: the hosts are copies of one Debian template, so their facts stay Debian's, which only changes
# which rules pass, not how many rows or how long they take.
abort "refusing to run in production" if Rails.env.production?
$stdout.sync = true

module UbCisSkipBenchmark
  UBUNTU = { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }.freeze

  module_function

  def connection = ActiveRecord::Base.connection

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def timed
    started = clock
    yield
    clock - started
  end

  def median(values) = values.sort[values.size / 2]

  def megabytes(sql) = (connection.select_value(sql).to_i / 1e6).round(1)

  def results_mb = megabytes("SELECT pg_total_relation_size('cis_results')")

  def changes_mb = megabytes("SELECT coalesce(sum(pg_total_relation_size(i.inhrelid)), 0) FROM pg_inherits i WHERE i.inhparent = 'cis_result_changes'::regclass")

  # The seed's simulator rules go (with their results, under session_replication_role = replica so no trigger runs),
  # half the hosts become Ubuntu 26.04, and both starter files are imported.
  def prepare
    connection.execute("SET session_replication_role = replica")
    %w[cis_result_changes cis_results].each { |table| connection.execute("DELETE FROM #{table}") }
    connection.execute("UPDATE cis_rules SET current_version_id = NULL")
    %w[cis_rule_versions cis_rules].each { |table| connection.execute("DELETE FROM #{table}") }
    flipped = connection.exec_update("UPDATE host_inventories SET stable = jsonb_set(stable, '{os}', #{connection.quote(UBUNTU.to_json)}::jsonb) WHERE host_id % 2 = 0")
    connection.execute("SET session_replication_role = DEFAULT")
    %w[debian-13 ubuntu-26.04].each do |file|
      result = CisRules::Import.call(Rails.root.join("config/rules/#{file}.yml").read, actor: Audit::SYSTEM)
      abort result.errors.join("\n") unless result.ok?
    end
    puts "prepare: #{flipped} hosts made Ubuntu 26.04 of #{Host.in_fleet.count}; #{CisRule.count} rules"
    rebuild_counts
  end

  # The rows above were written with triggers off, so the per-rule fleet counts (#415) are counted again; on code
  # before #415 there are none (review of #424).
  def rebuild_counts
    return unless defined?(CisRuleCounts)

    result = CisRuleCounts.rebuild!
    puts "rebuild_counts: #{result.hosts} hosts counted again"
  end

  def chunk_cap
    rules = CisEvaluation.respond_to?(:rules_per_host, true) ? CisEvaluation.send(:rules_per_host, nil) : CisRule.count
    CisEvaluation.send(:chunk_cap, rules)
  end

  def evaluate
    ids = Host.in_fleet.order(:id).pluck(:id)
    changes = CisResultChange.count
    outcome = nil
    seconds = timed { outcome = CisEvaluation.evaluate!(ids) }
    connection.execute("VACUUM ANALYZE cis_results")
    rows = CisResult.count
    puts "evaluate: #{ids.size} hosts, #{CisRule.count} rules, chunk_cap #{chunk_cap}"
    puts "evaluate: first evaluation #{seconds.round(1)} s (#{(seconds / ids.size * 1000).round(2)} ms a host), #{outcome.results} results written"
    puts "evaluate: cis_results #{rows} rows, #{results_mb} MB; cis_result_changes +#{CisResultChange.count - changes} rows (#{changes_mb} MB in all)"
    sample = ids.select(&:even?).first(2500) + ids.select(&:odd?).first(2500)
    times = Array.new(3) { timed { CisEvaluation.evaluate!(sample) } }
    puts "evaluate: re-evaluation with nothing changed, #{sample.size} hosts, median of 3: #{median(times).round(1)} s (#{(median(times) / sample.size * 1000).round(2)} ms a host)"
  end

  # The rules list's counts (RuleList#all_rows) and a version page's "results use it" count, each the median of 5 after
  # one warm-up, with the query cache off (rails runner turns it on).
  def readers
    rule = CisRule.includes(:current_version).find_by!(key: "ubuntu-2604-ssh-root-login-off")
    version_count = lambda do
      used = CisResult.joins(:host).merge(Host.in_fleet).where(cis_rule_version_id: rule.current_version_id).count
      used + (defined?(CisPlatformCounts) ? CisPlatformCounts.derived_not_applicable(rule) : 0)
    end
    { "rules list" => -> { RuleList.new.all_rows }, "version page count" => version_count }.each do |name, read|
      ActiveRecord::Base.uncached do
        read.call
        times = Array.new(5) { timed { read.call } }
        puts "readers: #{name} median #{(median(times) * 1000).round} ms (min #{(times.min * 1000).round}, max #{(times.max * 1000).round})"
      end
    end
  end

  # How long each batch holds its hosts' locks: StaleRows' batch timed from outside.
  module BatchTimes
    def self.times = (@times ||= [])

    def delete_batch(ids)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      super.tap { BatchTimes.times << Process.clock_gettime(Process::CLOCK_MONOTONIC) - started }
    end
  end

  def prune
    rows = CisResult.count
    result = nil
    CisEvaluation::StaleRows.singleton_class.prepend(BatchTimes)
    seconds = timed { result = CisEvaluation::StaleRows.run! }
    held = BatchTimes.times.sort
    puts "prune: a batch held its hosts median #{(median(held) * 1000).round} ms, p99 #{(held[(held.size * 0.99).floor] * 1000).round} ms, max #{(held.last * 1000).round} ms"
    connection.execute("VACUUM ANALYZE cis_results")
    puts "prune: #{result.deleted} of #{rows} rows deleted in #{result.batches} batches of #{CisEvaluation::StaleRows::BATCH_HOSTS} hosts " \
         "(#{result.skipped} skipped), #{seconds.round(1)} s, #{(result.deleted / seconds).round} rows a second with the pauses"
  end

  def reset
    connection.execute("SET session_replication_role = replica")
    %w[cis_result_changes cis_results].each { |table| connection.execute("DELETE FROM #{table}") }
    connection.execute("SET session_replication_role = DEFAULT")
    connection.execute("VACUUM FULL cis_results")
    puts "reset: no CIS results or changes"
    rebuild_counts
  end
end

command = ARGV.first.to_s
abort "Usage: bin/rails runner script/benchmark/ub_cis_skip.rb prepare|evaluate|readers|prune|reset" unless %w[prepare evaluate readers prune reset].include?(command)
UbCisSkipBenchmark.public_send(command)
