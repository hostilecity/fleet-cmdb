require "tmpdir"

module FleetSimulator
  # Phase 2 data for the load check (P2-S12): configuration and package reports of a realistic size, and the
  # server-side data that makes the Phase 2 pages do real work: the starter CIS rules and advisories that affect the
  # simulated packages.
  #
  # Every simulated host runs the same PACKAGES packages, built from SOURCES source packages (a minimal Debian 13
  # server has about 400 to 900). The first VULNERABLE_SOURCES sources are affected by one simulated advisory each,
  # fixed in FIXED_VERSION. A host's package generation counts its upgrades: each one moves the next UPGRADE_STEP
  # vulnerable sources to the fixed version, so its findings resolve a few at a time as a real fleet's do.
  #
  # The advisories use ids in a range no real record uses (SIM-...), and their source packages (simsrc-...) exist
  # only on simulated hosts, so they can never match a real host.
  #
  # Ubuntu 26.04 LTS hosts (UB-SEED, ADR 0036): a share of the hosts can run Ubuntu instead. They report Ubuntu's
  # os-release and kernel (docs/api/examples' ubuntu-26.04 inventory), and their packages are the minimal 26.04 container
  # listing UB-SPIKE captured, container-only (from the UB-SPIKE container run: 128 packages with ubuntu revisions, no
  # systemd, openssh or apparmor), plus a kernel pair from the archive (the linux-signed image and its linux modules
  # companion), in the ubuntu-26.04 package example, followed by the same simulated packages with Ubuntu version strings
  # (UBUNTU_VERSIONS), so a Ubuntu host has the same 450 simulated findings as a Debian one, from its own ecosystem's
  # records (SIMU-...), and 30 more from PRO_SOURCES sources whose only fix is in Ubuntu Pro's ESM pocket (SIMU-PRO-...). The
  # simulated advisories name only simsrc-... sources, never a real package, for the reason above. A Pro host
  # (--pro-share) reports Pro attached with both esm-infra and esm-apps (ADR 0036 Amendment 1).
  module Phase2
    PACKAGES = 800
    SOURCES = 300
    VULNERABLE_SOURCES = 150
    UPGRADE_STEP = 5
    VULNERABLE_VERSION = "1.4-1".freeze
    FIXED_VERSION = "2.0-1".freeze
    ADVISORY_SOURCE = "fleet-simulator".freeze
    RULES_FILE = Rails.root.join("config/rules/debian-13.yml")
    UBUNTU = "Ubuntu:26.04:LTS".freeze
    UBUNTU_PRO = "Ubuntu:Pro:26.04:LTS".freeze
    # The simulated packages' versions on Ubuntu, as Ubuntu's security updates number them.
    UBUNTU_VERSIONS = { VULNERABLE_VERSION => "1.4-1ubuntu0.1", FIXED_VERSION => "2.0-1ubuntu0.1" }.freeze
    # Sources after the vulnerable ones whose only fix is in Ubuntu Pro's esm-apps pocket (UB-SPIKE: 697 such records;
    # named only under Ubuntu:Pro:26.04:LTS, as Canonical publishes nearly all of them, review of #461),
    # as for a universe package synced from Debian unchanged: installed at PRO_INSTALLED_VERSION, which no simulated
    # upgrade changes, with ESM's version convention for the fix.
    PRO_SOURCES = 10
    PRO_INSTALLED_VERSION = "1.4-1".freeze
    PRO_FIXED_VERSION = "1.4-1ubuntu0.1~esm1".freeze
    # CIS-aligned rules for Ubuntu 26.04 come with UB-CIS; until that file exists, a Ubuntu host has only
    # not_applicable results (the Debian rules), and prepare! says so.
    UBUNTU_RULES_FILE = Rails.root.join("config/rules/ubuntu-26.04.yml")
    # A Pro host's evidence (UB-AGENT-EVIDENCE's facts; ADR 0036 B4 and Amendment 1): attached, both ESM services.
    PRO_FACTS = { "pro.attached" => { "state" => "ok", "value" => true, "reason" => nil },
                  "pro.services" => { "state" => "ok", "value" => %w[esm-apps esm-infra], "reason" => nil } }.freeze
    NO_PRO_FACTS = { "pro.attached" => { "state" => "ok", "value" => false, "reason" => nil },
                     "pro.services" => { "state" => "ok", "value" => [], "reason" => nil } }.freeze
    DISTRIBUTIONS = %i[debian ubuntu ubuntu_pro].freeze

    # Which distribution host index (1, 2, ...) runs: of every 100 consecutive hosts, ubuntu_share run Ubuntu, spread
    # evenly (host i is Ubuntu when floor(i * share / 100) steps up at i), and of the Ubuntu hosts, pro_share percent
    # are Pro, spread the same way over the Ubuntu hosts in order. So every prefix of the hosts (the benchmark's
    # package hosts) has the shares too, and 50 makes the even hosts Ubuntu. distribution_sql is the same in SQL.
    def self.distribution(index, ubuntu_share:, pro_share: 0)
      return :debian unless step?(index, ubuntu_share)

      step?((index * ubuntu_share) / 100, pro_share) ? :ubuntu_pro : :ubuntu
    end

    def self.step?(index, share) = index.positive? && (index * share) / 100 > ((index - 1) * share) / 100

    # SQL for distribution(index_sql): 'debian', 'ubuntu' or 'ubuntu_pro'. The shares are integers from 0 to 100.
    def self.distribution_sql(index_sql, ubuntu_share:, pro_share: 0)
      u = Integer(ubuntu_share)
      p = Integer(pro_share)
      step = ->(i, share) { "((#{i}) > 0 AND ((#{i}) * #{share}) / 100 > (((#{i}) - 1) * #{share}) / 100)" }
      "CASE WHEN NOT #{step.(index_sql, u)} THEN 'debian' WHEN #{step.("((#{index_sql}) * #{u}) / 100", p)} THEN 'ubuntu_pro' ELSE 'ubuntu' END"
    end

    # The packages of a host at generation: [{ name, version, architecture, source }], as dpkg reports them. A Ubuntu
    # host (distribution :ubuntu or :ubuntu_pro) has the container-only 26.04 listing first, then the simulated packages.
    def self.packages(generation, distribution: :debian)
      upgraded = [ generation * UPGRADE_STEP, VULNERABLE_SOURCES ].min
      ubuntu = distribution != :debian
      simulated = Array.new(PACKAGES) do |i|
        source = i % SOURCES
        version = source < VULNERABLE_SOURCES && source >= upgraded ? VULNERABLE_VERSION : FIXED_VERSION
        version = pro_source?(source) ? PRO_INSTALLED_VERSION : UBUNTU_VERSIONS.fetch(version) if ubuntu
        { "name" => format("simpkg-%04d", i), "version" => version, "architecture" => "amd64", "source" => source_name(source) }
      end
      ubuntu ? ubuntu_listing + simulated : simulated
    end

    # UB-SPIKE's container-only 26.04 listing and the kernel pair, from the shared contract example (validated by the
    # contract specs). A server VM has several hundred packages more, until a VM listing replaces it.
    def self.ubuntu_listing = Payloads.example("packages.request", "ubuntu-26.04").fetch("packages")

    def self.pro_source?(source) = source >= VULNERABLE_SOURCES && source < VULNERABLE_SOURCES + PRO_SOURCES

    def self.source_name(index) = format("simsrc-%03d", index)

    # One OSV record per vulnerable source, in the shape osv.dev publishes for Debian. With ubuntu, the same for
    # Ubuntu:26.04:LTS in the shape Canonical publishes (a purl with the pocket), then the Pro-only fixes: a
    # Ubuntu:Pro:26.04:LTS entry fixed in esm-apps and no standard entry, the shape of 2,507 of the 2,512 live Pro entries
    # for 26.04 in UB-SPIKE's archive (review of #461), which open findings since ADR 0036 Amendment 3.
    def self.advisory_records(modified: "2026-11-01T00:00:00Z", ubuntu: false)
      debian = Array.new(VULNERABLE_SOURCES) do |i|
        record(format("SIM-%04d", i + 1), modified, i, [ entry("Debian:13", i, FIXED_VERSION) ])
      end
      return debian unless ubuntu

      fixed = UBUNTU_VERSIONS.fetch(FIXED_VERSION)
      debian + Array.new(VULNERABLE_SOURCES) { |i| record(format("SIMU-%04d", i + 1), modified, i, [ entry(UBUNTU, i, fixed, pocket: "resolute") ]) } +
        Array.new(PRO_SOURCES) do |n|
          i = VULNERABLE_SOURCES + n
          record(format("SIMU-PRO-%04d", n + 1), modified, i, [ entry(UBUNTU_PRO, i, PRO_FIXED_VERSION, pocket: "esm-apps/resolute") ])
        end
    end

    def self.record(id, modified, source, affected)
      { "id" => id, "modified" => modified, "summary" => "Simulated advisory for #{source_name(source)}",
        "database_specific" => { "severity" => %w[low medium high critical][source % 4] }, "affected" => affected }
    end

    def self.entry(ecosystem, source, fixed, pocket: nil)
      package = { "ecosystem" => ecosystem, "name" => source_name(source) }
      package["purl"] = "pkg:deb/ubuntu/#{source_name(source)}?arch=source&distro=#{pocket}" if pocket
      { "package" => package, "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" }, ({ "fixed" => fixed } if fixed) ].compact } ] }
    end

    # Imports the starter CIS rules (when the server has no rules yet) and the simulated advisories, as an operator
    # would from the command line. Both are audited, as the system. With ubuntu, also Ubuntu's advisories, and
    # Ubuntu's rule file once UB-CIS has added it. Returns what it did, for the log.
    def self.prepare!(ubuntu: false)
      rules = if CisRule.exists? then "kept the existing #{CisRule.count} CIS rules"
      else
        result = CisRules::Import.call(RULES_FILE.read, actor: Audit::SYSTEM, source: "rules_import") # as bin/rails rules:import
        "imported #{result.created.size} starter CIS rules"
      end
      rules += "; #{ubuntu_rules}" if ubuntu
      records = advisory_records(ubuntu:)
      import_records(records, source: ADVISORY_SOURCE)
      return "#{rules}; imported #{VULNERABLE_SOURCES} simulated advisories" unless ubuntu

      "#{rules}; imported #{records.size} simulated advisories (#{VULNERABLE_SOURCES} Debian 13, #{VULNERABLE_SOURCES} Ubuntu 26.04, " \
        "#{PRO_SOURCES} with a fix only in Ubuntu Pro)"
    end

    # Imports OSV records as files, one import per advisory feed (UB-OSV: a file with records of both feeds is refused),
    # Debian's first. Each record names one feed's ecosystems.
    def self.import_records(records, source:)
      groups = records.group_by { |record| Advisories::Feeds.feed_of(record["affected"].first.dig("package", "ecosystem")) }
      unknown = groups.keys - Advisories::Feeds::KEYS
      raise ArgumentError, "records #{groups.values_at(*unknown).flatten.map { |r| r['id'] }.first(3).join(', ')} name no advisory feed's ecosystem" unless unknown.empty?
      Advisories::Feeds::KEYS.each do |feed|
        next unless groups[feed]

        Dir.mktmpdir("fleet-simulator-osv-") do |dir|
          groups[feed].each { |record| File.write(File.join(dir, "#{record['id']}.json"), JSON.generate(record)) }
          Advisories::Import.new(origin: "file", source:, feed:).call(Advisories::Reader.new(dir))
        end
      end
    end

    # Ubuntu's starter rules once UB-CIS adds their file, unless rules for Ubuntu exist already.
    def self.ubuntu_rules
      return "no Ubuntu 26.04 rule file yet (UB-CIS): Ubuntu hosts have only not_applicable CIS results" unless UBUNTU_RULES_FILE.exist?
      return "kept the existing Ubuntu 26.04 rules" if CisRule.where("key LIKE 'ubuntu-2604-%'").exists?

      result = CisRules::Import.call(UBUNTU_RULES_FILE.read, actor: Audit::SYSTEM, source: "rules_import")
      raise "the Ubuntu 26.04 rule file did not import: #{result.errors.join('; ')}" unless result.ok?

      "imported #{result.created.size} Ubuntu 26.04 CIS rules"
    end

    # Evaluates CIS rules and matches advisories for the hosts now, so the pages have results however far the
    # server's own jobs have got. Both are idempotent, and the jobs the reports queued do the same work again.
    def self.evaluate!(host_ids)
      CisEvaluation.evaluate!(host_ids)
      VulnerabilityMatcher.match!(host_ids)
    end
  end
end
