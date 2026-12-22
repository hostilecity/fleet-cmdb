require "rails_helper"

# The simulator's Phase 2 load (P2-S12): configuration and package reports through the real agent API, the starter
# CIS rules and simulated advisories they are evaluated against, and the Phase 2 pages the probe times.
RSpec.describe "fleet simulator, Phase 2 (P2-S12)" do
  let(:transport) { FleetSimulatorHelpers::RackTransport.new }
  let(:clock) { FleetSimulatorHelpers::FakeClock.new }
  let(:payloads) { FleetSimulator::Payloads.new(agent_version: "0.1.0") }
  let(:state_file) { Rails.root.join("tmp/fleet_simulator/spec-#{SecureRandom.hex(4)}.json") }
  let(:stats) { FleetSimulator::Stats.new }

  after { FileUtils.rm_f(state_file) }

  def enrolled(count, **counts)
    FleetSimulator::Enroller.new(transport:, payloads:, via: "token", clock:, out: StringIO.new, state_file:)
                            .enroll_all(FleetSimulator::SimHost.build_all(count, counts:, now: clock.now))
  end

  def runner(hosts, *argv, transport: self.transport, probe: nil)
    FleetSimulator::Runner.new(hosts:, transport:, payloads:, stats:, options: simulator_options("--phase2", *argv), clock:, probe:)
  end

  describe FleetSimulator::Phase2 do
    it "gives every host the same packages, and upgrades the next vulnerable sources at each generation" do
      first = described_class.packages(0)
      expect(first.size).to eq(800)
      expect(first.map { |p| p["source"] }.uniq.size).to eq(300)
      vulnerable = ->(list) { list.select { |p| p["version"] == "1.4-1" }.map { |p| p["source"] }.uniq.size }
      expect([ vulnerable.(first), vulnerable.(described_class.packages(2)), vulnerable.(described_class.packages(30)), vulnerable.(described_class.packages(40)) ])
        .to eq([ 150, 140, 0, 0 ])
      expect(described_class.advisory_records.map { |r| r.dig("affected", 0, "package", "name") }).to eq((0...150).map { |i| format("simsrc-%03d", i) })
    end

    it "imports the starter CIS rules once, and the simulated advisories, audited as the system" do
      expect(described_class.prepare!).to match(/\Aimported \d+ starter CIS rules; imported 150 simulated advisories\z/)
      expect(CisRule.count).to be_positive
      expect(Advisory.where("advisory_id LIKE 'SIM-%'").count).to eq(150)
      expect(described_class.prepare!).to eq("kept the existing #{CisRule.count} CIS rules; imported 150 simulated advisories")
      expect(AuditEntry.where(actor_type: "system").where("action LIKE 'advisory.%'").count).to eq(2)
    end
  end

  describe "a Ubuntu share (UB-SEED)" do
    let(:phase2) { FleetSimulator::Phase2 }

    it "spreads the Ubuntu and Pro hosts evenly over the indexes, the same in Ruby and in SQL" do
      [ [ 50, 0 ], [ 50, 20 ], [ 33, 50 ], [ 100, 100 ], [ 0, 0 ], [ 7, 3 ] ].each do |ubuntu_share, pro_share|
        ruby = (0..300).map { |i| phase2.distribution(i, ubuntu_share:, pro_share:).to_s }
        sql = ApplicationRecord.connection.select_values("SELECT #{phase2.distribution_sql('i', ubuntu_share:, pro_share:)} FROM generate_series(0, 300) i ORDER BY i")
        expect(sql).to eq(ruby)
      end
      tally = (1..1000).map { |i| phase2.distribution(i, ubuntu_share: 50, pro_share: 20) }.tally
      expect(tally).to eq(debian: 500, ubuntu: 400, ubuntu_pro: 100)
      expect((1..6).map { |i| phase2.distribution(i, ubuntu_share: 50) }).to eq(%i[debian ubuntu debian ubuntu debian ubuntu])
    end

    it "gives a Ubuntu host the container-only 26.04 listing, the signed kernel and the simulated packages with Ubuntu versions" do
      packages = phase2.packages(2, distribution: :ubuntu)
      expect(packages.size).to eq(930)
      expect(packages.find { |p| p["name"] == "linux-image-7.0.0-44-generic" }).to include("source" => "linux-signed", "version" => "7.0.0-44.44")
      expect(packages.find { |p| p["name"] == "linux-modules-7.0.0-44-generic" }).to include("source" => "linux", "version" => "7.0.0-44.44")
      simulated = packages.select { |p| p["name"].start_with?("simpkg-") }
      expect(simulated.map { |p| p["version"] }.tally).to eq("1.4-1ubuntu0.1" => 420, "2.0-1ubuntu0.1" => 350, "1.4-1" => 30)
      expect(phase2.packages(2, distribution: :ubuntu_pro)).to eq(packages)
    end

    it "imports Ubuntu advisories with Pro-only fixes, and says the Ubuntu rule file is missing until UB-CIS adds it" do
      records = phase2.advisory_records(ubuntu: true)
      expect(records.size).to eq(310)
      pro = records.find { |r| r["id"] == "SIMU-PRO-0001" }
      expect(pro["affected"].map { |a| [ a.dig("package", "ecosystem"), a.dig("ranges", 0, "events").last ] })
        .to eq([ [ "Ubuntu:Pro:26.04:LTS", { "fixed" => "1.4-1ubuntu0.1~esm1" } ] ]) # named only under Pro, as Canonical does (review of #461)
      stub_const("FleetSimulator::Phase2::UBUNTU_RULES_FILE", Rails.root.join("tmp/no-such-rules.yml"))
      expect(phase2.prepare!(ubuntu: true)).to match(/no Ubuntu 26.04 rule file yet \(UB-CIS\).*imported 310 simulated advisories \(150 Debian 13, 150 Ubuntu 26.04, 10 with a fix only in Ubuntu Pro\)\z/)
      expect(AdvisoryPackage.where(ecosystem: "Ubuntu:Pro:26.04:LTS").count).to eq(10)
    end

    it "imports Ubuntu's rule file once it exists, and only once" do
      file = Rails.root.join("tmp/ub-seed-ubuntu-rules-#{SecureRandom.hex(4)}.yml")
      file.write(<<~YAML)
        format_version: 1
        rules:
          - key: ubuntu-2604-ssh-root-login-off
            reference: "CIS Ubuntu Linux 26.04 LTS v1.0.0 5.1.21"
            title: "SSH does not accept logins as root"
            severity: high
            applies_to: [{ distribution: ubuntu, versions: ["26.04"] }]
            fact: "sshd.permitrootlogin"
            condition: { eq: "no" }
            remediation: "Set PermitRootLogin no."
      YAML
      broken = Rails.root.join("tmp/ub-seed-broken-rules-#{SecureRandom.hex(4)}.yml")
      broken.write("format_version: 1\nrules: [{ key: 1 }]\n")
      stub_const("FleetSimulator::Phase2::UBUNTU_RULES_FILE", broken)
      expect { phase2.ubuntu_rules }.to raise_error(RuntimeError, /did not import/)
      stub_const("FleetSimulator::Phase2::UBUNTU_RULES_FILE", file)
      expect(phase2.ubuntu_rules).to eq("imported 1 Ubuntu 26.04 CIS rules")
      expect(phase2.ubuntu_rules).to eq("kept the existing Ubuntu 26.04 rules")
    ensure
      FileUtils.rm_f([ file, broken ].compact)
    end

    it "builds Ubuntu and Pro hosts that report Ubuntu's os-release, kernel, packages and Pro evidence" do
      hosts = FleetSimulator::SimHost.build_all(4, ubuntu_share: 50, pro_share: 50, counts: { hostile: 1 })
      expect(hosts.map(&:distribution)).to eq(%i[debian ubuntu debian ubuntu_pro])
      now = Time.current
      inventory = payloads.inventory(hosts[1], now:)
      expect(inventory).to include("kernel_version" => "7.0.0-44-generic", "os" => include("id" => "ubuntu", "version_id" => "26.04"))
      expect(payloads.inventory(hosts[3], now:).dig("os", "pretty_name")).to eq(FleetSimulator::Payloads::HOSTILE)
      expect(payloads.inventory(hosts[0], now:).dig("os", "id")).to eq("debian")
      expect(payloads.config(hosts[1], now:).dig("facts", "pro.attached", "value")).to be(false)
      expect(payloads.config(hosts[3], now:).dig("facts", "pro.services", "value")).to eq(%w[esm-apps esm-infra])
      expect(payloads.config(hosts[0], now:)["facts"]).not_to have_key("pro.attached")
      expect(payloads.packages(hosts[1], now:)["packages"].size).to eq(930)
      # A stable change keeps the kernel its packages list (review of #422) and resizes the memory instead.
      before = payloads.inventory(hosts[1], now:, change_stable: false)
      changed = payloads.inventory(hosts[1], now:, change_stable: true)
      expect(changed["kernel_version"]).to eq(before["kernel_version"])
      expect(changed["memory_total_bytes"] - before["memory_total_bytes"]).to eq(1 << 30)
    end

    it "checks the shares" do
      expect(FleetSimulator::Options.parse(%w[--ubuntu-share 50 --pro-share 10])).to have_attributes(ubuntu_share: 50, pro_share: 10)
      expect { FleetSimulator::Options.parse(%w[--ubuntu-share 101]) }.to raise_error(OptionParser::InvalidArgument, /between 0 and 100/)
      expect { FleetSimulator::Options.parse(%w[--pro-share 10]) }.to raise_error(OptionParser::InvalidArgument, /--pro-share needs --ubuntu-share/)
    end
  end

  describe FleetSimulator::Runner do
    it "seeds changed configuration and package reports, then sends both at startup and every report interval" do
      FleetSimulator::Phase2.prepare!
      hosts = enrolled(2, churn: 1)
      run = runner(hosts, "--time-scale", "3600", "--report-seconds", "3600", "--heartbeat-seconds", "36000", "--inventory-seconds", "36000")
      run.seed_reports(2)
      expect(stats.of(:seed_reports).map(&:note).tally).to eq("config" => 4, "packages" => 4)
      expect(stats.status_counts(:seed_reports)).to eq(200 => 8)
      expect(hosts.map(&:package_generation)).to eq([ 2, 2 ])

      run.start(clock.now)
      clock.advance(10.1)
      3.times { run.step(clock.now) } # inventory, then the reports, then the heartbeat
      expect(stats.status_counts(:config)).to eq(200 => 2)
      expect(stats.status_counts(:packages)).to eq(200 => 2)
      expect(hosts.map(&:package_generation)).to eq([ 2, 3 ]) # the churning host changed again
      clock.advance(1.2)
      run.step(clock.now)
      expect(stats.of(:packages).size).to eq(4) # again after the report interval (one second here)

      FleetSimulator::Phase2.evaluate!(hosts.map(&:host_id))
      steady, churning = hosts.map(&:host_id)
      expect(ConfigSnapshot.where(host_id: steady).count).to eq(2) # the seeded changes; startup repeated the last one
      expect(PackageSnapshot.where(host_id: churning).count).to be > PackageSnapshot.where(host_id: steady).count
      expect(CisResult.where(host_id: steady).count).to be_positive
      open = VulnerabilityFinding.where(host_id: steady).where.not(state: "resolved").count
      expect(open).to eq(FleetSimulator::Phase2.packages(2).count { |p| p["version"] == "1.4-1" })
    end

    it "waits out a rate limit while seeding, as an agent would" do
      hosts = enrolled(1)
      limited = Class.new(SimpleDelegator) do
        def post_api(path, payload, **options)
          if path.start_with?("/api/v1/reports/") && !@limited
            @limited = true
            return FleetSimulator::Response.new(status: 429, body: '{"error":{"code":"rate_limited"}}', headers: { "retry-after" => "20" }, ms: 1)
          end
          __getobj__.post_api(path, payload, **options)
        end
      end
      before = clock.now
      runner(hosts, transport: limited.new(transport)).seed_reports(1)
      expect(clock.now - before).to eq(20)
      expect(stats.status_counts(:seed_reports)).to eq(200 => 2)
    end
  end

  describe FleetSimulator::FleetListProbe do
    it "times the Phase 2 pages and marks one without its expected content incomplete" do
      pages = [ FleetSimulator::FleetListProbe::Page.new(kind: :compliance, path: "/compliance", expect: "Compliance"),
                FleetSimulator::FleetListProbe::Page.new(kind: :vulnerabilities, path: "/compliance", expect: "SIM-not-there") ]
      FleetSimulator::FleetListProbe.new(transport:, stats:, cookie: FleetSimulator::OperatorCookie.header(HostSeparation.dashboard_host),
                                         host_names: [], interval: 10, clock:, pages:).tick(clock.now)
      expect([ stats.of(:compliance).sole.status, stats.of(:compliance).sole.note ]).to eq([ 200, "/compliance" ])
      expect([ stats.of(:vulnerabilities).sole.status, stats.of(:vulnerabilities).sole.note ]).to eq([ "incomplete", %(/compliance without "SIM-not-there") ])
    end
  end

  describe FleetSimulator::Options do
    it "adds Phase 2 to the load check, and checks its options" do
      expect(FleetSimulator::Options.parse(%w[--load-check])).to have_attributes(phase2: true, seed_reports: 13, report_interval: 5_400.0)
      expect(FleetSimulator::Options.parse(%w[--phase2 --report-seconds 60 --time-scale 2])).to have_attributes(phase2: true, report_interval: 30.0)
      expect { FleetSimulator::Options.parse(%w[--seed-reports 2]) }.to raise_error(OptionParser::InvalidArgument, /--seed-reports needs --phase2/)
      expect { FleetSimulator::Options.parse(%w[--phase2 --seed-reports -1]) }.to raise_error(OptionParser::InvalidArgument, /cannot be negative/)
      expect { FleetSimulator::Options.parse(%w[--report-seconds 0]) }.to raise_error(OptionParser::InvalidArgument, /--report-seconds must be positive/)
    end
  end

  describe FleetSimulator::CLI do
    let(:dir) { Rails.root.join("tmp/fleet_simulator/spec-#{SecureRandom.hex(4)}") }

    after { FileUtils.rm_rf(dir) }

    it "prepares the data, seeds and evaluates the hosts, and times the Phase 2 pages" do
      out = StringIO.new
      status = FleetSimulator::CLI.run(%W[--hosts 2 --duration 1m --phase2 --seed-reports 2 --probe-interval 20m --concurrency 1 --output #{dir}],
                                       out:, clock:, transport:, state_file: dir.join("credentials.json"))
      expect(status).to eq(0)
      expect(out.string).to include("Phase 2 data: imported", "Seeding 2 configuration and package reports per host",
                                    "Evaluating CIS rules and matching advisories for 2 hosts")
      summary = JSON.parse(dir.join("summary.json").read)
      expect(%w[compliance vulnerabilities package_diff].map { |kind| summary.dig("requests", kind, "statuses") }).to eq([ { "200" => 1 } ] * 3)
      expect(summary.dig("phase2", "open_findings")).to be_positive
    end

    it "runs a fleet half Ubuntu, each host matched against its own distribution's advisories" do
      out = StringIO.new
      status = FleetSimulator::CLI.run(%W[--hosts 4 --duration 1m --phase2 --seed-reports 1 --ubuntu-share 50 --pro-share 50 --probe-interval 20m --concurrency 1 --output #{dir}],
                                       out:, clock:, transport:, state_file: dir.join("credentials.json"))
      expect(status).to eq(0)
      expect(out.string).to include("2 of them Ubuntu 26.04 LTS (1 with Pro)", "150 Ubuntu 26.04")
      Host.where("name LIKE 'sim-%'").find_each do |host|
        ubuntu = HostInventory.find_by!(host_id: host.id).stable.dig("os", "id") == "ubuntu"
        expect(Ecosystems.primary(HostVulnerabilityEvaluation.find_by!(host_id: host.id).ecosystem)).to eq(ubuntu ? "Ubuntu:26.04:LTS" : "Debian:13")
        ids = VulnerabilityFinding.where(host_id: host.id).joins(:advisory).pluck("advisories.advisory_id")
        expect(ids).to be_present
        expect(ids).to all(ubuntu ? start_with("SIMU-") : start_with("SIM-0"))
      end
      expect(%w[1 2 3 4].map { |i| Host.find_by!(name: "sim-00#{i}").then { |h| HostInventory.find_by!(host_id: h.id).stable.dig("os", "id") } })
        .to eq(%w[debian ubuntu debian ubuntu])
    end

    it "times a Ubuntu host's vulnerabilities page by its own advisories" do
      out = StringIO.new
      status = FleetSimulator::CLI.run(%W[--hosts 1 --duration 1m --phase2 --seed-reports 1 --ubuntu-share 100 --probe-interval 20s --concurrency 1 --output #{dir}],
                                       out:, clock:, transport:, state_file: dir.join("credentials.json"))
      expect(status).to eq(0)
      summary = JSON.parse(dir.join("summary.json").read)
      expect(summary.dig("requests", "vulnerabilities", "statuses")).to eq("200" => summary.dig("requests", "vulnerabilities", "count"))
    end
  end

  # Review of #423: a record whose ecosystem no feed reads is refused, never dropped quietly.
  it "imports records one feed at a time, and refuses a record that names no feed's ecosystem" do
    record = { "id" => "SIM-X-1", "modified" => "2026-11-01T00:00:00Z", "affected" => [ { "package" => { "ecosystem" => "Alpine:v3.20", "name" => "simsrc-001" } } ] }
    expect { FleetSimulator::Phase2.import_records([ record ], source: "fleet-simulator") }.to raise_error(ArgumentError, "records SIM-X-1 name no advisory feed's ecosystem")
    expect(AdvisoryImport.count).to eq(0)
  end
end
