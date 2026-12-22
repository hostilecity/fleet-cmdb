require "rails_helper"

# Which matching profile a host's Ubuntu Pro evidence gives (UB-PRO #389, UB-S18; ADR 0036 Amendment 1): a Pro one only on
# evidence that is read, whole, current and the host's own; the standard one in every other case.
RSpec.describe ProEvidence do
  let(:now) { Time.utc(2026, 12, 21, 12) }

  def ok(value) = { "state" => "ok", "value" => value, "reason" => nil }
  def standard = "Ubuntu:26.04:LTS"

  def profile(attached: ok(true), services: ok(%w[esm-apps esm-infra]), expires: ok("not_present"), age: 1.hour, of: standard)
    facts = { "pro.attached" => attached, "pro.services" => services, "pro.contract_expires" => expires }.compact
    described_class.new(facts, received_at: age && now - age).profile(of, now:)
  end

  it "names the profile after the enabled ESM services" do
    expect(profile).to eq("#{standard}+pro")
    expect(profile(services: ok(%w[esm-infra livepatch]))).to eq("#{standard}+pro-infra")
    expect(profile(services: ok(%w[esm-apps]))).to eq("#{standard}+pro-apps")
    expect(profile(of: "Debian:13")).to eq("Debian:13")
  end

  it "keeps the standard profile when the evidence is missing, unreadable, or contradicts itself" do
    unreadable = { "state" => "unreadable", "value" => nil, "reason" => "no" }
    {
      "no facts" => { attached: nil, services: nil, expires: nil }, "attached not reported" => { attached: nil }, "services not reported" => { services: nil },
      "detached, services still listed" => { attached: ok(false) }, "attached unreadable, services listed" => { attached: unreadable },
      "attached not a boolean" => { attached: ok("true") }, "services unreadable (A5)" => { services: unreadable },
      "a value beside an unreadable state" => { services: unreadable.merge("value" => %w[esm-apps esm-infra]) }, "services not a list" => { services: ok("esm-apps") },
      "no ESM service (A4)" => { services: ok([]) }, "Livepatch only" => { services: ok(%w[livepatch]) }, "no time of receipt" => { age: nil }
    }.each { |name, facts| expect([ name, profile(**facts) ]).to eq([ name, standard ]) }
  end

  it "counts an expired contract as no ESM service, from the start of the day it names" do
    expect(profile(expires: ok("2026-12-20"))).to eq(standard)
    expect(profile(expires: ok("2026-12-21"))).to eq(standard)
    expect(profile(expires: ok("2026-12-22"))).to eq("#{standard}+pro")
  end

  it "lets the services decide with no date, or one that cannot be read (ADR 0036, Expired contracts)" do
    [ nil, ok("not_present"), ok(nil), ok("2026-13-45"), ok("soon"), { "state" => "unreadable", "value" => nil, "reason" => "no" } ].each do |expires|
      expect(profile(expires:)).to eq("#{standard}+pro"), expires.inspect
    end
  end

  it "does not use a report of #{described_class::FRESH.inspect} or more" do
    expect(profile(age: described_class::FRESH - 1.second)).to eq("#{standard}+pro")
    expect(profile(age: described_class::FRESH)).to eq(standard)
  end

  it "reads every fact, for exactly the distributions with a Pro profile" do
    expect(described_class::COLUMN[/IN \((.*?)\)/, 1].delete("'").split(", ")).to eq(Ecosystems.pro_distributions)
    expect(described_class::COLUMN.scan(/facts -> '([^']+)'/).flatten).to eq(described_class::FACTS)
  end

  describe "read with the host's context" do
    before do
      with_pro_facts
      allow(VulnerabilityMatchJob).to receive(:perform_later)
      allow(CisEvaluationJob).to receive(:perform_later)
    end

    let(:host) { enrolled_host.first.tap { |h| record_inventory(h, os: UbuntuProHelpers::UBUNTU_OS) } }

    def ecosystem = HostContext.load([ host.id ]).sole.ecosystem

    it "is the host's own current machine's: not a previous one's, nor one's handed over" do
      expect(ecosystem).to eq(standard) # no config report
      report_pro(host)
      expect(ecosystem).to eq("#{standard}+pro")
      Host.where(id: host.id).update_all(enrollment_state: "pending")
      expect(ecosystem).to eq(standard)
      Host.where(id: host.id).update_all(enrollment_state: "active")
      expect(ecosystem).to eq("#{standard}+pro")
      HostConfig.where(host_id: host.id).update_all(received_at: host.agent_credentials.maximum(:created_at) - 1.second)
      expect(ecosystem).to eq(standard)
    end

    it "is never read for a Debian host, whatever its facts say" do
      record_inventory(host)
      report_pro(host)
      expect(ecosystem).to eq("Debian:13")
      expect(described_class.of(host.id).attached?).to be(false)
      expect(described_class.of(0).attached?).to be(false)
    end

    it "costs loading many hosts no statement more" do
      hosts = Array.new(3) { enrolled_host.first.tap { |h| record_inventory(h, os: UbuntuProHelpers::UBUNTU_OS) && report_pro(h) } }
      one = count_queries { HostContext.load([ hosts.first.id ]) }
      expect(count_queries { HostContext.load(hosts.map(&:id)) }).to eq(one)
      expect(one).to eq(3) # the inventory with the evidence, the package set, the imports
    end
  end
end
