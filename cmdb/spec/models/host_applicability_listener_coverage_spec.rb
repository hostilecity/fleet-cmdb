require "rails_helper"

# Why a host's findings can or cannot be escalated by N5 now (HostApplicability::ListenerSource.coverage), which the host
# tab's Needs attention section says (VT-HOST-TAB #260), read in one query from host_applicability as #268 writes it.
RSpec.describe HostApplicability::ListenerSource do
  let(:host) { enrolled_host.first }
  let(:now) { Time.utc(2026, 11, 22, 12) }
  let(:listener) { [ { "listener" => "openssh-server", "service" => "ssh.service", "class" => "network", "sockets" => [ "0.0.0.0:22/tcp" ], "packages" => [ "libc6" ] } ] }

  def row(**attributes) = HostApplicability.create!(host_id: host.id, **attributes)

  def coverage = described_class.coverage(host.id, now:)

  it "names each case: nothing reported, the scan off or failed, a kernel before 5.14, evidence expired, or known" do
    expect(coverage).to eq(:not_reported) # no row: an agent that predates #258
    applicability = row(reboot_required: true) # an inventory only: no in-use report yet
    expect(coverage).to eq(:not_reported)
    applicability.update!(in_use_reported: true, library_scan: "off")
    expect(coverage).to eq(:scan_off)
    applicability.update!(library_scan: "failed")
    expect(coverage).to eq(:scan_failed)
    applicability.update!(library_scan: "ran", loaded_by_listeners: nil, library_scan_received_at: now - 1.hour)
    expect(coverage).to eq(:kernel_too_old)
    applicability.update!(loaded_by_listeners: listener, library_scan_received_at: now - VulnerabilityTriage::LISTENER_FRESH)
    expect(coverage).to eq(:expired)
    applicability.update!(library_scan_received_at: now - 1.hour)
    expect(coverage).to eq(:known)
    applicability.update!(loaded_by_listeners: []) # known, and nothing listens
    expect(coverage).to eq(:known)
  end

  it "is one query whatever the host's findings" do
    row(in_use_reported: true, library_scan: "ran", loaded_by_listeners: listener, library_scan_received_at: now)
    expect(count_queries { coverage }).to eq(1)
  end

  it "is what the triage hook reports for the tab, and :unread with no source" do
    row(in_use_reported: true, library_scan: "off")
    expect(VulnerabilityTriage::HostFacts.listener_coverage(host.id, now:)).to eq(:scan_off)
    allow(VulnerabilityTriage::HostFacts).to receive(:listener_source).and_return(nil)
    expect(VulnerabilityTriage::HostFacts.listener_coverage(host.id, now:)).to eq(:unread)
  end

  describe "the evidence for the tab's \"Listening on the network\" filter (#280)" do
    let(:listener) do
      [ { "listener" => "openssh-server", "service" => "ssh.service", "class" => "network", "sockets" => [ "0.0.0.0:22/tcp" ], "packages" => [ "openssh-server", "libc6", "libssl3t64" ] },
        { "listener" => "nginx", "service" => "nginx.service", "class" => "network", "sockets" => [ "[::]:443/tcp" ], "packages" => [ "nginx", "libc6" ] },
        { "listener" => "postgresql-17", "service" => "postgresql@17-main.service", "class" => "loopback", "sockets" => [ "127.0.0.1:5432/tcp" ], "packages" => [ "postgresql-17", "libc6" ] } ]
    end

    def evidence = described_class.evidence(host.id, now:)

    it "names, with current evidence, every package a listener on the network loads, once, and none a loopback-only one alone loads" do
      row(in_use_reported: true, library_scan: "ran", loaded_by_listeners: listener, library_scan_received_at: now - 1.hour)
      expect(evidence).to have_attributes(coverage: :known, network_packages: %w[libc6 libssl3t64 nginx openssh-server], received_at: now - 1.hour)
      # The same packages N5's network check escalates.
      applicability = HostApplicability.find(host.id)
      expect(evidence.network_packages).to eq(%w[libc6 libssl3t64 nginx openssh-server postgresql-17].select { |p| applicability.in_use_by_listener?(p, now:, network: true) })
      expect(count_queries { evidence }).to eq(1)
    end

    it "names no package unless the evidence is current, whatever the row still holds" do
      expect(evidence).to have_attributes(coverage: :not_reported, network_packages: [], received_at: nil)
      applicability = row(in_use_reported: true, library_scan: "ran", loaded_by_listeners: listener, library_scan_received_at: now - VulnerabilityTriage::LISTENER_FRESH)
      expect(evidence).to have_attributes(coverage: :expired, network_packages: [], received_at: nil)
      applicability.update!(loaded_by_listeners: nil, library_scan_received_at: now)
      expect(evidence).to have_attributes(coverage: :kernel_too_old, network_packages: [])
      applicability.update!(loaded_by_listeners: [], library_scan_received_at: now)
      expect(evidence).to have_attributes(coverage: :known, network_packages: []) # known, and nothing listens
    end

    it "is :unread through the triage hook with no source, or one that cannot name the packages" do
      row(in_use_reported: true, library_scan: "ran", loaded_by_listeners: listener, library_scan_received_at: now)
      expect(VulnerabilityTriage::HostFacts.listener_evidence(host.id, now:).network_packages).to include("libssl3t64")
      unread = VulnerabilityTriage::HostFacts::Evidence.new(coverage: :unread, network_packages: [], received_at: nil)
      [ nil, Class.new { define_method(:coverage) { |*, **| :known } }.new ].each do |source|
        allow(VulnerabilityTriage::HostFacts).to receive(:listener_source).and_return(source)
        expect(VulnerabilityTriage::HostFacts.listener_evidence(host.id, now:)).to eq(unread)
      end
    end
  end
end
