require "rails_helper"

# The op-works baseline files (FR-S.7, ADR 0036 section 9): the vendor repositories apt.vendor_packages is read against
# (UB-AGENT-EVIDENCE).
RSpec.describe Baselines do
  def load_with(name: "ubuntu-26.04", env: {}, &edit)
    data = YAML.safe_load_file(Baselines::DIR.join("ubuntu-26.04.yml"))
    edit&.call(data, data.dig("apt", "vendor_repositories"))
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "#{name}.yml"), data.to_yaml)
      described_class.load(dir, env:)
    end
  end

  it "allows Docker and PGDG on both distributions and nothing else (owner decision 13)" do
    expect(described_class.all.to_h { |b| [ "#{b.distribution} #{b.version_id}", b.vendor_repositories.map { |r| [ r.name, r.host, r.path, r.suite, r.components ] } ] }).to eq(
      "debian 13" => [ [ "Docker", "download.docker.com", "linux/debian", "trixie", [ "stable" ] ], [ "PostgreSQL PGDG", "apt.postgresql.org", "pub/repos/apt", "trixie-pgdg", [ "main" ] ] ],
      "ubuntu 26.04" => [ [ "Docker", "download.docker.com", "linux/ubuntu", "resolute", [ "stable" ] ], [ "PostgreSQL PGDG", "apt.postgresql.org", "pub/repos/apt", "resolute-pgdg", [ "main" ] ] ]
    )
  end

  it "has a file for every release of the fleet profile" do
    expect(described_class.all.map { |b| [ b.distribution, b.version_id ] }).to match_array(Ecosystems::TABLE.keys)
  end

  it "refuses a malformed file, so the server does not start with one" do
    expect(load_with.size).to eq(1)
    {
      "is not named after" => ->(data, _) { data["version_id"] = "13" },
      "is not for a release in the fleet profile" => ->(data, _) { data["version_id"] = "24.04" },
      "apt.vendor_repositories must be a list" => ->(data, _) { data["apt"] = nil },
      "must have exactly" => ->(_, list) { list[0]["url"] = "x" },
      "must be plain words" => ->(_, list) { list[0]["components"] = [ "a/b" ] },
      "apt must list hosts, suites and components" => ->(data, _) { data["apt"]["suites"] = [ "a b" ] },
      "pro must list services" => ->(data, _) { data["pro"]["services"] = [] },
      "pro must list hosts, suites and components" => ->(data, _) { data["pro"] = "yes" },
      "snaps must be false" => ->(data, _) { data["snaps"] = true },
      "auto_updates must be true" => ->(data, _) { data["auto_updates"] = "on" },
      "needrestart_mode must be one of a, i, l" => ->(data, _) { data["needrestart_mode"] = "ubuntu_auto" },
      "has unknown items: snap" => ->(data, _) { data["snap"] = false },
      "path must be a plain relative path" => ->(_, list) { list[0]["path"] = "../etc" },
      "Docker: names debian, not ubuntu" => ->(_, list) { list[0]["path"] = "linux/debian" }
    }.each do |problem, edit|
      expect { load_with(&edit) }.to raise_error(described_class::Invalid, /#{Regexp.escape(problem)}/), problem
    end
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "x.yml"), "- a list\n")
      expect { described_class.load(dir) }.to raise_error(described_class::Invalid, /must be a mapping/)
    end
    Dir.mktmpdir { |dir| expect { described_class.load(dir) }.to raise_error(described_class::Invalid, /no baseline file/) }
  end

  it "holds Ubuntu to B2 to B7, and Debian to its package sources only (owner decision 10)" do
    debian, ubuntu = described_class.all.sort_by(&:distribution)
    expect(ubuntu).to have_attributes(hwe_kernel: false, livepatch: false, auto_updates: true, needrestart_mode: "l", snaps: false)
    expect(ubuntu.pro.services).to eq(%w[esm-infra esm-apps])
    expect(ubuntu.archive).to have_attributes(suites: %w[resolute resolute-updates resolute-security], components: %w[main restricted universe])
    expect(debian.to_h.slice(:pro, *described_class::ITEMS.map(&:to_sym)).values.uniq).to eq([ nil ])
    expect(debian.archive.suites).to eq(%w[trixie trixie-updates trixie-security trixie-backports])
  end

  it "allows each distribution's own archive by exact host name, with no setting" do
    expect(described_class.all.to_h { |b| [ b.distribution, b.archive.hosts ] }).to eq("debian" => %w[deb.debian.org security.debian.org], "ubuntu" => %w[archive.ubuntu.com security.ubuntu.com ports.ubuntu.com])
    ubuntu = described_class.all.find { |b| b.distribution == "ubuntu" }.archive
    expect(ubuntu.outside("archive.ubuntu.com", "resolute", %w[main])).to eq([])
    %w[us.archive.ubuntu.com archive.ubuntu.com.example.lan xarchive.ubuntu.com archive.ubuntu.com:8080 ubuntu.com].each { |host| expect(ubuntu.outside(host, "resolute", %w[main])).to be_nil, host }
  end

  it "adds the deployment's mirrors to the archive's hosts, and stops the server on one that names none" do
    stock = %w[archive.ubuntu.com security.ubuntu.com ports.ubuntu.com]
    hosts = ->(value) { load_with(env: { "FLEET_UBUNTU_APT_HOSTS" => value }).sole.archive.hosts }
    expect(hosts.("Mirror.example.lan:3142, security.example.lan")).to eq(stock + %w[mirror.example.lan:3142 security.example.lan])
    expect(hosts.("")).to eq(stock)
    [ "http://mirror.example.lan", "a b", "," ].each do |value|
      expect { hosts.(value) }.to raise_error(described_class::Invalid, /FLEET_UBUNTU_APT_HOSTS must be host names separated by commas/), value
    end
  end

  it "is read again after a reset" do
    before = described_class.all
    described_class.reset!
    expect(described_class.all).to eq(before)
  end
end
