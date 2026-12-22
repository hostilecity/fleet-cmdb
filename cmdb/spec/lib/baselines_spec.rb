require "rails_helper"

# The op-works baseline files (FR-S.7, ADR 0036 section 9): the vendor repositories apt.vendor_packages is read against
# (UB-AGENT-EVIDENCE).
RSpec.describe Baselines do
  def load_with(name: "ubuntu-26.04", &edit)
    data = YAML.safe_load_file(Baselines::DIR.join("ubuntu-26.04.yml"))
    edit&.call(data, data.dig("apt", "vendor_repositories"))
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "#{name}.yml"), data.to_yaml)
      described_class.load(dir)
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

  it "is read again after a reset" do
    before = described_class.all
    described_class.reset!
    expect(described_class.all).to eq(before)
  end
end
