require "rails_helper"

# The release table, keyed by tracker (P2-S16, ADR 0022, DEC-36; UB-PROFILE): config/triage_releases.yml names each
# triage source's release for a host's os. Debian's tracker keeps its rows and readers; Ubuntu's names resolute.
RSpec.describe DebianTriage::Releases do
  def table_file(text)
    path = Pathname(Dir.mktmpdir("triage-releases-")).join("triage_releases.yml")
    @dirs = [ *@dirs, path.dirname ]
    path.write(text)
    path
  end

  after { @dirs&.each { |dir| FileUtils.rm_rf(dir) } }

  def refusal(text)
    file = table_file(text)
    expect { described_class.load(file) }.to raise_error(RuntimeError) { |error| return error.message.delete_prefix("#{file}: ") }
  end

  it "loads the shipped table: Debian's rows unchanged, and Ubuntu 26.04 LTS as resolute under its own tracker" do
    expect(DebianTriage.config.trackers).to eq(
      "debian" => { [ "debian", "12" ] => "bookworm", [ "debian", "13" ] => "trixie", [ "debian", "14" ] => "forky", [ "debian", nil ] => "sid" },
      "ubuntu" => { [ "ubuntu", "26.04" ] => "resolute" }
    )
    expect(described_class.load(Rails.root.join("config/triage_releases.yml"))).to eq(DebianTriage.config.trackers)
    expect(described_class.table).to equal(DebianTriage.config.trackers["debian"])
    expect(described_class.names).to eq(%w[bookworm forky sid trixie]) # Debian's tracker only
  end

  it "names a host's tracker and release for any tracker, while Debian's readers see Debian's releases only" do
    expect(described_class.tracker_release("id" => "ubuntu", "version_id" => "26.04")).to eq(%w[ubuntu resolute])
    expect(described_class.tracker_release("id" => "Debian", "version_id" => "13")).to eq(%w[debian trixie])
    expect(described_class.tracker_release("id" => "debian", "version_id" => "")).to eq(%w[debian sid])
    expect(described_class.tracker_release("id" => "ubuntu", "version_id" => "26.10")).to be_nil
    expect(described_class.tracker_release("id" => "ubuntu", "version_id" => "24.04")).to be_nil
    expect(described_class.tracker_release("id" => "ubuntu", "version_id" => nil)).to be_nil
    expect(described_class.tracker_release(nil)).to be_nil
    # Debian's import and pages are unchanged: a Ubuntu host maps to no Debian release (UB-TRACKERS reads per tracker).
    expect(described_class.for_os("id" => "ubuntu", "version_id" => "26.04")).to be_nil
    expect(described_class.for_ecosystem("Ubuntu:26.04:LTS")).to be_nil
    expect(described_class.for_ecosystem("Debian:13")).to eq("trixie")
  end

  # UB-TRACKERS (review of #420): a profile maps to its tracker release through the fleet profile table, never by
  # splitting its key, so the Ubuntu and +pro keys map where for_ecosystem cannot.
  it "maps each profile to its own tracker and release" do
    expect(Ecosystems::PROFILES.keys.index_with { |profile| described_class.for_profile(profile) })
      .to eq("Debian:13" => %w[debian trixie], "Ubuntu:26.04:LTS" => %w[ubuntu resolute], "Ubuntu:26.04:LTS+pro" => %w[ubuntu resolute],
             "Ubuntu:26.04:LTS+pro-infra" => %w[ubuntu resolute], "Ubuntu:26.04:LTS+pro-apps" => %w[ubuntu resolute])
    expect([ nil, "", "Debian:14", "Ubuntu:Pro:26.04:LTS", "Ubuntu:26.04" ].map { |key| described_class.for_profile(key) }).to all(be_nil)
  end

  it "has words for exactly the trackers the table may name, and refuses words that do not" do
    expect(DebianTriage::Trackers.check!).to be(true)
    expect { DebianTriage::Trackers.check!(words: DebianTriage::Trackers::WORDS.except("ubuntu")) }.to raise_error(ArgumentError, /must name exactly debian, ubuntu/)
    expect { DebianTriage::Trackers.check!(trackers: %w[ubuntu]) }.to raise_error(ArgumentError)
    stub_const("DebianTriage::Trackers::SOURCED", %w[debian other])
    expect { DebianTriage::Trackers.check! }.to raise_error(ArgumentError, /SOURCED names an unknown tracker/)
    expect([ DebianTriage::Trackers.for_os_id("Ubuntu"), DebianTriage::Trackers.for_os_id("fedora"), DebianTriage::Trackers.for_os_id(nil) ]).to eq(%w[ubuntu debian debian])
    expect(DebianTriage::Trackers.words("nope")).to eq(DebianTriage::Trackers::WORDS["debian"])
  end

  it "keeps a Ubuntu host's release out of Debian's import" do
    host = enrolled_host.first
    record_inventory(host, os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" })
    debian = enrolled_host.first
    record_inventory(debian)
    expect(described_class.in_use).to eq(%w[trixie])
  end

  describe "refusing a malformed table, so the server does not start with one" do
    it "refuses a file that is not a map of trackers with Debian's among them" do
      expect(refusal("")).to eq("must map each tracker (debian, ubuntu) to a list of { id, version_id, release }")
      expect(refusal("- { id: debian, version_id: \"13\", release: trixie }\n")).to start_with("must map each tracker")
      expect(refusal("ubuntu:\n  - { id: ubuntu, version_id: \"26.04\", release: resolute }\n")).to start_with("must map each tracker")
    end

    it "refuses a tracker this server does not read, and an empty or non-list tracker" do
      base = "debian:\n  - { id: debian, version_id: \"13\", release: trixie }\n"
      expect(refusal("#{base}ubunut:\n  - { id: ubuntu, version_id: \"26.04\", release: resolute }\n")).to eq('"ubunut" is not a tracker this server reads (debian, ubuntu)')
      expect(refusal("#{base}ubuntu: []\n")).to eq("ubuntu must be a list of { id, version_id, release }")
      expect(refusal("#{base}ubuntu: resolute\n")).to eq("ubuntu must be a list of { id, version_id, release }")
    end

    it "refuses a malformed row" do
      base = "debian:\n  - { id: debian, version_id: \"13\", release: trixie }\nubuntu:\n  - "
      [ '{ id: ubuntu, version_id: 26.04, release: resolute }', # a number, not the string "26.04"
        '{ id: Ubuntu, version_id: "26.04", release: resolute }',
        '{ id: ubuntu, version_id: "26.04", release: Resolute }',
        '{ id: ubuntu, version_id: "26.04" }',
        '{ id: ubuntu, version_id: "26.04", release: resolute, pro: true }',
        "resolute" ].each do |row|
        expect(refusal("#{base}#{row}\n")).to end_with("must have an id, a version_id (a string, or null), and a release name")
      end
    end

    it "refuses an os listed twice, under one tracker or two" do
      twice = "debian:\n  - { id: debian, version_id: \"13\", release: trixie }\n  - { id: debian, version_id: \"13\", release: forky }\n"
      expect(refusal(twice)).to eq('debian "13" is listed twice (debian and debian)')
      both = "debian:\n  - { id: ubuntu, version_id: \"26.04\", release: resolute }\nubuntu:\n  - { id: ubuntu, version_id: \"26.04\", release: resolute }\n"
      expect(refusal(both)).to eq('ubuntu "26.04" is listed twice (debian and ubuntu)')
    end

    it "is what the initializer loads" do
      expect(Rails.root.join("config/initializers/debian_triage.rb").read)
        .to include('triage.trackers ||= DebianTriage::Releases.load(Rails.root.join("config/triage_releases.yml"))', "triage.releases ||= triage.trackers.fetch(DebianTriage::TRACKER)",
                    "DebianTriage::Trackers.check!") # UB-TRACKERS: every tracker the file may name has its words
    end
  end
end
