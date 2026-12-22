require "rails_helper"

# The configuration fact manifest (P2-S01, FR-2.1)
RSpec.describe ConfigManifest do
  let(:manifest) { described_class.current }

  def load_yaml(data, &edit)
    data = YAML.safe_load(data.to_yaml)
    edit&.call(data)
    path = Rails.root.join("tmp/config_manifest_spec.yml")
    File.write(path, data.to_yaml)
    described_class.load(path)
  ensure
    FileUtils.rm_f(path)
  end

  let(:base) { { "manifest_version" => 1, "facts" => [ { "key" => "sshd.loglevel", "type" => "string", "since" => 1, "description" => "Log level.", "example" => "INFO" } ] } }

  describe "the published manifest" do
    it "loads, and every fact has an example value that its own rules accept" do
      expect(manifest.facts.size).to be > 80
      bad = manifest.facts.reject { |fact| fact.value_errors(fact.example).empty? }.map(&:key)
      expect(bad).to eq([])
    end

    it "covers the areas FR-2.1 lists: SSH, password and login policy, firewall, automatic updates, sensitive files, services, and users" do
      prefixes = manifest.facts.map { |f| f.key[/\A[a-z_]+(?=[.:])/] }.uniq
      expect(prefixes).to include("sshd", "login_defs", "pwquality", "firewall", "auto_updates", "file", "service", "services", "users")
      expect(manifest.fact("file:/etc/shadow")).to have_attributes(type: "file_attributes")
      expect(manifest.fact("service:ssh.service")).to have_attributes(type: "service_state")
    end

    it "has a version equal to the highest since, so no version is bumped for nothing" do
      expect(manifest.version).to eq(manifest.facts.map(&:since).max)
    end

    it "validates against the published schema, and renders the same every time" do
      expect(ApiContract.errors("config-manifest.response", "v1", JSON.parse(manifest.to_json))).to eq([])
      expect(manifest.to_json).to eq(manifest.to_json)
      expect(manifest.etag).to match(/\A\h{64}\z/)
    end

    it "publishes the limits an agent must stay within" do
      expect(manifest.fact("sshd.maxauthtries").as_json).to include("type" => "integer", "minimum" => 0, "maximum" => 1000)
      expect(manifest.fact("sshd.ciphers").as_json).to include("max_items" => 64, "item_max_length" => 256, "ordered" => true)
      expect(manifest.fact("services.running").as_json).to include("ordered" => false)
      expect(manifest.fact("sshd.loglevel").as_json).to include("max_length" => 16)
      expect(manifest.fact("file:/etc/passwd").as_json.keys).to match_array(%w[key type since description])
    end

    it "publishes who a fact is for, and the baselines' vendor repositories with the vendor packages (UB-AGENT-EVIDENCE)" do
      expect(manifest.facts.group_by(&:applies_to).transform_values { |facts| facts.map(&:key) }.except(nil)).to eq(
        [ "debian", "ubuntu" ] => %w[apt.sources apt.vendor_packages],
        [ "ubuntu" ] => %w[kernel.metapackage livepatch.state needrestart.mode pro.attached pro.contract_expires pro.services snaps.count]
      )
      expect(manifest.fact("apt.vendor_packages").as_json["repositories"]).to eq(
        "debian" => [ { "host" => "download.docker.com", "path" => "linux/debian", "suite" => "trixie", "components" => [ "stable" ] },
                      { "host" => "apt.postgresql.org", "path" => "pub/repos/apt", "suite" => "trixie-pgdg", "components" => [ "main" ] } ],
        "ubuntu" => [ { "host" => "download.docker.com", "path" => "linux/ubuntu", "suite" => "resolute", "components" => [ "stable" ] },
                      { "host" => "apt.postgresql.org", "path" => "pub/repos/apt", "suite" => "resolute-pgdg", "components" => [ "main" ] } ]
      )
      expect(manifest.facts.count { |fact| fact.as_json.key?("repositories") }).to eq(1)
    end

    it "says whether a fact is for a host's distribution, and never rules one out that is not known" do
      snaps = manifest.fact("snaps.count")
      expect([ "ubuntu", "Ubuntu", nil, "debian" ].map { |id| snaps.for_distribution?(id) }).to eq([ true, true, true, false ])
      expect(manifest.fact("sshd.banner").for_distribution?("arch")).to be(true)
    end

    it "lists facts for a report made against an older version only up to that version" do
      expect(manifest.facts_for(manifest.version)).to eq(manifest.facts)
      expect(manifest.facts_for(0)).to eq([])
    end

    it "never names a command: no description or key asks for anything to be run" do
      expect(manifest.facts.map(&:key).grep(/\s|;|\||\$|`/)).to eq([])
    end
  end

  describe "released facts are never removed, retyped, or tightened (docs/operations/config-facts.md)" do
    frozen = YAML.safe_load_file(Rails.root.join("spec/fixtures/config_manifest/frozen_facts.yml")).fetch("facts")

    it "keeps every released fact with its type and since" do
      missing = frozen.reject { |old| manifest.fact(old["key"])&.then { |now| now.type == old["type"] && now.since == old["since"] } }.map { |old| old["key"] }
      expect(missing).to eq([])
    end

    it "adds no fact to a version that is already released (frozen_facts.yml, versions)" do
      versions = YAML.safe_load_file(Rails.root.join("spec/fixtures/config_manifest/frozen_facts.yml")).fetch("versions")
      expect(manifest.facts.map(&:since).tally).to eq(versions)
    end

    it "keeps every released limit or loosens it" do
      tighter = frozen.flat_map do |old|
        now = manifest.fact(old["key"])
        next [] unless now

        { "minimum" => :<=, "maximum" => :>=, "max_length" => :>=, "max_items" => :>=, "item_max_length" => :>= }.filter_map do |limit, direction|
          next unless old.key?(limit)

          "#{old['key']} #{limit}" unless now.constraints[limit].public_send(direction, old[limit])
        end
      end
      expect(tighter).to eq([])
    end

    it "keeps whether each released list is ordered, because that decides what counts as a change" do
      changed = frozen.select { |old| old.key?("ordered") }.reject { |old| manifest.fact(old["key"])&.constraints&.fetch("ordered") == old["ordered"] }
      expect(changed.map { |old| old["key"] }).to eq([])
    end

    it "lists every fact in the manifest, so a new fact is added to the fixture in the change that adds it" do
      expect(manifest.facts.map(&:key) - frozen.map { |f| f["key"] }).to eq([])
    end
  end

  describe "value rules" do
    def errors(key, value) = manifest.fact(key).value_errors(value)

    it "checks strings, integers, booleans, and lists against their limits" do
      expect(errors("sshd.loglevel", "x" * 16)).to eq([])
      expect(errors("sshd.loglevel", "x" * 17)).to eq([ "is longer than 16 characters" ])
      expect(errors("sshd.loglevel", 3)).to eq([ "must be a string" ])
      expect([ errors("sshd.maxauthtries", 0), errors("sshd.maxauthtries", 1000) ]).to eq([ [], [] ])
      expect(errors("sshd.maxauthtries", 1001)).to eq([ "must be from 0 to 1000" ])
      expect(errors("sshd.maxauthtries", "4")).to eq([ "must be an integer" ])
      expect(errors("sshd.maxauthtries", 4.0)).to eq([ "must be an integer" ])
      expect([ errors("sshd.x11forwarding", true), errors("sshd.x11forwarding", false) ]).to eq([ [], [] ])
      expect(errors("sshd.x11forwarding", "no")).to eq([ "must be true or false" ])
      expect(errors("sshd.ciphers", [ "a" ] * 64)).to eq([])
      expect(errors("sshd.ciphers", [ "a" ] * 65)).to eq([ "has more than 64 entries" ])
      expect(errors("sshd.ciphers", [ "a" * 257 ])).to eq([ "has an entry longer than 256 characters" ])
      expect(errors("sshd.ciphers", [ "a", 1 ])).to eq([ "must be a list of strings" ])
      expect(errors("sshd.ciphers", "a")).to eq([ "must be a list of strings" ])
    end

    it "sorts a list whose order has no meaning and leaves an ordered one alone" do
      expect(manifest.fact("services.running").normalize([ "ssh.service", "cron.service" ])).to eq([ "cron.service", "ssh.service" ])
      expect(manifest.fact("sshd.ciphers").normalize([ "b", "a" ])).to eq([ "b", "a" ])
      expect(manifest.fact("sshd.loglevel").normalize("b")).to eq("b")
      expect(manifest.fact("services.running").normalize("not a list")).to eq("not a list")
    end

    it "accepts a file's mode, owner, and group, or null for no such file" do
      key = "file:/etc/shadow"
      expect([ errors(key, nil), errors(key, { "mode" => "0640", "owner" => "root", "group" => "shadow" }), errors(key, { "mode" => "640", "owner" => "0", "group" => "42" }) ]).to eq([ [], [], [] ])
      expect(errors(key, { "mode" => "0o640", "owner" => "", "group" => 1 }))
        .to eq([ "mode must be an octal string such as \"0640\"", "owner must be a string of 1 to 64 characters", "group must be a string of 1 to 64 characters" ])
      expect(errors(key, { "mode" => "0640", "owner" => "o" * 65, "group" => "g" })).to eq([ "owner must be a string of 1 to 64 characters" ])
      expect(errors(key, "0640")).to eq([ "must be null (no such file) or an object with mode, owner, and group" ])
    end

    it "accepts a unit's active and enabled words, or null for no such unit" do
      key = "service:ssh.service"
      expect([ errors(key, nil), errors(key, { "active" => "active", "enabled" => "enabled-runtime" }) ]).to eq([ [], [] ])
      expect(errors(key, { "active" => "Active", "enabled" => nil })).to eq([ "active must be a lower-case word", "enabled must be a lower-case word" ])
      expect(errors(key, [])).to eq([ "must be null (no such unit) or an object with active and enabled" ])
    end
  end

  describe "loading" do
    it "accepts the smallest valid manifest, and expands files and services into facts" do
      loaded = load_yaml(base) do |d|
        d["files"] = [ { "path" => "/etc/passwd", "since" => 1, "description" => "Accounts." } ]
        d["services"] = [ { "unit" => "ssh.service", "since" => 1 } ]
      end
      expect(loaded.facts.map(&:key)).to eq([ "file:/etc/passwd", "service:ssh.service", "sshd.loglevel" ])
      expect(loaded.fact("file:/etc/passwd")).to have_attributes(type: "file_attributes", example: described_class::FILE_EXAMPLE)
      expect(loaded.fact("service:ssh.service").description).to include("ssh.service")
      expect(loaded.fact("sshd.loglevel").constraints).to eq("max_length" => 256)
    end

    it "reports every problem at once" do
      error = begin
        load_yaml(base) do |d|
          d["manifest_version"] = 3
          d["facts"] += [ { "key" => "Bad", "type" => "string", "since" => 1, "description" => "x", "example" => "x" },
                          { "key" => "a.e", "type" => "boolean", "since" => 1, "description" => "x", "example" => true, "applies_to" => [ "arch" ], "repositories" => "http://x" },
                          { "key" => "a.f", "type" => "boolean", "since" => 1, "description" => "x", "example" => true, "applies_to" => "debian" },
                          { "key" => "a.b", "type" => "regex", "since" => 1, "description" => "x" },
                          { "key" => "a.d", "type" => "string_list", "since" => 1, "description" => "x", "ordered" => "yes", "example" => [] },
                          { "key" => "a.c", "type" => "integer", "since" => 0, "description" => "", "minimum" => 1, "max_length" => 3, "example" => "x" },
                          { "key" => "sshd.loglevel", "type" => "string", "since" => 1, "description" => "again", "example" => "x" } ]
          d["files"] = [ { "path" => "etc/passwd", "since" => 1, "description" => "x" } ]
          d["services"] = [ { "unit" => "bad unit", "since" => 1 } ]
        end
      rescue described_class::Invalid => e
        e.message
      end
      expect(error).to include("Bad: key must look like", "a.b: unknown type \"regex\"", "a.c: since must be a positive integer", "a.c: description must be 1 to 512 characters",
                               "a.d: ordered must be true or false", "a.c: unknown or misplaced fields max_length", "a.c: its example must be an integer", "sshd.loglevel: listed 2 times",
                               "etc/passwd: path must be absolute", "a.e: applies_to must list distributions of the fleet profile", "a.e: repositories must be baseline", "a.f: applies_to must list", "bad unit: unit name is not valid", "manifest_version is 3 but no fact has since 3")
    end

    it "refuses a manifest that is not a mapping, has no version, or has a malformed list" do
      [ [], { "facts" => [] }, { "manifest_version" => 1, "facts" => "no" }, { "manifest_version" => 0, "facts" => [] } ].each do |data|
        expect { load_yaml(data) }.to raise_error(described_class::Invalid), data.inspect
      end
      expect { load_yaml(base) { |d| d["facts"] = [ "text" ] } }.to raise_error(described_class::Invalid, /facts must be a list of mappings/)
    end

    it "refuses an example that its own fact would reject" do
      expect { load_yaml(base) { |d| d["facts"][0]["example"] = "x" * 300 } }.to raise_error(described_class::Invalid, /its example is longer than 256/)
    end

    it "reports limits that are not whole numbers in range, or that contradict each other, with the other problems (review of #100)" do
      error = begin
        load_yaml(base) do |d|
          d["facts"] += [ { "key" => "a.fraction", "type" => "string", "since" => 1, "description" => "x", "max_length" => 16.5, "example" => "INFO" },
                          { "key" => "a.quoted", "type" => "string", "since" => 1, "description" => "x", "max_length" => "16", "example" => "INFO" },
                          { "key" => "a.zero", "type" => "string_list", "since" => 1, "description" => "x", "max_items" => 0, "item_max_length" => 70_000, "example" => [] },
                          { "key" => "a.flag", "type" => "integer", "since" => 1, "description" => "x", "minimum" => true, "example" => 1 },
                          { "key" => "a.crossed", "type" => "integer", "since" => 1, "description" => "x", "minimum" => 10, "maximum" => 5, "example" => 7 } ]
        end
      rescue described_class::Invalid => e
        e.message
      end
      expect(error).to include("a.fraction: max_length must be a whole number from 1 to 65536", "a.quoted: max_length must be a whole number from 1 to 65536",
                               "a.zero: max_items must be a whole number from 1 to 100000", "a.zero: item_max_length must be a whole number from 1 to 65536",
                               "a.flag: minimum must be a whole number", "a.crossed: minimum is above maximum")
      expect(error).not_to include("its example")
    end

    it "reports a fact whose since is missing or quoted instead of failing to compare versions (review of #100)" do
      [ nil, "1" ].each do |since|
        error = begin
          load_yaml(base) { |d| d["facts"] += [ { "key" => "a.b", "type" => "boolean", "since" => since, "description" => "x", "example" => true } ] }
        rescue described_class::Invalid => e
          e.message
        end
        expect(error).to include("a.b: since must be a positive integer"), since.inspect
      end
    end

    it "memoises the current manifest until reset" do
      first = described_class.current
      expect(described_class.current).to equal(first)
      described_class.reset!
      expect(described_class.current).not_to equal(first)
    end
  end
end
