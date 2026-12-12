require "rails_helper"

# The one SQL copy of how the evaluator reads a host's os (db/functions/cis_rule_counts_os_id and _os_version, used by
# the counts' triggers, the reconcile and CisPlatformCounts; review of #424), checked against CisRules::Evaluator itself
# over the shapes an inventory can hold: the os is known only with a string id that is not blank, and a version_id
# counts only as a string.
RSpec.describe "cis_rule_counts_os_id and cis_rule_counts_os_version" do
  cases = {
    "a usual os" => { "os" => { "id" => "debian", "version_id" => "13" } },
    "no version_id" => { "os" => { "id" => "ubuntu" } },
    "a numeric version_id" => { "os" => { "id" => "ubuntu", "version_id" => 26.04 } },
    "a numeric id" => { "os" => { "id" => 13, "version_id" => "13" } },
    "an id that is an object" => { "os" => { "id" => { "name" => "debian" } } },
    "a null id" => { "os" => { "id" => nil, "version_id" => "13" } },
    "an empty id" => { "os" => { "id" => "" } },
    "a white space id" => { "os" => { "id" => " \t\n" } },
    "a no-break space id" => { "os" => { "id" => " " } },
    "an id of every white space Ruby knows" => { "os" => { "id" => "\t\n\v\f\r \u0085         　" } },
    "a zero-width space id (not blank in Ruby)" => { "os" => { "id" => "​" } },
    "an id with a no-break space in it" => { "os" => { "id" => "debian x" } },
    "an id with spaces around it" => { "os" => { "id" => " debian " } },
    "os not an object" => { "os" => "debian" },
    "no os" => { "hostname" => "vm-01.example.lan" },
    "no inventory" => nil
  }

  def sql_os(stable)
    ApplicationRecord.connection.select_rows(
      ApplicationRecord.sanitize_sql_array([ "SELECT cis_rule_counts_os_id(?::jsonb), cis_rule_counts_os_version(?::jsonb)", stable&.to_json, stable&.to_json ])
    ).first
  end

  cases.each do |name, stable|
    it "reads #{name} as the evaluator does" do
      os = stable&.dig("os")
      id, version = sql_os(stable)
      expect(id.nil?).to eq(!CisRules::Evaluator.os_known?(os)), "known? #{os.inspect}"
      expect(id).to eq(os["id"]) if id
      expected_version = os.is_a?(Hash) && os["version_id"].is_a?(String) ? os["version_id"] : nil
      expect(version).to eq(expected_version)
      # A platform the SQL names matches applies_to exactly as the os itself does (so derived results agree).
      next unless id

      [ [ { "distribution" => id, "versions" => [ "13", "26.04" ] } ], [ { "distribution" => id } ] ].each do |applies_to|
        expect(CisRules::Evaluator.applies?(applies_to, { "id" => id, "version_id" => version })).to eq(CisRules::Evaluator.applies?(applies_to, os))
      end
    end
  end

  it "tests an id with CisRules::Evaluator::PRESENT_SQL itself, as #412's stale-row prune does, in the file and in db/schema.rb" do
    test = "~ '#{CisRules::Evaluator::PRESENT_SQL}'"
    expect(Rails.root.join("db/functions/cis_rule_counts_os_id_v01.sql").read).to include(test)
    expect(Rails.root.join("db/schema.rb").read[/create_function :cis_rule_counts_os_id.*?^  SQL$/m]).to include(test)
    expect(ApplicationRecord.connection.select_value("SELECT pg_get_functiondef('cis_rule_counts_os_id(jsonb)'::regprocedure)")).to include(test)
  end

  it "is what CisPlatformCounts reads, so the fallback, the oracle and the triggers share it" do
    expect(CisPlatformCounts::OS_ID).to eq("cis_rule_counts_os_id(host_inventories.stable)")
    expect(CisPlatformCounts::OS_VERSION).to eq("cis_rule_counts_os_version(host_inventories.stable)")
    expect(Rails.root.join("db/functions/cis_rule_counts_sync_v01.sql").read).to include("cis_rule_counts_os_id(i.stable)", "cis_rule_counts_os_version(i.stable)")
  end
end
