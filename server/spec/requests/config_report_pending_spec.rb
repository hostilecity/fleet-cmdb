require "rails_helper"

# #529: wherever a host's CIS results are shown, the page says when they are from an earlier config report than its latest,
# by the operator API's test (config_report_pending), and nothing reads as the host's results now. Never otherwise.
RSpec.describe "A config report that is not evaluated yet", :signed_in, type: :request do
  include ActiveJob::TestHelper

  let(:line) { "Latest config report not evaluated yet" }
  let(:rules) { define_cis_rules(cis_rule_hash(key: "root-login"), cis_rule_hash(key: "root-login-2", condition: { "ne" => "maybe" })) }
  let(:host) { reporting_host }

  before { rules }

  def reporting_host(name: "vm-01")
    enrolled_host(name:).first.tap do |host|
      record_inventory(host)
      config(host, "no")
      CisEvaluation.evaluate!([ host.id ])
    end
  end

  def config(host, value) = record_config(host, { "sshd.permitrootlogin" => ok_fact(value) })
  def text(css) = page.at_css(css)&.text&.squish
  def pending_by_api(host) = HostComplianceRead.new(host).as_json.dig("cis", "caveats").pluck("code").include?("config_report_pending")

  # What each page says of the host: { place => whether it says that the report waits }.
  def notices(host)
    get config_host_path(host)
    tab = { config: page.at_css("#config_report_pending").present?, tile: text("#glance_cis").include?(line), sentence: text("#results_section").include?("when last evaluated") }
    get root_path
    fleet = { fleet_row: text("#row_host_#{host.id}").include?(line), panel: page.at_css("#compliance_summary #cis_pending").present? }
    get compliance_path
    fleet.merge!(row: text("#compliance_host_#{host.id}").include?(line), count: page.at_css("#cis_totals #cis_pending").present?)
    get rule_path(rules.first)
    tab.merge(fleet, rule: text("#result_host_#{host.id}").include?(line))
  end

  def expect_nowhere(host)
    expect(notices(host).select { |_, said| said }).to eq({})
    expect(pending_by_api(host)).to be(false)
  end

  it "is said on every page while the evaluation waits, and gone once it has run" do
    config(host, "yes")
    expect(notices(host).reject { |_, said| said }).to eq({})
    expect(pending_by_api(host)).to be(true)
    CisEvaluation.evaluate!([ host.id ])
    expect_nowhere(host)
  end

  it "is not said after a report that changed nothing, or an operating system change alone (owner decision 2026-12-06)" do
    config(host, "no")
    expect_nowhere(host)
    record_inventory(host, os: { "id" => "debian", "version_id" => "13", "pretty_name" => "Debian GNU/Linux trixie", "version_codename" => "x" })
    expect(HostJobRequest.where(host_id: host.id, kind: "cis")).to exist
    expect_nowhere(host)
  end

  it "is not said of a host with no report, a re-enrolled one, or one that no rule can apply to" do
    silent = enrolled_host(name: "vm-02").first
    record_inventory(silent)
    CisEvaluation.evaluate!([ silent.id ])
    config(host, "yes")
    Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
    foreign = enrolled_host(name: "vm-03").first
    record_inventory(foreign, os: { "id" => "fedora", "version_id" => "43", "pretty_name" => "Fedora 43" })
    config(foreign, "no")
    CisEvaluation.evaluate!([ foreign.id ])
    config(foreign, "yes")

    [ silent, host.reload, foreign ].each { |h| expect(pending_by_api(h)).to be(false) }
    [ silent, host, foreign ].each do |h|
      get config_host_path(h)
      expect(page.at_css("#config_report_pending")).to be_nil
      expect(text("#glance_cis")).not_to include(line)
    end
    [ root_path, compliance_path, rule_path(rules.first) ].each do |path|
      get path
      expect(page.text).not_to match(/not evaluated yet, so|#{line}/)
    end
  end

  it "words the results as past ones on the host's tab" do
    get config_host_path(host)
    expect(text("#results_section")).to include("This host passes 2 of 2 checks (100%). Not applicable")
    expect(text("#glance_cis")).to eq("CIS-aligned checks100% pass2 of 2 pass · 0 fail · 0 not readable")
    config(host, "yes")
    get config_host_path(host)
    expect(text("#config_report_pending")).to eq("The latest config report is not evaluated yet.Some or all results below are from an earlier report.")
    expect(text("#results_section")).to include("This host passed 2 of 2 checks (100%) when last evaluated. Not applicable")
    expect(text("#glance_cis")).to eq("CIS-aligned checks100% passed#{line} · 2 of 2 passed · 0 failed · 0 not readable")
    rows = page.css("#snapshot_list tbody tr").map { |row| row.css("td")[2].text.squish }
    expect(rows).to eq([ "Not evaluated yet", "No earlier results kept" ])
    config(host, "without-password") # a second one, before the first was evaluated
    get config_host_path(host)
    results = -> { page.css("#snapshot_list tbody tr").map { |row| row.css("td")[2].text.squish } }
    expect(results.call).to eq([ "Not evaluated yet", "Not evaluated yet", "No earlier results kept" ])
    CisEvaluation.evaluate!([ host.id ])
    get config_host_path(host)
    expect(results.call).to eq([ "Pass → Fail: root-login", "None recorded", "No earlier results kept" ])
    config(host, "no") # only what is newer than the last evaluated one waits
    get config_host_path(host)
    expect(results.call).to eq([ "Not evaluated yet", "Pass → Fail: root-login", "None recorded", "No earlier results kept" ])
  end

  it "never says that nothing is open or failing on it, and leaves it out of No open failures" do
    config(host, "yes")
    other = reporting_host(name: "vm-02")
    get compliance_path
    expect(text("#compliance_host_#{host.id}")).to include("passed 2 of 2 checks", "None open when last evaluated")
    expect(page.at_css("#compliance_host_#{host.id} .none-open")).to be_nil
    expect(text("#compliance_host_#{other.id}")).to include("passes 2 of 2 checks", "None open")
    get root_path
    expect(text("#row_host_#{host.id}")).to include("None failing when last evaluated")
    expect(page.at_css("#row_host_#{host.id} .none-open")).to be_nil

    get compliance_path(status: "clean")
    expect(page.css("#compliance_table tbody tr").pluck("id")).to eq([ "compliance_host_#{other.id}" ])
    expect(text("#compliance_pager")).to start_with("1 of")
  end

  it "keeps the last known failures of a waiting host, said to be past" do
    config(host, "yes")
    CisEvaluation.evaluate!([ host.id ])
    config(host, "no")
    get compliance_path
    expect(text("#compliance_host_#{host.id}")).to include("passed 1 of 2 checks", line)
    get root_path
    expect(text("#row_host_#{host.id}")).to include("1 failing when last evaluated, 1 high", line)
  end

  it "says on the rule's page only what is not of the latest report, when a rule change evaluated one rule on it" do
    config(host, "yes")
    CisEvaluation.evaluate!([ host.id ], rule_ids: [ rules.first.id ])
    get rule_path(rules.first)
    expect(text("#result_host_#{host.id}")).not_to include(line)
    get rule_path(rules.second)
    expect(text("#result_host_#{host.id}")).to include(line)
    CisResult.where(cis_rule_id: rules.second.id).update_all(config_snapshot_id: nil) # from before results named one
    get rule_path(rules.second)
    expect(text("#result_host_#{host.id}")).to include(line)
    get config_host_path(host)
    expect(page.at_css("#config_report_pending")).to be_present
    expect(pending_by_api(host)).to be(true)
  end

  describe "the fleet's count" do
    let(:hosts) { Array.new(3) { |i| reporting_host(name: "vm-1#{i}") } }

    def words
      [ compliance_path, root_path ].map { |path| get(path) && text("#cis_pending") }.uniq
    end

    it "is in the singular, the plural, and at least so many past the limit" do
      hosts
      expect(words).to eq([ nil ])
      config(hosts[0], "yes")
      expect(words).to eq([ "1 host's latest config report is not evaluated yet, so its earlier results are counted." ])
      config(hosts[1], "yes")
      expect(words).to eq([ "2 hosts' latest config reports are not evaluated yet, so their earlier results are counted." ])
    end

    it "looks at a bounded number of hosts" do
      stub_const("FleetCompliance::PENDING_SUMS", FleetCompliance::PENDING_SUMS.map { |sql| sql.gsub(/(LIMIT|OFFSET) 1000/, '\1 2') })
      hosts.first(2).each { |h| config(h, "yes") }
      expect(words).to eq([ "2 hosts' latest config reports are not evaluated yet, so their earlier results are counted." ])
      config(hosts[2], "yes")
      expect(words).to eq([ "At least 2 hosts' latest config reports are not evaluated yet, so their earlier results are counted." ])
      CisResult.update_all(config_snapshot_id: ConfigSnapshot.maximum(:id)) # requests that no config report is behind
      expect(words).to eq([ "Some hosts' latest config reports may not be evaluated yet, so their earlier results are counted." ])
    end

    it "costs no statement more, however many wait" do
      hosts
      count = ->(path) { count_queries { get path } }
      paths = [ compliance_path, root_path, config_host_path(hosts[0]), rule_path(rules.first) ]
      paths.each { |path| get path }
      before = paths.map(&count)
      hosts.each { |h| config(h, "yes") }
      expect(paths.map(&count)).to eq(before)
    end

    it "is refreshed on open pages when a report that changed no result is evaluated" do
      hosts
      record_config(hosts[0], { "sshd.permitrootlogin" => ok_fact("no"), "sshd.maxauthtries" => ok_fact(5) })
      expect(CisEvaluation.evaluate!([ hosts[0].id ]).changed_host_ids).to eq([ hosts[0].id ])
      expect(CisEvaluation.evaluate!([ hosts[0].id ]).changed_host_ids).to eq([])
    end
  end
end
