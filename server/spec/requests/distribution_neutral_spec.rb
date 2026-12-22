require "rails_helper"

# UB-NEUTRAL (FR-S.7, FR-1.5; ADR 0036 owner decision 3): the words table's UB-NEUTRAL rows, as the owner approved them
# on 2026-12-08 (docs/mockups/ubuntu/words.html, "Configuration tab, rules"; rule-form.html, app-config.html, choice
# O24), each with a Debian and a Ubuntu host. A Debian host keeps today's words where the table says "unchanged".
RSpec.describe "Distribution-neutral words (UB-NEUTRAL)", type: :request do
  def words(node) = node.xpath(".//text()").map(&:text).join(" ").squish

  describe "with an operator signed in", :signed_in do
    let!(:debian) { enrolled_host(name: "Media server", hostname: "media.example.lan").first }
    let!(:ubuntu) { enrolled_host(name: "Build box", hostname: "build.example.lan").first }
    let!(:off_profile) { enrolled_host(name: "Test bed", hostname: "test.example.lan").first }
    let!(:unreported) { enrolled_host(name: "New VM", hostname: "new.example.lan").first }

    before do
      record_inventory(debian)
      record_inventory(ubuntu, name: "ubuntu-26.04")
      record_inventory(off_profile, os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" })
    end

    describe "No rules defined (the Configuration tab's empty state)" do
      def empty_state(host)
        get "/hosts/#{host.id}/config"
        expect(response).to have_http_status(:ok)
        page.at_css("#results_section .empty")
      end

      it "keeps today's words on a Debian host" do
        expect(empty_state(debian).css("p").map { |line| line.text.squish }).to eq([ "No CIS-aligned rules are defined.", "Import the starter rules with " \
                                                 "bin/rails rules:import FILE=config/rules/debian-13.yml; every host is then checked against them with no agent contact." ])
      end

      it "names the Ubuntu starter file on a Ubuntu host" do
        state = empty_state(ubuntu)
        expect(state.css(".mono").map(&:text)).to eq([ "bin/rails rules:import FILE=config/rules/ubuntu-26.04.yml" ])
        expect(words(state)).not_to include("debian")
      end

      it "names both files on a host outside the fleet profile, or one that has not reported its os" do
        both = [ "bin/rails rules:import FILE=config/rules/debian-13.yml", "bin/rails rules:import FILE=config/rules/ubuntu-26.04.yml" ]
        [ off_profile, unreported ].each do |host|
          state = empty_state(host)
          expect(state.css(".mono").map(&:text)).to eq(both)
          expect(state.text.squish).to include("Import the starter rules with #{both.first} and #{both.last}; every host")
        end
      end

      it "sends the same number of statements whatever the host's distribution" do
        counts = [ debian, ubuntu, off_profile ].map { |host| count_queries { get "/hosts/#{host.id}/config" } }
        expect(counts.uniq.size).to eq(1)
      end

      it "names one starter file for each release in the fleet profile, and every one exists (review of #432)" do
        expect(CisRules::STARTER_FILES.keys).to match_array(Ecosystems.supported)
        CisRules::STARTER_FILES.each_value { |file| expect(Rails.root.join(file)).to be_file, "#{file} is named on the Configuration tab and in install-server.md, but is missing" }
      end
    end

    it "Rules search placeholder: names no distribution" do
      define_cis_rules(cis_rule_hash)
      get "/rules"
      expect(page.at_css("#q")["placeholder"]).to eq("ssh or 5.1")
    end

    describe "Rule form" do
      it "preselects no distribution and names the fleet profile's in the hint" do
        get "/rules/new"
        expect(page.at_css("#rule_platforms_0_distribution")["value"]).to eq("")
        expect(page.at_css("#rule_platforms_0_versions")["value"]).to eq("")
        expect(page.at_css("label[for='rule_platforms_0_distribution']").text).to eq("Distribution")
        expect(page.css("#rule_applies_to .row").size).to eq(1)
        hint = page.at_css("#rule_applies_to_hint")
        expect(hint.text).to eq("Choose at least one. The fleet profile's distributions are debian 13 and ubuntu 26.04. Releases are comma separated; " \
                                "leave them empty for every release. To add another distribution, fill in the empty row; an empty row is left out.")
        expect(hint.css(".mono").map(&:text)).to eq(%w[debian 13 ubuntu 26.04])
      end

      it "names no distribution in the reference placeholder; the example is in the hint" do
        get "/rules/new"
        expect(page.at_css("#rule_reference")["placeholder"]).to be_nil
        expect(page.at_css("#rule_reference_hint").text)
          .to eq("The benchmark, its version and a section number, such as CIS Ubuntu Linux 26.04 LTS v1.0.0 5.1.9. A section number only, never benchmark text.")
      end

      def no_platform_fields(**overrides)
        { "key" => "ssh-ignore-rhosts", "title" => "SSH ignores per-user trust files", "reference" => "CIS Ubuntu Linux 26.04 LTS v1.0.0 5.1.9", "severity" => "medium",
          "platforms" => { "0" => { "distribution" => "", "versions" => "" } }, "fact" => "sshd.permitrootlogin", "operator" => "eq", "expected" => "no",
          "remediation" => "Set it.", "enabled" => "1" }.merge(overrides)
      end

      # What a preview of exactly these fields would sign, so a refusal is the rule's, not a missing preview's.
      def signed(fields, rule: nil)
        form = RuleForm.new(attributes: fields, rule:)
        form.valid?
        { rule: fields, base_version_id: rule&.current_version_id, preview_signature: RulePreviewSignature.generate(form.rule_hash, base_version_id: rule&.current_version_id, operator:) }.compact
      end

      def tables = [ CisRule.count, CisRuleVersion.count, AuditEntry.count ]

      # The refused form as rule-form.html draws it ("Previewed with no distribution").
      def expect_refused_form(verb)
        expect(response).to have_http_status(:unprocessable_content)
        expect(page.at_css("#rule_problems strong").text).to eq("The rule was not #{verb}. 1 problem:")
        expect(page.css("#rule_problems li").map { |li| li.text.squish }).to eq([ "Applies to: choose a distribution. A rule with none applies to no host." ])
        expect(page.at_css("#rule_problems li a")["href"]).to eq("#rule_platforms_0_distribution")
        expect(page.at_css("#rule_applies_to_error").text).to eq("Choose a distribution. A rule with none applies to no host.")
        expect(page.at_css("#rule_applies_to")["class"]).to eq("invalid")
        expect(page.at_css("#rule_applies_to")["aria-describedby"]).to eq("rule_applies_to_error rule_applies_to_hint")
        input = page.at_css("#rule_platforms_0_distribution")
        expect(input["aria-invalid"]).to eq("true")
        expect(input["aria-describedby"]).to eq("rule_applies_to_error rule_applies_to_hint")
        expect(input.parent["class"]).to eq("field invalid")
        expect(page.at_css("#rule_platforms_0_versions")["aria-invalid"]).to be_nil
        expect(page.at_css("#rule_platforms_0_versions").parent["class"]).to eq("field")
      end

      it "refuses a rule with no distribution in the preview, and says why, as rule-form.html draws it" do
        before = tables
        post "/rules/preview", params: { rule: no_platform_fields }
        expect_refused_form("added")
        expect(page.at_css("#rule_applies_to_hint").text).to eq("The fleet profile's distributions are debian 13 and ubuntu 26.04.")
        expect(tables).to eq(before)
      end

      it "refuses it on save too, with a valid preview signature, and writes nothing" do
        before = tables
        post "/rules", params: signed(no_platform_fields)
        expect_refused_form("added")
        expect(tables).to eq(before)

        post "/rules", params: signed(no_platform_fields.except("platforms"))
        expect_refused_form("added")
        expect(tables).to eq(before)
      end

      it "refuses an edit that clears every distribution, keeping the edit form's hint as today's" do
        define_cis_rules(cis_rule_hash)
        rule = CisRule.find_by!(key: "ssh-root-login-off")
        get "/rules/#{rule.id}/edit"
        expect(page.at_css("#rule_applies_to_hint").text)
          .to eq("Releases are comma separated; leave them empty for every release. To add another distribution, fill in the empty row; an empty row is left out.")
        expect(page.at_css("#rule_reference_hint").text).to eq("A section number only, never benchmark text.")

        before = tables
        fields = RuleForm.for_rule(rule).to_params.merge("platforms" => { "0" => { "distribution" => "", "versions" => "" } })
        patch "/rules/#{rule.id}", params: signed(fields, rule:)
        expect_refused_form("saved")
        expect(page.at_css("#rule_applies_to_hint").text).to start_with("Releases are comma separated;")
        expect(tables).to eq(before)
        expect(rule.reload.current_version.version).to eq(1)
      end

      it "keeps the other Applies to problems' words, and the hint, with them" do
        post "/rules/preview", params: { rule: { "key" => "x", "platforms" => { "0" => { "distribution" => "Debian!", "versions" => "" } } } }
        expect(page.at_css("#rule_applies_to_error").text).not_to include("Choose a distribution")
        expect(page.at_css("#rule_applies_to_hint").text).to start_with("Choose at least one. ")
        expect(page.at_css("#rule_platforms_0_distribution")["aria-invalid"]).to be_nil
        expect(page.css("#rule_problems li a").map { |link| link["href"] }).to include("#rule_applies_to")
      end
    end
  end

  describe "Privacy page sources" do
    it "names every source the server is configured to download, from one list" do
      get privacy_path
      expect(page.at_css("article.privacy").text.squish)
        .to include("The server downloads public security information (from OSV, the Debian Security Tracker, Canonical's Ubuntu security data at " \
                    "security-metadata.canonical.com, GitHub for CISA's Known Exploited Vulnerabilities catalog, and Empirical Security for FIRST's EPSS scores) and agent updates (from GitHub). Nothing about you is sent to them.")
      expect(page.at_css("article.privacy .muted").text).to eq("Last updated 21 December 2026")
    end

    it "names the host it downloads Ubuntu's data, KEV and EPSS from, as configured" do
      allow(Rails.configuration.x.advisories).to receive(:ubuntu_feed_url).and_return("https://security-metadata.example.lan/osv/osv-all.tar.xz")
      allow(Rails.configuration.x.signals).to receive_messages(kev_url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                                                               epss_url: "https://mirror.example.lan/epss_scores-current.csv.gz")
      get privacy_path
      expect(page.at_css("article.privacy").text.squish)
        .to include("Canonical's Ubuntu security data at security-metadata.example.lan, CISA for CISA's Known Exploited Vulnerabilities catalog, and mirror.example.lan for FIRST's EPSS scores)")
    end

    it "leaves out a source whose download is turned off, and says only agent updates when every one is" do
      allow(Rails.configuration.x.debian_triage).to receive(:tracker_url).and_return(nil)
      allow(Rails.configuration.x.advisories).to receive(:ubuntu_feed_url).and_return(nil)
      allow(Rails.configuration.x.signals).to receive_messages(kev_url: nil, epss_url: "")
      get privacy_path
      expect(page.at_css("article.privacy").text.squish).to include("The server downloads public security information (from OSV) and agent updates (from GitHub).")

      allow(Rails.configuration.x.advisories).to receive(:feed_url).and_return(nil)
      get privacy_path
      expect(page.at_css("article.privacy").text.squish).to include("The server downloads agent updates (from GitHub). Nothing about you is sent to them.")
    end
  end
end
