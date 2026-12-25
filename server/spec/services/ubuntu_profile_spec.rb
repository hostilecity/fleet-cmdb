require "rails_helper"

# Ubuntu 26.04 LTS in the fleet profile tables and host context (UB-PROFILE #380, FR-S.7, FR-1.5, FR-2.4; ADR 0036
# sections 1 to 3, ADR 0001). A ubuntu 26.04 host gets the profile Ubuntu:26.04:LTS and the dpkg comparator; any other
# Ubuntu release is "not in the fleet profile", never zero findings; a Debian-only fleet reads as it did before.
RSpec.describe "Ubuntu 26.04 LTS in the fleet profile" do
  include ActiveJob::TestHelper

  let(:now) { Time.utc(2026, 12, 8, 12) }

  def without_jobs
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    yield
  end

  def ubuntu_host(version_id: "26.04", packages: [ [ "tar", "1.35+dfsg-4ubuntu0.1", "tar" ] ])
    without_jobs { debian_host(os: { "id" => "ubuntu", "version_id" => version_id, "pretty_name" => "Ubuntu #{version_id}" }, packages:) }
  end

  def match(*hosts) = VulnerabilityMatcher.match!(hosts.map(&:id), now:)

  def evaluation(host) = HostVulnerabilityEvaluation.find_by!(host:)

  # USN-8477-1's shape: tar for 26.04, fixed in an ubuntu0.N revision (spec/fixtures/ubuntu/osv has the real record).
  def usn(id: "USN-9001-1", ecosystem: "Ubuntu:26.04:LTS", package: "tar", fixed: "1.35+dfsg-4ubuntu0.4")
    osv_record(id:, ecosystem:, package:, fixed:)
  end

  describe "the host context" do
    it "gives a ubuntu 26.04 host the profile Ubuntu:26.04:LTS, not evaluated until Ubuntu advisory data is imported" do
      host = ubuntu_host
      without_jobs { import_advisories(osv_record(id: "DSA-1-1")) } # Debian's data covers no Ubuntu host
      match(host)
      expect(HostContext.load([ host.id ]).sole).to have_attributes(ecosystem: "Ubuntu:26.04:LTS", reason: "no_advisory_data")
      expect(evaluation(host)).to have_attributes(state: "not_evaluated", ecosystem: "Ubuntu:26.04:LTS", reason: "no_advisory_data",
                                                  detail: "No advisory data has been imported for Ubuntu:26.04:LTS.")
      expect(VulnerabilityFinding.where(host:)).to be_empty
    end

    it "gives ubuntu 26.10, ubuntu 24.04 and an os-release without VERSION_ID unmapped_distribution with the os name, even with Ubuntu data" do
      hosts = [ ubuntu_host(version_id: "26.10"), ubuntu_host(version_id: "24.04"), ubuntu_host(version_id: nil) ]
      without_jobs { import_advisories(usn, usn(id: "USN-9002-1", ecosystem: "Ubuntu:24.04:LTS"), usn(id: "USN-9003-1", ecosystem: "Ubuntu:26.10")) }
      expect(match(*hosts)).to have_attributes(evaluated: 0, not_evaluated: 3)
      expect(HostVulnerabilityEvaluation.where(host: hosts).order(:host_id).pluck(:state, :ecosystem, :reason, :detail)).to eq([
        [ "not_evaluated", nil, "unmapped_distribution", "ubuntu 26.10 is not in the fleet profile (DEC-01), so no advisory data applies to it." ],
        [ "not_evaluated", nil, "unmapped_distribution", "ubuntu 24.04 is not in the fleet profile (DEC-01), so no advisory data applies to it." ],
        [ "not_evaluated", nil, "unmapped_distribution", "ubuntu is not in the fleet profile (DEC-01), so no advisory data applies to it." ]
      ])
      expect(VulnerabilityFinding.where(host: hosts)).to be_empty # not evaluated, never "no findings"
      expect(Advisory.joins(:packages).distinct.pluck("advisory_packages.ecosystem")).to eq([ "Ubuntu:26.04:LTS" ]) # only the profile's are kept
    end

    it "is covered once its verdicts ecosystem has data: Pro data alone means only that no Pro fix is known" do
      host = ubuntu_host
      without_jobs { import_advisories(usn(id: "USN-9004-1", ecosystem: "Ubuntu:Pro:26.04:LTS")) }
      expect(HostContext.load([ host.id ]).sole.reason).to eq("no_advisory_data")
      expect(AdvisoryImport.covering("Ubuntu:26.04:LTS")).to be_empty
      expect(AdvisoryImport.covering("Ubuntu:Pro:26.04:LTS").count).to eq(1) # an ecosystem that is no profile is taken as it is
      without_jobs { import_advisories(usn) }
      expect(HostContext.load([ host.id ]).sole).to be_evaluable
      expect(AdvisoryImport.covering("Ubuntu:26.04:LTS+pro").count).to eq(1) # a Pro profile reads Ubuntu:26.04:LTS's coverage
    end
  end

  describe "matching with the dpkg comparator" do
    it "orders Ubuntu's revisions as dpkg does: an ubuntu0.26.04.N update is newer than ubuntu0.N" do
      affected = ubuntu_host(packages: [ [ "tar", "1.35+dfsg-4ubuntu0.1", "tar" ] ])
      fixed = ubuntu_host(packages: [ [ "tar", "1.35+dfsg-4ubuntu0.26.04.1", "tar" ] ])
      debian = without_jobs { debian_host(packages: [ [ "tar", "1.35+dfsg-4", "tar" ] ]) }
      without_jobs { import_advisories(usn, osv_record(id: "DSA-2-1", package: "tar", fixed: "1.35+dfsg-4+deb13u1")) }
      match(affected, fixed, debian)
      expect(VulnerabilityFinding.with_details.order(:host_id).pluck(:host_id, :ecosystem, :installed_version, :fixed_version, :state)).to eq([
        [ affected.id, "Ubuntu:26.04:LTS", "1.35+dfsg-4ubuntu0.1", "1.35+dfsg-4ubuntu0.4", "open" ],
        [ debian.id, "Debian:13", "1.35+dfsg-4", "1.35+dfsg-4+deb13u1", "open" ] # each host only against its own release's data
      ])
      expect(evaluation(fixed)).to have_attributes(state: "evaluated", ecosystem: "Ubuntu:26.04:LTS")
    end
  end

  describe "the importer" do
    # #304's held rows are for the releases read only for backports, not for every ecosystem outside the fleet profile.
    it "keeps Ubuntu:Pro:26.04:LTS entries, and never holds them when a full archive drops them as it holds Debian:14's" do
      record = ->(*ecosystems) { osv_record(id: "USN-9006-1").merge("affected" => ecosystems.map { |e| osv_record(ecosystem: e, package: "vim")["affected"].first }) }
      without_jobs { import_advisories(record.call("Ubuntu:26.04:LTS", "Ubuntu:Pro:26.04:LTS"), full: true) }
      expect(AdvisoryPackage.order(:ecosystem).pluck(:ecosystem)).to eq(%w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS])
      dropped = record.call("Ubuntu:26.04:LTS").merge("modified" => "2026-10-21T08:00:00Z")
      result = without_jobs { import_advisories(dropped, full: true) }
      expect(AdvisoryPackage.pluck(:ecosystem)).to eq(%w[Ubuntu:26.04:LTS])
      expect(result.import.counts).not_to have_key("held_entries")
    end
  end

  # ADR 0036 section 3: a change in an ecosystem touches the evaluations of every profile that reads it.
  describe "what an advisory change touches" do
    it "re-matches Ubuntu:26.04:LTS for a Pro change, the Pro profiles for a standard one, and Debian as before" do
      touches = ->(changes) { VulnerabilityMatcher::Chunks.touches(changes).map { |profile, sources, backports| [ profile, sources, backports ] } }
      pro_profiles = %w[Ubuntu:26.04:LTS+pro Ubuntu:26.04:LTS+pro-infra Ubuntu:26.04:LTS+pro-apps]
      expect(touches.call("Ubuntu:Pro:26.04:LTS" => %w[vim])).to eq([ "Ubuntu:26.04:LTS", *pro_profiles ].map { |p| [ p, %w[vim], false ] })
      expect(touches.call("Ubuntu:26.04:LTS" => %w[tar])).to eq([ "Ubuntu:26.04:LTS", *pro_profiles ].map { |p| [ p, %w[tar], false ] })
      # Both feeds' ecosystems in one import: one entry per profile, with the sources of both.
      expect(touches.call("Ubuntu:26.04:LTS" => %w[tar], "Ubuntu:Pro:26.04:LTS" => %w[vim tar]).first).to eq([ "Ubuntu:26.04:LTS", %w[tar vim], false ])
      expect(touches.call("Debian:13" => %w[openssl], "Debian:14" => %w[linux], "Debian:15" => %w[linux]))
        .to eq([ [ "Debian:13", %w[openssl], false ], [ "Debian:13", %w[linux], true ] ])
      expect(touches.call("Ubuntu:24.04:LTS" => %w[tar], "Debian:13" => [])).to eq([]) # read by no profile, or no source
    end

    # Since UB-MATCH added Ubuntu's linux-signed row, each profile gets the sources its own family's rows map
    # (spec/services/ubuntu_matching_spec.rb has the supersession of each kind of scope).
    it "re-matches a signed-source change in the profiles whose family maps the source" do
      expect(EvaluationRun::Advisories.matching_scope(%w[linux])["packages"]).to eq("Debian:13" => %w[linux], "Ubuntu:26.04:LTS" => %w[linux])
      expect(EvaluationRun::Advisories.matching_scope(%w[shim])["packages"]).to eq("Debian:13" => %w[shim])
      expect(SignedSources.reported(%w[linux], "Ubuntu:26.04:LTS+pro")).to eq(%w[linux linux-signed]) # by the profile's family
      expect(SignedSources.reported(%w[linux], "Debian:13")).to eq(%w[linux linux-signed-amd64 linux-signed-arm64])
    end

    it "moves a Ubuntu chunk's stamp past a Debian import, and keeps it behind a Pro import of one of its sources" do
      host = ubuntu_host
      without_jobs { import_advisories(usn) }
      match(host)
      stamped = -> { ChunkEvaluation.where(ecosystem: "Ubuntu:26.04:LTS").pluck(:advisory_import_id).uniq }
      first = stamped.call
      without_jobs { import_advisories(osv_record(id: "DSA-3-1", package: "tar")) }
      VulnerabilityMatcher::Chunks.restamp!(AdvisoryImport.newest_succeeded_id)
      expect(stamped.call).to eq([ AdvisoryImport.newest_succeeded_id ])
      expect(stamped.call).not_to eq(first)
      debian_stamp = stamped.call
      without_jobs { import_advisories(usn(id: "USN-9005-1", ecosystem: "Ubuntu:Pro:26.04:LTS", fixed: "1.35+dfsg-4ubuntu0.1+esm1")) }
      VulnerabilityMatcher::Chunks.restamp!(AdvisoryImport.newest_succeeded_id)
      expect(stamped.call).to eq(debian_stamp) # its Pro fix may have changed: matched again, never restamped
    end
  end

  # Test notes: a Debian-only fleet's results, counts and Data sources rows are identical before and after (review of #420).
  # The same Debian-only scenario is run twice from an empty database, each run in a savepoint rolled back afterwards: once
  # with the shipped tables and once with the tables as they were before Ubuntu was added (debian_only), each importing
  # and matching on its own. Their pages, findings, evaluations, freshness and Data sources rows must be equal, and the
  # data must equal what the same scenario gave on ub-spike (5a881821), before this change (before_ubuntu, pinned literally).
  describe "a Debian-only fleet, before and after", :signed_in, type: :request do
    let(:debian_only) do
      {
        "Ecosystems::TABLE" => { [ "debian", "13" ] => "Debian:13" },
        "Ecosystems::PROFILES" => Ecosystems::PROFILES.slice("Debian:13"),
        "Ecosystems::MANAGERS" => Ecosystems::MANAGERS.slice("Debian:13", "Debian:14", "Debian:15"),
        "Ecosystems::NAMES" => Ecosystems::NAMES.slice("Debian:13", "Debian:14", "Debian:15")
      }
    end

    let(:before_ubuntu) do
      {
        findings: [
          [ "Debian A", "Debian:13", "linux-image-6.12.48+deb13-amd64", "linux", "open", "6.12.57-1" ],
          [ "Debian A", "Debian:13", "linux-image-7.0.9+bpo-amd64", "linux", "open", nil ], # a backport: no fix counted from Debian:13's data
          [ "Debian A", "Debian:13", "openssl", "openssl", "open", "3.5.1-1+deb13u1" ]
        ],
        evaluations: [ [ "Debian A", "evaluated", "Debian:13", nil ], [ "Debian B", "evaluated", "Debian:13", nil ],
                       [ "Ubuntu 24.04", "not_evaluated", nil, "unmapped_distribution" ] ],
        freshness: [ [ "Debian:13", true, false ] ],
        sources: [ [ "Debian:13", "Debian 13 (trixie)", 3, 0, 2 ] ],
        backports: [ [ "Debian:13", "Debian:14", true ], [ "Debian:13", "Debian:15", false ] ],
        imported: %w[Debian:13 Debian:14 Debian:15],
        releases: { [ "debian", "12" ] => "bookworm", [ "debian", "13" ] => "trixie", [ "debian", "14" ] => "forky", [ "debian", nil ] => "sid" }
      }
    end

    # A page's main element, with every record id in an attribute (a number of two or more digits, or one digit after _, /
    # or =) replaced by its order of first appearance among those after the same words, since ids differ between the two
    # runs (text is compared as it is). After the same words, so that ids of two tables that happen to be equal in one run
    # only (advisory_import_12, host_12) never share a number (#431). A 16-character hex digest
    # in an id (a package group's, from its key) is the same in both runs and kept whole: renumbering the digits in it
    # made the two runs differ whenever a digit run in it was also a record id in one run only (UB-TRACKERS' CI).
    def body_of(path)
      get path
      expect(response).to have_http_status(:ok)
      doc = Nokogiri::HTML(response.body)
      doc.css("meta[name=csrf-token], input[name=authenticity_token], turbo-cable-stream-source").each(&:remove)
      ids = Hash.new { |all, words| all[words] = Hash.new { |own, id| own[id] = "N#{own.size}" } }
      doc.css("main *").each do |node|
        node.attribute_nodes.each { |attribute| attribute.value = attribute.value.gsub(/[0-9a-f]{16}|\d{2,}|(?<=[_\/=])\d/) { |n| n.match?(/\A\h{16}\z/) && n.match?(/[a-f]/) ? n : ids[$~.pre_match[/\D*\z/]][n] } }
      end
      doc.at_css("main").to_html
    end

    let(:debian_tabs) { 4..5 } # of scenario's pages: the Vulnerabilities tabs of Debian A and Debian B

    # What only a server that lists Ubuntu says on the fleet pages: the notice that its data was never refreshed (Debian's own
    # line is then a paragraph of its own), its filter options and table rows, and these phrases in sentences about both.
    let(:ubuntu_nodes) { "div#advisory_freshness" }
    let(:ubuntu_phrases) { [ " or Ubuntu 26.04 LTS (resolute)", " Ubuntu's triage for resolute: not imported yet.", "; not checked against Ubuntu's triage (resolute)" ] }

    # A page's text, one entry a text node, without the above: what it says of Debian and of the fleet, headings and cards
    # included. A phrase or node that is not named above and differs fails the comparison.
    def debian_text(html)
      doc = Nokogiri::HTML(html)
      doc.css(ubuntu_nodes).each(&:remove)
      doc.css("tr, option").each { |node| node.remove if node.text.include?("Ubuntu") && !node.text.include?("Ubuntu 24.04") }
      doc.xpath("//text()").map { |node| ubuntu_phrases.reduce(node.text.squish) { |text, phrase| text.sub(phrase, "").sub(phrase.strip, "") } }.reject(&:empty?)
    end

    # The table rows that do not speak of Ubuntu, as HTML: a class or link that changes in one is not in the text.
    def debian_rows(html) = Nokogiri::HTML(html).css("tr").reject { |row| row.text.include?("Ubuntu") }.map(&:to_html)

    def scenario
      hosts = [ debian_host(name: "Debian A", hostname: "vm-01.example.lan", packages: [ [ "openssl", "3.5.0-1", "openssl" ], [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ],
                                                          [ "linux-image-7.0.9+bpo-amd64", "7.0.9-1~bpo13+1", "linux-signed-amd64" ] ]),
                debian_host(name: "Debian B", hostname: "vm-02.example.lan", packages: [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ] ]),
                debian_host(name: "Ubuntu 24.04", hostname: "vm-03.example.lan", os: { "id" => "ubuntu", "version_id" => "24.04", "pretty_name" => "Ubuntu 24.04 LTS" }) ]
      import_advisories(osv_record(id: "DSA-4-1"), osv_record(id: "DSA-5-1", package: "linux", fixed: "6.12.57-1"),
                        osv_record(id: "DEBIAN-CVE-2026-90001", package: "linux", fixed: "7.0.12-1", ecosystem: "Debian:14"), full: true)
      import_advisories(osv_record(id: "DSA-6-1", package: "curl"))
      perform_enqueued_jobs
      perform_evaluation_jobs
      VulnerabilityMatcher.match!(hosts.map(&:id), now: Time.current)
      get "/" # shows the sign-in flash once
      names = Host.pluck(:id, :name).to_h
      { pages: [ "/data-sources", "/", "/compliance", "/risk", *hosts.map { |host| "/hosts/#{host.id}/vulnerabilities" } ].map { |path| body_of(path) },
        findings: VulnerabilityFinding.with_details.pluck(:host_id, :ecosystem, :package, :source, :state, :fixed_version).map { |id, *rest| [ names[id], *rest ] }.sort_by { |row| row.map(&:to_s) },
        evaluations: HostVulnerabilityEvaluation.pluck(:host_id, :state, :ecosystem, :reason).map { |id, *rest| [ names[id], *rest ] }.sort_by(&:first),
        freshness: Advisories::Freshness.statuses.map { |s| [ s.ecosystem, s.updated_at.present?, s.stale ] },
        sources: AdvisoryDataSources.new.ecosystems.map { |e| [ e.status.ecosystem, e.name, e.current, e.withdrawn, e.hosts ] },
        backports: AdvisoryDataSources.new.backports.map { |b| [ b.into, b.status.from, b.status.complete ] },
        imported: Ecosystems.imported, releases: DebianTriage::Releases.table }
    end

    # Both runs start every sequence at the same value, so their records get the same ids (setval is not rolled back with
    # the savepoint). Otherwise a one-digit id on a fresh database escapes body_of's renumbering, or shares a token with a
    # constant in an attribute, and the two renders differ (review of #424).
    def run(tables = {})
      result = nil
      ActiveRecord::Base.connection.execute("SELECT setval(c.oid, 100000, false) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace " \
                                            "WHERE c.relkind = 'S' AND n.nspname = 'public'")
      ActiveRecord::Base.transaction(requires_new: true) do
        RSpec::Mocks.with_temporary_scope do
          tables.each { |name, value| stub_const(name, value) }
          expect(Ecosystems.check!).to be(true)
          result = scenario
        end
        raise ActiveRecord::Rollback
      end
      result
    end

    it "gives the same pages, findings, evaluations and Data sources rows with and without the Ubuntu rows, as before this change" do
      travel_to(now) do
        after = run
        before = run(debian_only)
        # UB-OSV lists Ubuntu's feed unconditionally (review of #420): a Debian-only fleet's pages also say Ubuntu's data was
        # never refreshed, and freshness and Data sources gain its row. Findings, evaluations and Debian's rows are unchanged.
        same = %i[imported pages freshness sources]
        expect(after.except(*same)).to eq(before.except(*same))
        # The pages, since then compared for what is Debian's (#431): the two Debian hosts' tabs whole, and all the
        # text of the four fleet pages but what debian_text names as Ubuntu's, with their other table rows as HTML. The last page is the Ubuntu 24.04 host's.
        expect(after[:pages][debian_tabs]).to eq(before[:pages][debian_tabs])
        after[:pages].first(4).zip(before[:pages]).each { |with, without| expect(debian_text(with)).to eq(debian_text(without)) }
        expect(after[:pages].map { |html| debian_rows(html) }).to eq(before[:pages].map { |html| debian_rows(html) })
        expect(before[:pages].first(4).map { |html| debian_rows(html) }).to all(be_present)
        expect(before[:pages].first(4).map { |html| debian_text(html).size }).to all(be > 40) # the pages' text, not what is left of it
        expect(after[:imported]).to eq(before_ubuntu[:imported] + %w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS])
        expect(after[:freshness]).to eq(before[:freshness] + [ [ "Ubuntu:26.04:LTS", false, true ] ])
        expect(after[:sources]).to eq(before[:sources] + [ [ "Ubuntu:26.04:LTS", "Ubuntu 26.04 LTS (resolute)", 0, 0, 0 ] ])
        expect(before.except(:pages)).to eq(before_ubuntu)
        expect(Nokogiri::HTML(after[:pages].first).text.squish).to include("Ubuntu 26.04 LTS advisory data has never been updated")
      end
    end
  end

  # UB-OSV added "ubuntu" to Advisories::Freshness::FEEDS as a constant (review of #420), so this runs without a stub. A
  # fleet with a Ubuntu host and no Ubuntu data says so on every page that shows freshness, whether or not Ubuntu's feed
  # URL is configured (since UB-OSV the URL that decides is Ubuntu's own, FLEET_UBUNTU_ADVISORY_FEED_URL).
  describe "once Ubuntu has a feed (UB-OSV)", :signed_in, type: :request do
    it "shows Ubuntu:26.04:LTS as never refreshed in the banner and on Data sources, with or without a feed URL" do
      ubuntu_host
      without_jobs { import_advisories(osv_record(id: "DSA-7-1"), full: true) } # Debian's data is current
      expect(Ecosystems.check!).to be(true)
      saved = Advisories.config.ubuntu_feed_url
      { "https://feeds.example.lan/osv/osv-all.tar.xz" => [ "#advisory_freshness", "Ubuntu 26.04 LTS advisory data has never been updated from the feed or a full import" ],
        nil => [ "#advisory_freshness", "Ubuntu 26.04 LTS has never been updated from a full import" ] }.each do |url, (css, notice)|
        Advisories.config.ubuntu_feed_url = url
        get "/"
        expect(page.at_css(css).text.squish).to include(notice)
        get "/data-sources"
        row = page.css("#ecosystems tbody tr").find { |tr| tr.text.include?("Ubuntu:26.04:LTS") }
        expect(row.text.squish).to include("Ubuntu 26.04 LTS (resolute)", "Never", "1 host")
      end
    ensure
      Advisories.config.ubuntu_feed_url = saved
    end
  end

  describe "advisory freshness" do
    it "lists Ubuntu once data was imported for it, as Debian's always, and goes stale like any" do
      expect(Advisories::Freshness.statuses(now:).map(&:ecosystem)).to eq([ "Debian:13", "Ubuntu:26.04:LTS" ]) # Ubuntu's feed is listed (UB-OSV)
      at = now - 1.hour
      AdvisoryImport.create!(origin: "file", source: "ubuntu.zip", full: false, state: "succeeded", ecosystems: [ "Ubuntu:26.04:LTS" ], started_at: at, finished_at: at)
      statuses = Advisories::Freshness.statuses(now:)
      expect(statuses.map { |s| [ s.ecosystem, s.updated_at, s.stale ] }).to eq([ [ "Debian:13", nil, true ], [ "Ubuntu:26.04:LTS", nil, true ] ]) # never a full import
      AdvisoryImport.create!(origin: "file", source: "ubuntu.zip", full: true, state: "succeeded", ecosystems: [ "Ubuntu:26.04:LTS" ], started_at: at, finished_at: at)
      ubuntu = Advisories::Freshness.statuses(now:).last
      expect([ ubuntu.updated_at, ubuntu.stale ]).to eq([ at, false ])
      expect(Advisories::Freshness.for_profile(Advisories::Freshness.statuses(now:), "Ubuntu:26.04:LTS+pro-infra")).to eq(ubuntu)
      expect(Advisories::Freshness.for_profile(Advisories::Freshness.statuses(now:), "Ubuntu:24.04:LTS")).to be_nil
      expect(Advisories::Freshness.statuses(now: now + Advisories.config.max_age + 2.hours).last.stale).to be(true)
    end
  end
end
