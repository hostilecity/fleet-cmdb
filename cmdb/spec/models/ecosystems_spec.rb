require "rails_helper"

# The fleet profile's advisory ecosystems and matching profiles (DEC-01, DEC-11, DEC-36).
RSpec.describe Ecosystems do
  it "maps Debian 13 and Ubuntu 26.04 LTS from an inventory's os, and nothing else" do
    expect(described_class.for_os("id" => "debian", "version_id" => "13", "pretty_name" => "Debian GNU/Linux 13 (trixie)")).to eq("Debian:13")
    expect(described_class.for_os("id" => "Debian", "version_id" => "13")).to eq("Debian:13")
    expect(described_class.for_os("id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS")).to eq("Ubuntu:26.04:LTS")
    expect(described_class.for_os("id" => "Ubuntu", "version_id" => "26.04")).to eq("Ubuntu:26.04:LTS")
    expect(described_class.for_os("id" => "debian", "version_id" => "12")).to be_nil
    # Matched exactly, never as a number: interim releases and other LTS releases are not in the profile (ADR 0036, 1 and 2).
    # A point release keeps VERSION_ID "26.04" (the spike's 26.04.1 host: VERSION="26.04.1 LTS (Resolute Raccoon)",
    # VERSION_ID="26.04"), so it maps; "26.04.1" never occurs as a VERSION_ID and is refused only defensively.
    expect(described_class.for_os("id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04.1 LTS")).to eq("Ubuntu:26.04:LTS")
    release = Rails.root.join("../agent/tests/fixtures/ubuntu/collect/etc/os-release").read.scan(/^(ID|VERSION_ID|PRETTY_NAME)="?([^"\n]*)"?$/).to_h
    expect(release).to include("PRETTY_NAME" => "Ubuntu 26.04.1 LTS", "VERSION_ID" => "26.04")
    expect(described_class.for_os(release.transform_keys(&:downcase))).to eq("Ubuntu:26.04:LTS")
    %w[24.04 26.10 26.04.1 26.4 26 28.04].each { |version| expect(described_class.for_os("id" => "ubuntu", "version_id" => version)).to be_nil }
    expect(described_class.for_os("id" => "ubuntu", "version_id" => nil)).to be_nil
    expect(described_class.for_os("id" => "ubuntu")).to be_nil
    expect(described_class.for_os("id" => "debian", "version_id" => "26.04")).to be_nil
    expect(described_class.for_os(nil)).to be_nil
  end

  it "lists the supported profiles and their package manager: dpkg for Ubuntu too" do
    expect(described_class.supported).to eq([ "Debian:13", "Ubuntu:26.04:LTS" ])
    expect(described_class).to be_supported("Debian:13")
    expect(described_class).to be_supported("Ubuntu:26.04:LTS")
    expect(described_class).not_to be_supported("Debian:12")
    expect(described_class).not_to be_supported("Ubuntu:26.04:LTS+pro") # a profile, but no os maps to it: a host's Pro evidence gives it
    expect(described_class.manager("Debian:13")).to eq("dpkg")
    expect(described_class.manager("Ubuntu:26.04:LTS")).to eq("dpkg")
    expect(described_class.manager("Ubuntu:Pro:26.04:LTS")).to eq("dpkg")
    expect(described_class.manager("Ubuntu:26.04:LTS+pro-apps")).to eq("dpkg") # its verdicts ecosystem's
    expect { described_class.manager("Ubuntu:24.04:LTS") }.to raise_error(KeyError, "no package manager for Ubuntu:24.04:LTS")
    expect(PackageVersions.for(described_class.manager("Ubuntu:26.04:LTS"))).to eq(PackageVersions::Dpkg)
  end

  it "names Ubuntu 26.04 LTS, and a profile key as its distribution" do
    expect(described_class.display_name("Ubuntu:26.04:LTS")).to eq("Ubuntu 26.04 LTS (resolute)")
    expect(%w[+pro +pro-infra +pro-apps].map { |suffix| described_class.display_name("Ubuntu:26.04:LTS#{suffix}") }).to all(eq("Ubuntu 26.04 LTS (resolute)"))
    expect(described_class.display_name("Debian:13")).to eq("Debian 13 (trixie)")
    expect(described_class.display_name("Ubuntu:24.04:LTS")).to be_nil
    # The fleet views' codename-free name (UB-DASH, review of #420): every key of a release reads as one distribution.
    expect(%w[Ubuntu:26.04:LTS Ubuntu:26.04:LTS+pro Ubuntu:26.04:LTS+pro-infra Ubuntu:26.04:LTS+pro-apps].map { |key| described_class.distribution_name(key) }).to all(eq("Ubuntu 26.04 LTS"))
    expect(described_class.distribution_name("Debian:13")).to eq("Debian 13")
    expect(described_class.distribution_name("Debian:14")).to be_nil
  end

  # ADR 0036 section 3 and Amendment 1: one table says which OSV ecosystems each matching profile reads.
  describe "PROFILES" do
    it "reads Debian 13's backports releases as today, and Ubuntu's Pro ecosystem for the Pro fix only" do
      expect(described_class::PROFILES.keys).to eq(%w[Debian:13 Ubuntu:26.04:LTS Ubuntu:26.04:LTS+pro Ubuntu:26.04:LTS+pro-infra Ubuntu:26.04:LTS+pro-apps])
      expect(described_class.reads("Debian:13")).to eq("Debian:13" => "verdicts", "Debian:14" => "backports", "Debian:15" => "backports")
      expect(described_class.reads("Ubuntu:26.04:LTS")).to eq("Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:Pro:26.04:LTS" => "pro_fix")
      expect(described_class.reads("Ubuntu:26.04:LTS+pro")).to eq("Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:Pro:26.04:LTS" => "pro")
      expect(described_class::PROFILES.values.map { |row| row["pockets"] }).to eq([ nil, nil, %w[esm-infra esm-apps], %w[esm-infra], %w[esm-apps] ])
      expect(described_class.reads("Ubuntu:24.04:LTS")).to eq({})
      expect(described_class.backports_releases("Ubuntu:26.04:LTS")).to eq([]) # no Ubuntu backports row (section 5)
    end

    it "gives each profile its verdicts ecosystem, family and feed, and each ecosystem the profiles that read it" do
      expect(described_class::PROFILES.keys.map { |key| described_class.primary(key) }).to eq([ "Debian:13", *[ "Ubuntu:26.04:LTS" ] * 4 ])
      expect(described_class::PROFILES.keys.map { |key| described_class.family(key) }).to eq(%w[Debian Ubuntu Ubuntu Ubuntu Ubuntu])
      expect(described_class::PROFILES.keys.map { |key| described_class.feed(key) }).to eq(%w[debian ubuntu ubuntu ubuntu ubuntu])
      expect(described_class.primary("Debian:14")).to be_nil
      expect(described_class).to be_profile("Ubuntu:26.04:LTS+pro")
      expect(described_class).not_to be_profile("Ubuntu:Pro:26.04:LTS")
      expect(described_class.readers("Debian:14")).to eq([ %w[Debian:13 backports] ])
      expect(described_class.readers("Ubuntu:Pro:26.04:LTS")).to eq([ %w[Ubuntu:26.04:LTS pro_fix], %w[Ubuntu:26.04:LTS+pro pro],
                                                                     %w[Ubuntu:26.04:LTS+pro-infra pro], %w[Ubuntu:26.04:LTS+pro-apps pro] ])
      expect(described_class.readers("Ubuntu:26.04:LTS").map(&:first)).to eq(%w[Ubuntu:26.04:LTS Ubuntu:26.04:LTS+pro Ubuntu:26.04:LTS+pro-infra Ubuntu:26.04:LTS+pro-apps])
      expect(described_class.readers("Ubuntu:24.04:LTS")).to eq([])
      expect(described_class.imported).to eq(%w[Debian:13 Debian:14 Debian:15 Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS])
      expect(described_class.backports_ecosystems).to eq(%w[Debian:14 Debian:15])
    end

    it "passes its own check, which the server runs when it starts" do
      expect(described_class.check!).to be(true)
      expect(Rails.root.join("config/initializers/ecosystems.rb").read).to include("after_initialize { Ecosystems.check! }")
    end

    # Each mutation of a valid table that the check must refuse, with the reason it gives.
    describe "check!" do
      let(:ubuntu) { described_class::PROFILES["Ubuntu:26.04:LTS"] }

      def refused(profiles: described_class::PROFILES, **tables)
        expect { described_class.check!(profiles:, **tables) }.to raise_error(ArgumentError) { |error| return error.message }
      end

      it "refuses a profile key that is an OSV ecosystem some profile reads, or not named after its verdicts ecosystem" do
        pro_as_profile = described_class::PROFILES.merge("Ubuntu:Pro:26.04:LTS" => ubuntu)
        expect(refused(profiles: pro_as_profile)).to eq('Ecosystems::PROFILES: "Ubuntu:Pro:26.04:LTS" must be its verdicts ecosystem Ubuntu:26.04:LTS, or Ubuntu:26.04:LTS+<suffix>')
        backports_as_profile = described_class::PROFILES.merge("Debian:14+x" => { "family" => "Debian", "feed" => "debian", "reads" => { "Debian:14" => "verdicts" } })
        expect(described_class.check!(profiles: backports_as_profile)).to be(true) # a "+" key cannot be an OSV name
        reads_itself = described_class::PROFILES.merge("Ubuntu:26.04:LTS+pro" => ubuntu.merge("reads" => { "Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:26.04:LTS+pro" => "pro_fix" }))
        expect(refused(profiles: reads_itself, managers: described_class::MANAGERS.merge("Ubuntu:26.04:LTS+pro" => "dpkg")))
          .to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS+pro" is an OSV ecosystem that a profile reads, so it can be mistaken for one')
        expect(refused(profiles: { "Ubuntu" => ubuntu })).to eq('Ecosystems::PROFILES: "Ubuntu" must be its verdicts ecosystem Ubuntu:26.04:LTS, or Ubuntu:26.04:LTS+<suffix>')
      end

      it "refuses a distribution of the fleet profile with no name for the fleet views (UB-DASH)" do
        expect(refused(names: described_class::DISTRIBUTION_NAMES.except("Ubuntu:26.04:LTS")))
          .to eq("Ecosystems::DISTRIBUTION_NAMES: Ubuntu:26.04:LTS has no name for the fleet views")
      end

      it "refuses a malformed row, an unknown role, and a profile without exactly one verdicts ecosystem first" do
        [ nil, {}, { "family" => "Ubuntu", "feed" => "ubuntu", "reads" => {} }, ubuntu.except("feed"), ubuntu.merge("family" => "Ubu ntu") ].each do |row|
          expect(refused(profiles: { "Ubuntu:26.04:LTS" => row })).to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" must be a { family, feed, reads } row')
        end
        expect(refused(profiles: { 26.04 => ubuntu })).to eq("Ecosystems::PROFILES: 26.04 must be a { family, feed, reads } row")
        unknown = ubuntu.merge("reads" => { "Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:Pro:26.04:LTS" => "esm" })
        expect(refused(profiles: { "Ubuntu:26.04:LTS" => unknown })).to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" reads in an unknown role: esm')
        second = ubuntu.merge("reads" => { "Ubuntu:Pro:26.04:LTS" => "pro_fix", "Ubuntu:26.04:LTS" => "verdicts" })
        expect(refused(profiles: { "Ubuntu:26.04:LTS" => second })).to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" must read exactly one verdicts ecosystem, listed first')
        two = ubuntu.merge("reads" => { "Ubuntu:26.04:LTS" => "verdicts", "Ubuntu:Pro:26.04:LTS" => "verdicts" })
        expect(refused(profiles: { "Ubuntu:26.04:LTS" => two })).to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" must read exactly one verdicts ecosystem, listed first')
      end

      it "refuses an ecosystem without a package manager, backports that BACKPORTS does not build, and pockets that do not fit" do
        expect(refused(managers: described_class::MANAGERS.except("Ubuntu:Pro:26.04:LTS")))
          .to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" reads Ubuntu:Pro:26.04:LTS, which has no package manager')
        no_sloppy = described_class::PROFILES.merge("Debian:13" => described_class::PROFILES["Debian:13"].merge("reads" => { "Debian:13" => "verdicts", "Debian:14" => "backports" }))
        expect(refused(profiles: no_sloppy)).to eq('Ecosystems::PROFILES: "Debian:13" reads ["Debian:14"] for backports, but BACKPORTS builds them from ["Debian:14", "Debian:15"]')
        expect(refused(backports: described_class::BACKPORTS.merge("Ubuntu:26.04:LTS" => { "marker" => "~bpo", "from" => "Ubuntu:26.10" })))
          .to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" reads [] for backports, but BACKPORTS builds them from ["Ubuntu:26.10"]')
        expect(refused(backports: described_class::BACKPORTS.merge("Debian:12" => {}))).to eq("Ecosystems::BACKPORTS: Debian:12 is not a profile")
        pro = described_class::PROFILES["Ubuntu:26.04:LTS+pro"]
        expect(refused(profiles: { "Ubuntu:26.04:LTS+pro" => pro.except("pockets") }))
          .to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS+pro" must list pockets (esm-infra, esm-apps) exactly when it reads in the pro role')
        expect(refused(profiles: { "Ubuntu:26.04:LTS" => ubuntu.merge("pockets" => %w[esm-apps]) }))
          .to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" must list pockets (esm-infra, esm-apps) exactly when it reads in the pro role')
        [ [], %w[esm-infra livepatch], "esm-apps" ].each do |pockets|
          expect(refused(profiles: { "Ubuntu:26.04:LTS+pro" => pro.merge("pockets" => pockets) })).to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS+pro" lists unknown pockets')
        end
      end

      it "refuses a family or feed it does not know, and a refreshed feed no profile may name" do
        expect(refused(profiles: { "Ubuntu:26.04:LTS" => ubuntu.merge("feed" => "ubunto") }))
          .to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" names an unknown feed ubunto (debian, ubuntu)')
        expect(refused(profiles: { "Ubuntu:26.04:LTS" => ubuntu.merge("family" => "Kubuntu") }))
          .to eq('Ecosystems::PROFILES: "Ubuntu:26.04:LTS" names an unknown family Kubuntu (Debian, Ubuntu)')
        expect(refused(refreshed: %w[debian canonical])).to eq("Advisories::Freshness::FEEDS: canonical is not a feed in Ecosystems::FEEDS")
        expect(described_class.check!(refreshed: %w[debian ubuntu])).to be(true) # UB-OSV's change passes
        expect(Advisories::Freshness::FEEDS - described_class::FEEDS).to eq([])
      end

      # UB-MATCH (review of #461, N2): a Pro ecosystem's pockets are read for its own release only.
      it "refuses a Pro ecosystem with no release to read its pockets for" do
        expect(refused(pro_releases: {})).to eq("Ecosystems::PRO_RELEASES: Ubuntu:Pro:26.04:LTS is read for Pro fixes but names no release")
      end

      it "refuses a fleet profile row that maps to no profile, or to one that is not its own verdicts ecosystem" do
        expect(refused(table: described_class::TABLE.merge([ "ubuntu", "24.04" ] => "Ubuntu:24.04:LTS")))
          .to eq('Ecosystems::TABLE: ["ubuntu", "24.04"] maps to Ubuntu:24.04:LTS, which is not a profile')
        expect(refused(table: described_class::TABLE.merge([ "ubuntu", "26.04" ] => "Ubuntu:26.04:LTS+pro")))
          .to eq('Ecosystems::TABLE: ["ubuntu", "26.04"] maps to Ubuntu:26.04:LTS+pro, which is not its own verdicts ecosystem')
      end
    end
  end

  # #274: trixie-backports builds come from forky's versions; OSV lists the ~bpo13 builds under Debian:14.
  it "keeps the ecosystem the fleet's backports are built from, and tells a backport from the release's own packages" do
    expect(described_class.imported).to start_with(%w[Debian:13 Debian:14 Debian:15]) # Debian:15 for trixie-backports-sloppy (#304)
    expect(described_class).to be_imported("Debian:14")
    expect(described_class).not_to be_imported("Debian:12")
    expect(described_class).not_to be_supported("Debian:14")
    expect(described_class.backports_from("Debian:13")).to eq("Debian:14")
    expect(described_class.backports_from("Debian:14")).to be_nil
    expect(described_class.backports_into("Debian:14")).to eq([ "Debian:13" ])
    expect(described_class.backports_into("Debian:13")).to eq([])
    expect(described_class).to be_backport("Debian:13", "7.0.9-1~bpo13+1")
    expect(described_class).not_to be_backport("Debian:13", "6.12.38-1~bpo12+1") # bookworm-backports: built from trixie's version
    expect(described_class).not_to be_backport("Debian:13", "6.12.48-1")
    expect(described_class).not_to be_backport("Debian:14", "7.0.9-1~bpo13+1")
    expect(described_class.backport_like_sql("Debian:13")).to eq("version LIKE '%~bpo%' AND version LIKE '%~bpo13+%'")
    expect(described_class.backport_like_sql("Debian:14")).to be_nil
    expect(described_class.manager("Debian:14")).to eq("dpkg")
    expect(described_class.display_name("Debian:14")).to eq("Debian 14 (forky)")
  end
end
