require "rails_helper"

# An import that changed more than Advisories::Import::Changed::LIMIT sources of an ecosystem re-matches every host on
# the profiles reading it (third review of #423): "all changed" is an explicit state of the run's scope, never a package
# name, so a run without a bound (one that supersedes a failed re-match) still finds its hosts, and superseding keeps
# "all" per ecosystem. Debian 13 amd64 kernel hosts, as evaluation_run_changed_verdicts_spec.rb's, and a Ubuntu 26.04
# host; the advisory ids are made up.
RSpec.describe "An all-changed import's run (third review of #423)" do # rubocop:disable RSpec/DescribeClass
  include ActiveJob::TestHelper

  let(:image) { [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ] }
  let(:meta) { [ "linux-image-amd64", "6.12.48-1", "linux-signed-amd64" ] }
  let(:ubuntu_os) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04" } }

  # Two kernel hosts on different sets, and a Ubuntu host with tar.
  let!(:hosts) do
    perform_enqueued_jobs do
      import_advisories(kernel_cve(fixed: "6.12.88-1"), usn(fixed: "1.35+dfsg-4ubuntu0.4"))
      { first: debian_host(packages: [ image, meta, [ "openssl", "3.5.0-1", "openssl" ] ]),
        second: debian_host(packages: [ image, meta, [ "curl", "8.14.1-1", "curl" ] ]),
        ubuntu: debian_host(os: ubuntu_os, packages: [ [ "tar", "1.35+dfsg-4ubuntu0.1", "tar" ] ]) }
    end
  end

  before { clear_enqueued_jobs }

  def kernel_cve(fixed:, modified: "2026-10-21T00:00:00Z") = osv_record(id: "DEBIAN-CVE-2026-91001", package: "linux", fixed:, modified:)

  def usn(fixed:, modified: "2026-12-01T00:00:00Z") = osv_record(id: "USN-9001-1", ecosystem: "Ubuntu:26.04:LTS", package: "tar", fixed:, modified:)

  # The fixes of a host's open findings, one per fix (a kernel's image and metapackage share theirs).
  def fixes(host) = VulnerabilityFinding.with_details.where(host:).active.distinct.pluck(:fixed_version)

  def run_of_last_import = EvaluationRun.where(kind: "advisories").order(:id).last

  def import_and_run(*records)
    import_advisories(*records)
    run = run_of_last_import
    perform_evaluation_jobs
    run.reload
  end

  def work(scope) = EvaluationRun::Advisories.new(scope)

  def matched_hosts
    seen = []
    allow(VulnerabilityMatcher).to receive(:match!).and_wrap_original { |original, ids, **options| seen.concat(ids) && original.call(ids, **options) }
    seen
  end

  it "starts with every host evaluated, as the specs below need" do
    expect(fixes(hosts[:first])).to eq([ "6.12.88-1" ])
    expect(fixes(hosts[:ubuntu])).to eq([ "1.35+dfsg-4ubuntu0.4" ])
    expect(ChunkEvaluation.distinct.pluck(:ecosystem)).to contain_exactly("Debian:13", "Ubuntu:26.04:LTS")
  end

  # The reviewer's repro: before, the run looked up a package named "*" and matched no host.
  it "supersedes a failed re-match without a bound and re-matches every host on the profile, not none" do
    stub_const("Advisories::Import::Changed::LIMIT", 0)
    failed = EvaluationRun.create!(kind: "advisories", scope: EvaluationRun::Advisories.matching_scope(%w[linux], profile: "Debian:13"), state: "failed",
                                   finished_at: Time.current)
    seen = matched_hosts
    run = import_and_run(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-22T00:00:00Z"))
    expect(failed.reload).to have_attributes(state: "superseded", superseded_by_id: run.id)
    expect(run).to have_attributes(state: "finished", host_count: 2)
    expect(seen).to contain_exactly(hosts[:first].id, hosts[:second].id) # never the Ubuntu host
    expect(fixes(hosts[:first])).to eq([ "6.12.80-1" ])
    expect(fixes(hosts[:second])).to eq([ "6.12.80-1" ])
    expect(run.scope).to include("packages" => {}, "all" => [ "Debian:13" ])
    expect(run.scope).not_to have_key("changed_after") # absorbed: the failed run had no bound
  end

  it "re-matches only the Ubuntu profile's hosts for an all-changed Ubuntu import without a bound" do
    stub_const("Advisories::Import::Changed::LIMIT", 0)
    EvaluationRun.create!(kind: "advisories", scope: { "packages" => { "Ubuntu:26.04:LTS" => %w[tar] } }, state: "failed", finished_at: Time.current)
    seen = matched_hosts
    run = import_and_run(usn(fixed: "1.35+dfsg-4ubuntu0.2", modified: "2026-12-02T00:00:00Z"))
    expect(run.scope).to include("all" => [ "Ubuntu:26.04:LTS" ])
    expect(run).to have_attributes(state: "finished", host_count: 1)
    expect(seen).to eq([ hosts[:ubuntu].id ])
    expect(fixes(hosts[:ubuntu])).to eq([ "1.35+dfsg-4ubuntu0.2" ])
  end

  it "finds the hosts of an all-changed ecosystem on every profile reading it, and none of another's" do
    debian = work("all" => [ "Debian:13" ])
    expect(Host.where(id: debian.affected_hosts).ids).to contain_exactly(hosts[:first].id, hosts[:second].id)
    ubuntu = work("all" => [ "Ubuntu:Pro:26.04:LTS" ]) # read by Ubuntu:26.04:LTS for its Pro fix
    expect(Host.where(id: ubuntu.affected_hosts).ids).to eq([ hosts[:ubuntu].id ])
    both = work("packages" => { "Debian:13" => %w[curl] }, "all" => [ "Ubuntu:26.04:LTS" ])
    expect(Host.where(id: both.affected_hosts).ids).to contain_exactly(hosts[:second].id, hosts[:ubuntu].id)
    expect(both.prepare_steps).to eq([ "match:Debian:13", *%w[Ubuntu:26.04:LTS Ubuntu:26.04:LTS+pro Ubuntu:26.04:LTS+pro-apps Ubuntu:26.04:LTS+pro-infra].map { "match:#{_1}" }, "restamp" ])
    expect([ debian, ubuntu, both, work("all" => []) ].map(&:refresh_always?)).to eq([ true, true, true, false ])
    # A backports reader of an all-changed ecosystem (Debian:13 reads Debian:14) touches its chunks holding a backport only.
    expect(Host.where(id: work("all" => [ "Debian:14" ]).affected_hosts)).to be_empty
  end

  it "keeps all over names from one scope, and never takes a package named * for every package" do
    expect(work("packages" => { "Debian:13" => %w[linux] }, "all" => [ "Debian:13" ])).to have_attributes(packages: {}, all: [ "Debian:13" ])
    star = work("packages" => { "Debian:13" => [ "*" ] })
    expect(star.all).to eq([])
    expect(Host.where(id: star.affected_hosts)).to be_empty # a name like any other: no host holds a source named *
  end

  # Every supersede combination, per ecosystem: a run superseding another keeps "all" whenever either has it.
  describe "superseding" do
    let(:named) { work("packages" => { "Debian:13" => %w[linux] }) }
    let(:all) { work("packages" => {}, "all" => [ "Debian:13" ]) }
    let(:ubuntu_all) { work("all" => [ "Ubuntu:26.04:LTS" ]) }

    it "lets an all-changed run cover named sources of its ecosystem, and never the reverse" do
      expect(all.covers?(named)).to be(true)
      expect(named.covers?(all)).to be(false)
      expect(work("packages" => { "Debian:13" => %w[linux openssl curl] }).covers?(all)).to be(false)
    end

    it "covers all only with all of the same ecosystem" do
      expect(all.covers?(work("all" => [ "Debian:13" ]))).to be(true)
      expect(all.covers?(ubuntu_all)).to be(false)
      expect(ubuntu_all.covers?(all)).to be(false)
      expect(ubuntu_all.covers?(named)).to be(false) # all of another ecosystem covers no name of this one
      expect(work("all" => [ "Debian:13", "Ubuntu:26.04:LTS" ]).covers?(work("packages" => { "Debian:13" => %w[curl] }, "all" => [ "Ubuntu:26.04:LTS" ]))).to be(true)
      expect(work("packages" => { "Debian:13" => %w[curl] }, "all" => [ "Ubuntu:26.04:LTS" ]).covers?(work("all" => [ "Debian:13", "Ubuntu:26.04:LTS" ]))).to be(false)
    end

    it "covers named sources by names as before, ecosystem by ecosystem" do
      expect(work("packages" => { "Debian:13" => %w[linux curl] }).covers?(named)).to be(true)
      expect(named.covers?(work("packages" => { "Debian:13" => %w[linux curl] }))).to be(false)
      expect(work("packages" => { "Ubuntu:26.04:LTS" => %w[linux] }).covers?(named)).to be(false)
      expect(named.covers?(EvaluationRun::CisRules.new({}))).to be(false)
    end

    it "is not superseded by a later named import while all-changed, so its hosts are still matched" do
      older = EvaluationRun.create!(kind: "advisories", scope: { "packages" => {}, "all" => [ "Debian:13" ] }, state: "failed", finished_at: Time.current)
      run = import_and_run(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-22T00:00:00Z"))
      expect(run.scope).not_to have_key("all")
      expect(older.reload.state).to eq("failed")
      expect(EvaluationRun.shown_for_advisories).to eq(older) # still asks to be retried
    end

    it "is superseded by a later all-changed import of its ecosystem, which keeps all" do
      stub_const("Advisories::Import::Changed::LIMIT", 0)
      older = EvaluationRun.create!(kind: "advisories", scope: { "packages" => {}, "all" => [ "Debian:13" ], "changed_after" => 1 }, state: "failed", finished_at: Time.current)
      run = import_and_run(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-22T00:00:00Z"))
      expect(older.reload).to have_attributes(state: "superseded", superseded_by_id: run.id)
      expect(run.scope).to include("all" => [ "Debian:13" ], "changed_after" => 1) # the lower bound, absorbed
      expect(fixes(hosts[:second])).to eq([ "6.12.80-1" ])
    end

    it "is not superseded by an all-changed import of another ecosystem" do
      stub_const("Advisories::Import::Changed::LIMIT", 0)
      older = EvaluationRun.create!(kind: "advisories", scope: { "packages" => {}, "all" => [ "Debian:13" ] }, state: "failed", finished_at: Time.current)
      run = import_and_run(usn(fixed: "1.35+dfsg-4ubuntu0.2", modified: "2026-12-02T00:00:00Z"))
      expect(run.scope["all"]).to eq([ "Ubuntu:26.04:LTS" ])
      expect(older.reload.state).to eq("failed")
    end
  end

  describe "restamping across an all-changed import" do
    it "merges all over names, per ecosystem" do
      merged = VulnerabilityMatcher::Chunks.send(:merge_changes, [ { "Debian:13" => %w[linux] }, { "Debian:13" => :all }, { "Debian:13" => %w[curl], "Ubuntu:26.04:LTS" => %w[tar] } ])
      expect(merged).to eq("Debian:13" => :all, "Ubuntu:26.04:LTS" => %w[tar])
      expect(VulnerabilityMatcher::Chunks.send(:merge_changes, [ { "Debian:13" => %w[linux] }, { "Debian:13" => %w[curl] } ])).to eq("Debian:13" => %w[linux curl])
      expect(VulnerabilityMatcher::Chunks.changes({ "Debian:13" => %w[linux] }, [ "Debian:13" ])).to eq("Debian:13" => :all)
      expect(VulnerabilityMatcher::Chunks.touches("Debian:13" => %w[linux], "Debian:14" => :all)).to eq([ [ "Debian:13", %w[linux], false ], [ "Debian:13", :all, true ] ])
      expect(VulnerabilityMatcher::Chunks.touches("Debian:13" => :all, "Debian:14" => %w[linux])).to eq([ [ "Debian:13", :all, false ], [ "Debian:13", %w[linux], true ] ])
      expect(VulnerabilityMatcher::Chunks.touches("Ubuntu:26.04:LTS" => %w[tar], "Ubuntu:Pro:26.04:LTS" => :all).first).to eq([ "Ubuntu:26.04:LTS", :all, false ])
      expect(VulnerabilityMatcher::Chunks.touches("Ubuntu:Pro:26.04:LTS" => :all, "Ubuntu:26.04:LTS" => %w[tar]).first).to eq([ "Ubuntu:26.04:LTS", :all, false ])
    end

    it "moves no evaluation of an all-changed ecosystem's profiles to the newer stamp, and moves the others" do
      old = AdvisoryImport.newest_succeeded_id
      allow(EvaluationRun).to receive(:after_commit_start) # no run: the restamp alone
      stub_const("Advisories::Import::Changed::LIMIT", 0)
      import_advisories(usn(fixed: "1.35+dfsg-4ubuntu0.2", modified: "2026-12-02T00:00:00Z"))
      stamp = AdvisoryImport.newest_succeeded_id
      expect(AdvisoryImport.find(stamp).counts["all_changed"]).to eq([ "Ubuntu:26.04:LTS" ])
      VulnerabilityMatcher::Chunks.restamp!(stamp)
      expect(ChunkEvaluation.distinct.pluck(:ecosystem, :advisory_import_id)).to contain_exactly([ "Debian:13", stamp ], [ "Ubuntu:26.04:LTS", old ])
    end
  end
end
