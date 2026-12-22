require "rails_helper"

# An import's run re-matches only the hosts on sets holding a chunk whose verdicts changed (#273), so a kernel
# advisory import that changes nothing a host's findings read reaches no host. Package names and versions are a
# Debian 13 amd64 host's (the running kernel's signed image linux-image-6.12.48+deb13-amd64 6.12.48-1 from
# linux-signed-amd64, as #270 maps it); the advisory ids are made up.
RSpec.describe "An import's run re-matches only the hosts whose chunk verdicts changed (#273)" do # rubocop:disable RSpec/DescribeClass
  include ActiveJob::TestHelper

  let(:image) { [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ] }
  let(:meta) { [ "linux-image-amd64", "6.12.48-1", "linux-signed-amd64" ] }
  let(:newer_image) { [ "linux-image-6.12.90+deb13-amd64", "6.12.90-1", "linux-signed-amd64" ] }
  let(:newer_meta) { [ "linux-image-amd64", "6.12.90-1", "linux-signed-amd64" ] }

  # Two hosts on different sets that share the kernel's chunk, one on a newer kernel the fix is already in, and one
  # with no kernel package.
  let!(:hosts) do
    perform_enqueued_jobs do
      import_advisories(kernel_cve(fixed: "6.12.88-1"), osv_record(id: "DSA-0-1", package: "vim", fixed: "2:9.1-2"))
      { first: debian_host(packages: [ image, meta, [ "openssl", "3.5.0-1", "openssl" ] ]),
        second: debian_host(packages: [ image, meta, [ "curl", "8.14.1-1", "curl" ] ]),
        fixed: debian_host(packages: [ newer_image, newer_meta ]),
        other: debian_host(packages: [ [ "vim", "2:9.1-1", "vim" ] ]) }
    end
  end

  before { clear_enqueued_jobs }

  def kernel_cve(fixed:, modified: "2026-10-20T08:00:00Z", **) = osv_record(id: "DEBIAN-CVE-2026-91001", package: "linux", fixed:, modified:, **)

  def kernel_chunk = PackageChunkEntry.where(name: image[0]).pluck(:package_chunk_id).uniq.sole

  def run_of_last_import = EvaluationRun.where(kind: "advisories").order(:id).last

  # The import's run, prepared and split, then its batches.
  def import_and_run(*records)
    import_advisories(*records)
    run = run_of_last_import
    perform_evaluation_jobs
    run.reload
  end

  def fixed_versions(host) = VulnerabilityFinding.with_details.where(host:).active.order(:package).pluck(:package, :fixed_version)

  def everything = VulnerabilityFinding.with_details.order(:host_id, :advisory_id, :package).pluck(:host_id, :advisory_id, :package, :state, :resolution, :fixed_version)

  def matched_hosts
    seen = []
    allow(VulnerabilityMatcher).to receive(:match!).and_wrap_original { |original, ids, **options| seen.concat(ids) && original.call(ids, **options) }
    seen
  end

  it "shares the kernel's chunk between the first two hosts, as the specs below need" do
    expect(PackageStore.chunk_ids_of(HostPackageSet.find_by!(host: hosts[:first]).package_set_id) &
           PackageStore.chunk_ids_of(HostPackageSet.find_by!(host: hosts[:second]).package_set_id)).to eq([ kernel_chunk ])
    expect(HostPackageSet.where(host: [ hosts[:first], hosts[:second] ]).distinct.count(:package_set_id)).to eq(2)
  end

  it "re-matches no host for an import that changes only an advisory's text and aliases, where the rule before #273 re-matched every kernel host" do
    seen = matched_hosts
    before = everything
    run = import_and_run(kernel_cve(fixed: "6.12.88-1", modified: "2026-10-21T00:00:00Z", summary: "A clearer summary", aliases: [ "CVE-2026-91001" ]))
    expect(run).to have_attributes(state: "finished", host_count: 0, scope: include("packages" => { "Debian:13" => [ "linux" ] }))
    expect(seen).to be_empty
    expect(everything).to eq(before)
    expect(ChunkEvaluation.where(package_chunk_id: kernel_chunk).pick(:advisory_import_id)).to eq(AdvisoryImport.newest_succeeded_id) # matched again
    old_rule = EvaluationRun::Advisories.new(run.scope.except("changed_after"))
    expect(old_rule.hosts.pluck(:id)).to contain_exactly(hosts[:first].id, hosts[:second].id, hosts[:fixed].id)
    expect { VulnerabilityMatcher.match_again! }.not_to(change { everything })
  end

  it "re-matches only the hosts on chunks whose verdicts changed: a moved fix reaches the affected kernel, not the one past it" do
    seen = matched_hosts
    run = import_and_run(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z"))
    expect(run).to have_attributes(state: "finished", host_count: 2)
    expect(seen).to contain_exactly(hosts[:first].id, hosts[:second].id)
    expect(fixed_versions(hosts[:first])).to eq([ [ image[0], "6.12.80-1" ], [ "linux-image-amd64", "6.12.80-1" ] ])
    expect(fixed_versions(hosts[:second])).to eq(fixed_versions(hosts[:first]))

    # A new advisory fixed before the running kernel: no verdict anywhere, no host.
    run = import_and_run(osv_record(id: "DEBIAN-CVE-2026-91003", package: "linux", fixed: "6.12.43-1"))
    expect(run.host_count).to eq(0)
    # One that affects every kernel here: every kernel host.
    run = import_and_run(osv_record(id: "DEBIAN-CVE-2026-91002", package: "linux", fixed: nil))
    expect(run.host_count).to eq(3)
    expect { VulnerabilityMatcher.match_again! }.not_to(change { everything })
  end

  it "re-matches the hosts on a chunk a host's own report matched against the new data before the run got to it" do
    import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z"))
    run = run_of_last_import
    VulnerabilityMatcher.match!([ hosts[:first].id ]) # its own job, between the import and the run: the chunk is stale, so matched
    expect(fixed_versions(hosts[:first]).first.last).to eq("6.12.80-1")
    expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.88-1") # not yet

    perform_evaluation_jobs # the run matches the chunk again, finds it as the report left it, and still batches its hosts
    expect(run.reload).to have_attributes(state: "finished", host_count: 2)
    expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.80-1")
  end

  it "re-matches the hosts on a chunk a match changed with a stamp it read before the import committed" do
    older = AdvisoryImport.newest_succeeded_id
    import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z"))
    run = run_of_last_import
    # A report's match that read the stamp before the import committed, and the advisory data after it.
    VulnerabilityMatcher::Chunks.ensure!([ kernel_chunk ], "Debian:13", stamp: older, force: true)
    expect(ChunkEvaluation.find_by!(package_chunk_id: kernel_chunk)).to have_attributes(advisory_import_id: older, verdicts_version: be > run.scope["changed_after"])
    perform_evaluation_jobs
    expect(run.reload.host_count).to eq(2)
    expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.80-1")
  end

  it "resolves a withdrawn advisory's findings: its verdicts go, so their hosts are re-matched" do
    run = import_and_run(kernel_cve(fixed: "6.12.88-1", modified: "2026-10-22T00:00:00Z", withdrawn: "2026-10-22T00:00:00Z"))
    expect(run.host_count).to eq(2)
    expect(VulnerabilityFinding.where(host: [ hosts[:first], hosts[:second] ]).pluck(:state, :resolution).uniq).to eq([ %w[resolved withdrawn] ])
  end

  it "takes the lowest bound of the runs it supersedes, so a chunk a superseded import's data changed is still covered" do
    import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z"))
    first = run_of_last_import
    VulnerabilityMatcher.match!([ hosts[:first].id ]) # its own job changes the chunk before either run prepares
    import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-22T00:00:00Z", summary: "Text only"))
    second = run_of_last_import
    expect(second.scope["changed_after"]).to be > ChunkEvaluation.find_by!(package_chunk_id: kernel_chunk).verdicts_version
    expect(second.work.covers?(first.work)).to be(true)

    second.fan_out!
    expect(first.reload).to have_attributes(state: "superseded", superseded_by_id: second.id)
    expect(second.reload.scope["changed_after"]).to eq(first.scope["changed_after"])
    perform_evaluation_jobs
    expect(second.reload).to have_attributes(state: "finished", host_count: 2)
    expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.80-1")
  end

  it "leaves a covered run with a lower bound to run when it shows up only after this run split (review of #332, P2)" do
    debian_host(packages: [ [ "vim", "2:9.1-1", "vim" ] ]) # its snapshot job never runs here: never evaluated, so the later run has a batch left
    import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z"))
    first = run_of_last_import
    VulnerabilityMatcher.match!([ hosts[:first].id ]) # its own job changes the chunk before either run prepares
    first.update_columns(state: "finished") # not visible yet, as when its row commits after a higher id's
    import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-22T00:00:00Z", summary: "Text only"))
    second = run_of_last_import
    second.fan_out!
    expect(second.reload).to have_attributes(state: "running", host_count: 1) # only the host never evaluated

    first.update_columns(state: "queued")
    second.fan_out! # again (a resume, a retry, or a second fan-out): its hosts are fixed, so it cannot take the lower bound
    expect(first.reload).to have_attributes(state: "queued", superseded_by_id: nil)
    perform_evaluation_jobs
    expect(first.reload).to have_attributes(state: "finished", host_count: 3)
    expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.80-1")
    expect(second.work.covers_after_split?(EvaluationRun::Advisories.new(second.scope.merge("changed_after" => second.scope["changed_after"] + 1)))).to be(true)
    matching = EvaluationRun::Advisories.new(EvaluationRun::Advisories.matching_scope(%w[linux]))
    expect(second.work.covers_after_split?(matching)).to be(false)
    expect(matching.covers_after_split?(second.work)).to be(true)
  end

  it "supersedes a failed re-match without a bound, splitting under the rule from before #273, so Data sources clears (review of #332, P1)" do
    # A Debian-only re-match: one naming linux in every profile spans both families, which no import supersedes (UB-MATCH).
    failed = EvaluationRun.create!(kind: "advisories", scope: EvaluationRun::Advisories.matching_scope(%w[linux], profile: "Debian:13"), state: "failed",
                                   finished_at: Time.current)
    expect(EvaluationRun.shown_for_advisories).to eq(failed)
    run = import_and_run(kernel_cve(fixed: "6.12.88-1", modified: "2026-10-21T00:00:00Z", summary: "Text only"))
    expect(failed.reload).to have_attributes(state: "superseded", superseded_by_id: run.id)
    expect(run).to have_attributes(state: "finished", host_count: 3) # every kernel host, as the failed run would have
    expect(run.scope).not_to have_key("changed_after")
    expect(EvaluationRun.shown_for_advisories).to be_nil
    bounded = EvaluationRun::Advisories.new("packages" => { "Debian:13" => %w[linux] }, "changed_after" => 5)
    expect(bounded.absorb_bounds([ EvaluationRun::Advisories.new("packages" => { "Debian:13" => %w[linux] }, "changed_after" => 3) ])).to eq(3)
    expect(bounded.absorb_bounds([ EvaluationRun::Advisories.new(failed.scope) ])).to be_nil
  end

  it "draws the run's bound inside the import's transaction, before a match that runs as soon as it commits (review of #332, M5)" do
    ApplicationRecord.transaction do
      ActiveRecord.after_all_transactions_commit { VulnerabilityMatcher.match!([ hosts[:first].id ]) } # first in line after the commit
      import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z"))
    end
    run = run_of_last_import
    expect(fixed_versions(hosts[:first]).first.last).to eq("6.12.80-1") # matched before the run existed
    expect(ChunkEvaluation.find_by!(package_chunk_id: kernel_chunk).verdicts_version).to be > run.scope["changed_after"]
    perform_evaluation_jobs
    expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.80-1")
  end

  it "draws a changed chunk's number after its match read the data, not before (review of #332, M4)" do
    imported = false
    allow(VulnerabilityMatcher::Chunks).to receive(:verdicts).and_wrap_original do |original, *args|
      unless imported
        imported = true
        import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z")) # lands as this match is about to read
      end
      original.call(*args)
    end
    VulnerabilityMatcher::Chunks.ensure!([ kernel_chunk ], "Debian:13", force: true)
    run = run_of_last_import
    expect(ChunkMatch.where(package_chunk_id: kernel_chunk).pluck(:fixed_version).uniq).to eq([ "6.12.80-1" ]) # it read the new data
    expect(ChunkEvaluation.find_by!(package_chunk_id: kernel_chunk).verdicts_version).to be > run.scope["changed_after"]
    perform_evaluation_jobs
    expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.80-1")
  end

  it "re-matches a host by the set its findings were last moved from, and keeps the run's sets only while it runs" do
    import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z"))
    run = run_of_last_import
    run.fan_out! # prepared and split: its sets recorded, its batches queued
    sets = AdvisoryRunSet.where(evaluation_run_id: run.id).pluck(:package_set_id)
    expect(sets).to match_array(HostPackageSet.where(host: [ hosts[:first], hosts[:second] ]).pluck(:package_set_id))
    HostPackageSet.where(host: hosts[:second]).update_all(package_set_id: HostPackageSet.find_by!(host: hosts[:other]).package_set_id)
    work = run.reload.work
    expect(work.hosts.pluck(:id)).to contain_exactly(hosts[:first].id, hosts[:second].id)
    expect(work.hosts(hosts[:second].id..hosts[:second].id).pluck(:id)).to eq([ hosts[:second].id ])
    expect(work.hosts(hosts[:fixed].id..hosts[:other].id).pluck(:id)).to eq([])
    perform_evaluation_jobs
    expect(run.reload.state).to eq("finished")
    expect(AdvisoryRunSet.where(evaluation_run_id: run.id)).to be_empty
  end

  describe "a failed run's sets (review of #332)" do
    before { stub_const("EvaluationRun::BATCH_SIZE", 1) } # a batch a host

    # An import's run that split, recorded its sets, and failed before any batch ran.
    def failed_split_run
      import_advisories(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-21T00:00:00Z"))
      run = run_of_last_import
      run.fan_out!
      clear_enqueued_jobs # its batches never run
      run.with_lock { run.fail_locked!(failure: "stopped") }
      expect(AdvisoryRunSet.where(evaluation_run_id: run.id).count).to eq(2)
      run
    end

    it "keeps them for its retry, whose remaining batches find their hosts only through them" do
      run = failed_split_run
      EvaluationRun.retry!(run)
      perform_evaluation_jobs
      expect(run.reload).to have_attributes(state: "finished", batches_done: 2, hosts_done: 2)
      expect(fixed_versions(hosts[:first]).first.last).to eq("6.12.80-1")
      expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.80-1")
      expect(AdvisoryRunSet.where(evaluation_run_id: run.id)).to be_empty
    end

    it "drops them when a later import's run supersedes it" do
      failed = failed_split_run
      run = import_and_run(kernel_cve(fixed: "6.12.80-1", modified: "2026-10-22T00:00:00Z", summary: "Text only"))
      expect(failed.reload).to have_attributes(state: "superseded", superseded_by_id: run.id)
      expect(run).to have_attributes(state: "finished", host_count: 2, scope: include("changed_after" => failed.scope["changed_after"]))
      expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.80-1")
      expect(AdvisoryRunSet.where(evaluation_run_id: [ failed.id, run.id ])).to be_empty
    end
  end

  describe "backports (#274)" do
    let(:calibre) { [ "calibre", "8.16.2+ds+~0.10.5-3~bpo13+1", "calibre" ] }

    def record(id, trixie:, forky:, package:, **extra)
      affected = { "Debian:13" => trixie, "Debian:14" => forky }.reject { |_, fixed| fixed == :absent }.map do |ecosystem, fixed|
        osv_record(id:, package:, fixed:, ecosystem:)["affected"].first
      end
      osv_record(id:, **extra).merge("affected" => affected)
    end

    it "re-matches a kept finding's host when forky's data for its source arrives, and resolves it, and no host for a change only forky's kernel data has" do
      host = perform_enqueued_jobs { debian_host(packages: [ calibre ]) }
      perform_evaluation_jobs do
        import_advisories(record("DEBIAN-CVE-2026-26064", trixie: nil, forky: :absent, package: "calibre"),
                          record("DEBIAN-CVE-2025-39748", trixie: "6.12.43-1", forky: "6.16.3-1", package: "linux"),
                          kernel_cve(fixed: "6.12.88-1"), osv_record(id: "DSA-0-1", package: "vim", fixed: "2:9.1-2"), full: true, origin: "feed")
      end
      run = import_and_run(record("DEBIAN-CVE-2026-26064", trixie: "8.5.0+ds-1+deb13u2", forky: :absent, package: "calibre", modified: "2026-11-01T00:00:00Z"))
      expect(run.host_count).to eq(1) # the verdict became keep_only
      finding = -> { VulnerabilityFinding.with_details.joins(:advisory).find_by!(host:, package: "calibre", advisories: { advisory_id: "DEBIAN-CVE-2026-26064" }) }
      expect(finding.call).to have_attributes(state: "open", kept: true)

      seen = matched_hosts
      run = import_and_run(record("DEBIAN-CVE-2026-91012", trixie: :absent, forky: "9.3.0+ds+~0.10.5-1", package: "calibre"))
      expect(run.scope["packages"]).to eq("Debian:14" => [ "calibre" ])
      expect(seen).to eq([ host.id ])
      expect(finding.call).to have_attributes(state: "resolved", resolution: "not_affected") # and forky's own advisory opens its finding

      run = import_and_run(record("DEBIAN-CVE-2026-91013", trixie: :absent, forky: "7.0.1-1", package: "linux")) # no backport kernel here
      expect(run.host_count).to eq(0)
    end
  end

  describe "killed at every point of its preparation (#295)" do
    include PreparationKills

    before do
      stub_const("EvaluationRun::BATCH_SIZE", 1)
      stub_const("EvaluationRun::Advisories::MATCH_PAGE", 1) # a checkpoint a chunk
      stub_const("VulnerabilityMatcher::Chunks::BATCH", 1)
    end

    # A fix moved each time: the kernel's chunk changes (the first two hosts), the newer kernel's does not.
    def move_fix(n)
      import_advisories(kernel_cve(fixed: "6.12.#{80 - n}-1", modified: (Time.utc(2026, 10, 21) + n.hours).iso8601))
      run_of_last_import
    end

    it "batches exactly the hosts whose verdicts changed whichever point it is killed at, a kill after the match's commit included" do
      dry = PreparationKills::Killer.new
      kill_with(dry)
      expect(drive_killed(move_fix(0), dry)).to eq(1)
      expect(dry.labels).to include("after match_slice", "after checkpoint match:Debian:13", "after restamp!", "before the batches are queued")
      (1..dry.labels.size).each do |point|
        killer = PreparationKills::Killer.new { |attempt, index, _| attempt == 1 && index == point }
        kill_with(killer)
        run = move_fix(point)
        expect(drive_killed(run, killer)).to eq(2), "killed at #{dry.labels[point - 1]}"
        expect_batched_once(run, 2)
        expect(EvaluationBatch.where(evaluation_run_id: run.id)).to be_empty
        expect(fixed_versions(hosts[:second]).first.last).to eq("6.12.#{80 - point}-1"), "killed at #{dry.labels[point - 1]}"
      end
      expect { VulnerabilityMatcher.match_again! }.not_to(change { everything })
    end
  end
end
