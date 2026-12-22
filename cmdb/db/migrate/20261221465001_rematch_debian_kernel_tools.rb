# Debian's bpftool and usbip are compared at their linux source's version (#465, config/signed_sources.yml's new Debian
# row). Chunk verdicts are kept until an import changes their sources' advisories, so this queues a background re-match of
# linux for Debian's profiles only, shown on the Data sources page: a bpftool finding wrongly resolved as fixed reopens,
# and a usbip finding whose fix is installed resolves.
#
# Every Debian host with a signed kernel holds linux, but only bpftool's and usbip's verdicts can change. So the run
# carries a bound, as an import's does (ADR 0034): the chunks holding linux are matched again, then only the hosts on sets
# holding a chunk whose verdicts changed. The bound is drawn before any chunk is matched with the new row. No Ubuntu
# chunk or host is touched. Nothing is queued when no Debian chunk has been matched yet.
class RematchDebianKernelTools < ActiveRecord::Migration[8.1]
  def up
    profiles = Ecosystems.supported.select { |ecosystem| Ecosystems.family(ecosystem) == "Debian" }
    return unless ChunkEvaluation.where(ecosystem: profiles).exists?

    packages = profiles.to_h { |profile| [ profile, [ "linux" ] ] }
    EvaluationRun.after_commit_start("advisories", { "packages" => packages, "reason" => "matching", "changed_after" => ChunkEvaluation.next_version })
  end

  def down
    # Nothing to undo: matching again after a rollback is bin/rails vulnerabilities:rematch SOURCES=linux PROFILE=Debian:13.
  end
end
