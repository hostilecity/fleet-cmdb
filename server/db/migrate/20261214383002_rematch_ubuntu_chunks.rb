# UB-MATCH (#383): two things change how a Ubuntu chunk is matched, and chunk verdicts are kept until an import changes
# their sources' advisories:
# - Ubuntu's signed kernel images (source linux-signed) are matched as linux (config/signed_sources.yml's new Ubuntu
#   row), so the running kernel's image gets its findings;
# - each verdict keeps the Ubuntu Pro fix its advisory names (chunk_matches.pro_fixed_version and pro_pocket, added by
#   20261214383001), which every verdict stored before reads as none.
#
# So this queues a re-match of every chunk evaluated for a profile reading Ubuntu:26.04:LTS (scope "all" for that
# ecosystem: the standard profile and the Pro ones), then of the hosts on sets holding them, in the background on the
# evaluation queue, shown on the Data sources page. No Debian chunk or host is touched. Nothing is queued when no
# Ubuntu chunk has been matched yet (the first match uses the new code). Its pockets read NULL until the next import of
# the Pro records refills them (Advisories::Import#pockets_changed), whose run re-matches those sources again.
# docs/operations/upgrades.md says what operators see.
class RematchUbuntuChunks < ActiveRecord::Migration[8.1]
  ECOSYSTEM = "Ubuntu:26.04:LTS".freeze

  def up
    profiles = Ecosystems.readers(ECOSYSTEM).map(&:first)
    return unless ChunkEvaluation.where(ecosystem: profiles).exists?

    EvaluationRun.after_commit_start("advisories", { "packages" => {}, "all" => [ ECOSYSTEM ], "reason" => "matching" })
  end

  def down
    # Nothing to undo: matching again after a rollback is the next import's (or bin/rails vulnerabilities:match).
  end
end
