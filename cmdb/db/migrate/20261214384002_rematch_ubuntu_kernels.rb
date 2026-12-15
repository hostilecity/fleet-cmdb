# UB-KERNEL (#384): config/triage_applicability.yml gains the Ubuntu family, so a Ubuntu host's kernel packages are
# triaged by I1, I2, K1 and K2, its modules packages as companions of their release's image, and its evaluation gets
# kernel_not_matched (20261214384001). Rule I2 is part of each chunk verdict's base, and the kernel rules and the
# caveat are written by the host's transitions, so this queues a re-match of every chunk evaluated for a profile
# reading Ubuntu:26.04:LTS, then of the hosts on sets holding them, in the background on the evaluation queue and shown
# on the Data sources page, as 20261214383002 does. No Debian chunk or host is touched: Debian's rows of the file are
# unchanged. Nothing is queued when no Ubuntu chunk has been matched yet (the first match uses the new table).
class RematchUbuntuKernels < ActiveRecord::Migration[8.1]
  ECOSYSTEM = "Ubuntu:26.04:LTS".freeze

  def up
    profiles = Ecosystems.readers(ECOSYSTEM).map(&:first)
    return unless ChunkEvaluation.where(ecosystem: profiles).exists?

    EvaluationRun.after_commit_start("advisories", { "packages" => {}, "all" => [ ECOSYSTEM ], "reason" => "matching" })
  end

  def down
    # Nothing to undo: after a rollback, the older code triages Ubuntu hosts without kernel rules at their next match.
  end
end
