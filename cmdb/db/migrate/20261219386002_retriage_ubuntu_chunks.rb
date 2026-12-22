# UB-TRIAGE-RULES (#386): a Ubuntu verdict's base now reads Ubuntu's triage (F2, I3, I4, N3, L4 from the pockets its
# profile installs from), and a Pro fix the host cannot install is N3 with the finding's pro_fix flag (20261219386001).
# The base is part of each chunk verdict, and the flag is written by the host's transitions, so this queues a re-match
# of every chunk evaluated for a profile reading Ubuntu:26.04:LTS, then of the hosts on sets holding them, in the
# background on the evaluation queue and shown on the Data sources page, as 20261214383002 and 20261214384002 do. No
# Debian chunk or host is touched: Debian's rules read what they read before. Nothing is queued when no Ubuntu chunk has
# been matched yet (the first match uses the new rules).
class RetriageUbuntuChunks < ActiveRecord::Migration[8.1]
  ECOSYSTEM = "Ubuntu:26.04:LTS".freeze

  def up
    profiles = Ecosystems.readers(ECOSYSTEM).map(&:first)
    return unless ChunkEvaluation.where(ecosystem: profiles).exists?

    EvaluationRun.after_commit_start("advisories", { "packages" => {}, "all" => [ ECOSYSTEM ], "reason" => "matching" })
  end

  def down
    # Nothing to undo: after a rollback, the older code reuses the bases stored on the chunks, and applies its own rules to
    # a chunk only once the chunk itself is matched or re-triaged again.
  end
end
