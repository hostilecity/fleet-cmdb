# That a chunk is matched for an ecosystem (#196, ADR 0028 decision 7): against the advisory data as of
# advisory_import_id (the newest succeeded import when the match read it), with the package and advisory pairs whose
# versions dpkg could not parse. Written only by VulnerabilityMatcher::Chunks and EvaluationRun::Advisories.
#
# verdicts_version (#273): a number from its own sequence, drawn when the chunk's verdicts or not-evaluated list were
# first written or last written differently (0: not since the upgrade that added it). An advisory import's run takes a
# bound from the same sequence before its data commits (next_version), so a chunk changed by any match that saw that
# data has a larger number.
class ChunkEvaluation < ApplicationRecord
  self.primary_key = %i[package_chunk_id ecosystem]

  VERSION_SEQUENCE = "chunk_evaluations_verdicts_version_seq".freeze

  # The next number of the sequence. Sequences are not transactional, so a number drawn later is larger, whichever
  # transaction draws it and whether or not it commits.
  def self.next_version = connection.select_value("SELECT nextval('#{VERSION_SEQUENCE}')").to_i

  belongs_to :package_chunk
end
