# When a chunk's verdicts last changed (#273): a number from the column's own sequence, drawn by the match that wrote
# them differently, after it read the advisory data. An advisory import's run draws a bound from the same sequence
# inside the import's transaction (VulnerabilityMatchJob.after_import), so every match that saw the new data, whoever
# ran it, has a larger number, and the run re-matches only the hosts on sets holding such a chunk
# (EvaluationRun::Advisories).
#
# Added NOT NULL with a constant default first, which PostgreSQL stores once (no rewrite of a table with a row per
# chunk and ecosystem, about 1.8 million at a million hosts): rows from before the upgrade read 0, "not changed since",
# which is right, since a run started before the upgrade has no bound and uses the old rule. Then the sequence becomes
# the default (no rewrite either), so the column is a bigserial, as schema.rb loads it. The index serves the runs'
# "changed after the bound" reads.
class AddVerdictsVersionToChunkEvaluations < ActiveRecord::Migration[8.1]
  def up
    add_column :chunk_evaluations, :verdicts_version, :bigint, null: false, default: 0
    execute "CREATE SEQUENCE chunk_evaluations_verdicts_version_seq OWNED BY chunk_evaluations.verdicts_version"
    execute "ALTER TABLE chunk_evaluations ALTER COLUMN verdicts_version SET DEFAULT nextval('chunk_evaluations_verdicts_version_seq'::regclass)"
    add_index :chunk_evaluations, :verdicts_version
  end

  def down
    remove_column :chunk_evaluations, :verdicts_version # drops the owned sequence and the index with it
  end
end
