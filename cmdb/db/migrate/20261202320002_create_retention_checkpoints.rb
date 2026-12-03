# Where Retention::RemovedFindings (#320) carries on from (review of #330, S3): the key (resolved_at, id) up to which
# every finding of a removed package is deleted. A finding resolved again gets a new resolved_at, newer than any
# cutoff, so nothing appears behind the key, and a run does not walk the dead index entries of the rows earlier runs
# deleted. One row per job (name), so a later job can keep its own.
class CreateRetentionCheckpoints < ActiveRecord::Migration[8.1]
  def change
    create_table :retention_checkpoints, id: false do |t|
      t.string :name, limit: 64, null: false, primary_key: true
      t.datetime :position_at, null: false
      t.bigint :position_id, null: false
      t.datetime :updated_at, null: false
    end
  end
end
