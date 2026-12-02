# Where Retention::RemovedFindings (#320) carries on from (review of #330, S3): the key (resolved_at, id) up to which
# every finding of a removed package was either deleted or is kept for good. The ones kept for good are those an
# operator decision names; decisions are never deleted, and a finding resolved again gets a new resolved_at, so a row
# behind the key never becomes due. Without it each run read every kept row again first, and they only grow.
# One row per job (name), so a later job can keep its own.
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
