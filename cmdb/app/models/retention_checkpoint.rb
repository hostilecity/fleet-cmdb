# Where a retention job carries on from (#320, review of #330 S3): one row per job, holding the key up to which every
# row is settled. Retention::RemovedFindings is the only one.
class RetentionCheckpoint < ApplicationRecord
  self.primary_key = "name"

  # [position_at, position_id], or nil when the job has none (it then starts from the beginning).
  def self.position(name) = where(name:).pick(:position_at, :position_id)

  def self.move!(name, at, id)
    upsert({ name:, position_at: at, position_id: id, updated_at: Time.current }, unique_by: :name, record_timestamps: false)
  end
end
