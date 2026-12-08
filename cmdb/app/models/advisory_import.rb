# One advisory import (P2-S10, P2-S13): a file, directory, or archive imported by hand, or a run of the
# scheduled feed refresh. Kept so the dashboard can say how fresh each ecosystem's data is, and what the last
# refresh did. The audit log records each one too.
#
# A file uploaded on the dashboard is imported in the background (P2-D06, owner decision on #129): its row is
# queued when the upload is stored, importing while AdvisoryUploadImportJob reads it, then succeeded or failed.
# finished_at is empty exactly while it is queued or importing.
class AdvisoryImport < ApplicationRecord
  # held_back: a full import the withdrawal guard refused (review of #131). Nothing was stored, as for failed, but
  # it is not a failure: it is not retried, counted as a failed refresh, or shown as a failed job.
  STATES = %w[queued importing succeeded failed held_back].freeze
  IN_PROGRESS = %w[queued importing].freeze
  ORIGINS = %w[feed file].freeze

  belongs_to :operator, optional: true

  validates :state, inclusion: { in: STATES }
  validates :origin, inclusion: { in: ORIGINS }
  # UB-OSV: the advisory feed an import belongs to (Advisories::Feeds); nil while an upload is queued or importing, or
  # for a file with no record of either feed.
  validates :feed, inclusion: { in: Ecosystems::FEEDS }, allow_nil: true
  # A feed refresh always names its feed (a check in the database too); one written without it is Debian's, as every
  # row from before the second feed was.
  before_validation { self.feed ||= "debian" if origin == "feed" }

  scope :succeeded, -> { where(state: "succeeded") }
  scope :finished, -> { where.not(state: IN_PROGRESS) }
  scope :in_progress, -> { where(state: IN_PROGRESS) }
  scope :of_feed, ->(feed) { where(feed: feed.to_s) }
  # Imports that had data for a profile's verdicts ecosystem (Ecosystems.primary; an OSV ecosystem that is no profile is
  # taken as it is): matching treats the profile as having advisory data (P2-S11, ADR 0036 section 3).
  scope :covering, ->(profile) { where("? = ANY (ecosystems)", Ecosystems.primary(profile) || profile) }

  def in_progress? = IN_PROGRESS.include?(state)

  # The imports that changed or may have changed the advisory data: every succeeded one but a feed refresh the server
  # answered "not modified" (AdvisoryFeedRefreshJob#not_modified), which is recorded for freshness, changes nothing,
  # and is written outside the import lock. Only these stamp chunks (review of #240).
  scope :stamping, -> { succeeded.where.not("counts ? 'not_modified'") }

  # The newest stamping import, in the order they committed (imports run one at a time under a lock, and finish inside
  # it): what a chunk's verdicts are stamped with (ChunkEvaluation, ADR 0028 decision 7). By finished_at, not id: an
  # upload's row is created when it is queued, before imports that finish ahead of it.
  def self.newest_succeeded_id = stamping.order(finished_at: :desc, id: :desc).pick(:id)
end
