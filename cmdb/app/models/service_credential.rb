# A service credential for the operator API (OP-CREDS #346, ADR 0033, FR-S.6): a named secret a provisioning tool sends
# as `Authorization: Bearer <key_id>.<secret>` to /api/operator/v1. Only a SHA-256 digest of the secret is stored (as
# agent credentials, FR-S.1); the plaintext is returned once, by ServiceCredential.issue!, and shown once. The key id
# starts with "svc_", so logs and secret scanners can tell it from an agent credential.
#
# Scopes and expiry are fixed at creation; nothing about a credential is edited later. It is revoked, or replaced
# (ServiceCredentials::Replace), never deleted. created_by_operator is nil for one the rake task made ("command line").
#
# Replace links the old credential and its successor both ways (replaced_by, replaced_from) and moves the old one's hosts
# to the successor in batches afterwards (ServiceCredentials::HostMove). So a host belongs to a lineage: a credential
# manages the hosts that it or any credential it replaced, directly or not, created (#managed_hosts). The successor
# therefore manages every host at once, moved or not, and a replaced credential (revoked in the same transaction)
# manages none.
class ServiceCredential < ApplicationRecord
  # No scope implies another (ADR 0033). hosts:reenroll is the high-risk one: it can take over the identity of the
  # credential's own active hosts if it leaks.
  SCOPES = %w[hosts:preregister hosts:read compliance:read hosts:reenroll hosts:retire].freeze
  HIGH_RISK_SCOPES = %w[hosts:reenroll].freeze
  # The only expiries accepted, chosen at creation (owner, 2026-12-04). nil: never expires.
  EXPIRIES = { "90d" => 90.days, "1y" => 1.year, "never" => nil }.freeze
  DEFAULT_EXPIRY = "90d".freeze
  # Within this long of expiry, the list row and a dashboard notice warn that the tool will stop working.
  EXPIRY_WARNING = 14.days
  NAME_MAX = 100
  KEY_PREFIX = "svc_".freeze
  BEARER = /\ABearer (svc_[A-Za-z0-9]{20})\.([A-Za-z0-9_-]{43})\z/
  # Compared against when the key id is unknown, so an unknown key takes as long as a wrong secret.
  UNKNOWN_KEY_DIGEST = AgentApi.digest("unknown service credential")
  # last_used_at is written at most this often (as agent credentials), or at once from a new address.
  LAST_USED_RESOLUTION = AgentCredential::LAST_USED_RESOLUTION

  Issued = Data.define(:record, :plaintext) do
    def inspect = "#<ServiceCredential::Issued key_id=#{record.key_id} [FILTERED]>"
    alias_method :to_s, :inspect
  end

  belongs_to :created_by_operator, class_name: "Operator", optional: true
  belongs_to :replaced_from, class_name: "ServiceCredential", optional: true
  belongs_to :replaced_by, class_name: "ServiceCredential", optional: true
  has_many :created_hosts, class_name: "Host", foreign_key: :created_by_service_credential_id, inverse_of: :created_by_service_credential, dependent: nil

  validates :name, presence: true, length: { maximum: NAME_MAX }
  validate :name_is_printable
  validate :scopes_are_known
  validates :key_id, format: { with: /\Asvc_[A-Za-z0-9]{20}\z/ }

  scope :active, ->(now = Time.current) { where(revoked_at: nil).where("service_credentials.expires_at IS NULL OR service_credentials.expires_at > ?", now) }
  # Active and expiring within EXPIRY_WARNING: the dashboard's notice.
  scope :expiring_soon, ->(now = Time.current) { where(revoked_at: nil, expires_at: (now + 1.second)..(now + EXPIRY_WARNING)) }

  # A new credential and its plaintext, shown once by the caller. The name is stripped and squished; expiry is a key of
  # EXPIRIES. Raises ActiveRecord::RecordInvalid for a bad name or scopes, ArgumentError for any other expiry.
  def self.issue!(name:, scopes:, expiry:, created_by:, replaced_from: nil, now: Time.current)
    key_id = "#{KEY_PREFIX}#{SecureRandom.alphanumeric(20)}"
    secret = SecureRandom.urlsafe_base64(32) # 256 bits, 43 characters
    record = create!(name: name.to_s.squish, scopes: Array(scopes).map(&:to_s).uniq.sort_by { |scope| SCOPES.index(scope) || SCOPES.size },
                     key_id:, secret_digest: AgentApi.digest(secret), expires_at: expires_at_for(expiry, now),
                     created_by_operator: created_by, replaced_from:)
    Issued.new(record:, plaintext: "#{key_id}.#{secret}")
  end

  def self.expires_at_for(expiry, now = Time.current)
    raise ArgumentError, "expiry must be one of #{EXPIRIES.keys.join(', ')}" unless EXPIRIES.key?(expiry.to_s)

    duration = EXPIRIES.fetch(expiry.to_s)
    duration && now + duration
  end

  # The usable credential for an `Authorization: Bearer <key_id>.<secret>` header, or nil. Missing, malformed, unknown,
  # wrong, expired, and revoked credentials are indistinguishable to the caller. The secret is compared in constant time,
  # against a dummy digest when the key id is unknown, so timing does not reveal which key ids exist. Nothing is locked.
  def self.authenticate(authorization, now: Time.current)
    match = BEARER.match(authorization.to_s) or return nil

    key_id, secret = match.captures
    credential = find_by(key_id:)
    matches = ActiveSupport::SecurityUtils.secure_compare(AgentApi.digest(secret), credential&.secret_digest || UNKNOWN_KEY_DIGEST)
    credential if matches && credential.usable?(now)
  end

  # The key id of a well-formed Authorization header, read without the database, or nil.
  def self.key_id_from(authorization) = BEARER.match(authorization.to_s)&.captures&.first

  def audit_actor_type = "service_credential"

  def revoked? = revoked_at.present?

  def expired?(now = Time.current) = expires_at.present? && expires_at <= now

  def usable?(now = Time.current) = !revoked? && !expired?(now)

  # "active", "expired", or "revoked" (revoked wins: it was a deliberate act).
  def state(now = Time.current)
    if revoked? then "revoked"
    elsif expired?(now) then "expired"
    else "active"
    end
  end

  def never_expires? = expires_at.nil?

  def expiring_soon?(now = Time.current) = usable?(now) && expires_at.present? && expires_at <= now + EXPIRY_WARNING

  # Whole days left, rounded up, so a credential expiring in 2 hours shows "expires in 1 day".
  def days_left(now = Time.current) = expires_at && ((expires_at - now) / 1.day).ceil

  def scope?(scope) = scopes.include?(scope.to_s)

  def high_risk? = scopes.intersect?(HIGH_RISK_SCOPES)

  # Who made it, as the dashboard and the audit log show it.
  def created_by_label = created_by_operator ? created_by_operator.email : "command line"

  # Its id and those of every credential it replaced, directly or not, newest first: one recursive query over a chain
  # that grows by one per replace.
  def lineage_ids
    self.class.connection.select_values(self.class.sanitize_sql_array([ <<~SQL.squish, id ])).map(&:to_i)
      WITH RECURSIVE lineage(id, replaced_from_id, depth) AS (
        SELECT id, replaced_from_id, 0 FROM service_credentials WHERE id = ?
        UNION ALL
        SELECT s.id, s.replaced_from_id, l.depth + 1 FROM service_credentials s JOIN lineage l ON s.id = l.replaced_from_id
      ) SELECT id FROM lineage ORDER BY depth
    SQL
  end

  # The hosts it may act on (ADR 0033 "Own hosts only"): those its lineage created, moved to it yet or not. None for a
  # credential that was replaced, whatever its hosts' column still says mid-move. Every operator API write on an existing
  # host finds the host here, under the credential's share lock (OperatorApi::Write).
  def managed_hosts
    return Host.none if replaced_by_id

    Host.where(created_by_service_credential_id: lineage_ids)
  end

  # Whether hosts from the credentials it replaced are still being moved to it.
  def moving_hosts? = replaced_from_id.present? && host_move_finished_at.nil? && replaced_by_id.nil?

  # The never-enrolled pending hosts it manages: those count against FLEET_OPERATOR_API_MAX_PENDING_HOSTS. A pending host
  # that has ever had an agent credential is mid re-enrollment, not new, and does not count.
  def never_enrolled_pending_hosts
    managed_hosts.where(enrollment_state: "pending").where.not(AgentCredential.where("agent_credentials.host_id = hosts.id").arel.exists)
  end

  # Whether it may pre-register another host (OP-S02): below the cap of never-enrolled pending hosts.
  def pending_host_cap_reached?(limit = OperatorApi.config.max_pending_hosts) = never_enrolled_pending_hosts.limit(limit).count >= limit

  # Revokes it at once, in the caller's transaction (an audit entry must be written in the same one).
  def revoke!(now = Time.current)
    update!(revoked_at: now) unless revoked?
  end

  # Records when and from where it was last used: at most every LAST_USED_RESOLUTION, or at once when the address
  # differs from the stored one, so a new source shows immediately (OP-S01). One conditional UPDATE, never inside the
  # request's transaction: two writes by one credential each hold its row FOR SHARE, and would deadlock if both then
  # updated it. Not audited. Returns whether a row was written.
  def record_use!(address, now = Time.current)
    address = address.to_s.first(45).presence
    written = self.class.where(id:)
                  .where("last_used_at IS NULL OR last_used_at < ? OR last_used_from IS DISTINCT FROM ?", now - LAST_USED_RESOLUTION, address)
                  .update_all(last_used_at: now, last_used_from: address)
    written.positive?
  end

  # The credential's row, locked FOR SHARE, if it is still usable; otherwise nil. Every operator API write takes this
  # first, in its transaction, before any host lock or the hostname lock, and replace takes the same row FOR UPDATE, so a
  # write by an old credential either commits before a replace or finds it revoked (OP-CREDS "Lock order").
  def self.lock_for_write(id, now: Time.current)
    credential = lock("FOR SHARE").find_by(id:)
    credential if credential&.usable?(now)
  end

  private

  def name_is_printable
    errors.add(:name, "must be printable text, without control characters") if name.to_s.match?(/[[:cntrl:]]/)
  end

  def scopes_are_known
    if scopes.blank? then errors.add(:scopes, "must include at least one scope")
    elsif (unknown = scopes - SCOPES).any? then errors.add(:scopes, "has an unknown scope: #{unknown.first.to_s.truncate(40)}")
    end
  end
end
