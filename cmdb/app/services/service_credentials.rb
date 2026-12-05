# Creating, revoking, and replacing service credentials for the operator API (OP-CREDS #346, ADR 0033, FR-S.6). The
# dashboard calls these after the TOTP step-up, with the operator as actor; the rake tasks call them with Audit::SYSTEM.
# Each change and its audit entry commit together. The plaintext secret is returned to the caller, which shows it once;
# it is never stored, logged, or written to an audit entry.
module ServiceCredentials
  class Invalid < StandardError
    attr_reader :errors

    def initialize(errors)
      @errors = errors
      super(errors.values.first)
    end
  end

  # Replace refused, with nothing written: the credential is revoked or expired (only an active one can be replaced).
  class ReplaceRefused < StandardError; end

  module_function

  # A new credential. Returns ServiceCredential::Issued. Raises Invalid with { "name" | "scopes" | "expiry" => message }.
  def create!(name:, scopes:, expiry:, actor:, now: Time.current)
    errors = {}
    errors["expiry"] = "Choose 90 days, 1 year, or never." unless ServiceCredential::EXPIRIES.key?(expiry.to_s)
    probe = ServiceCredential.new(name: name.to_s.squish, scopes: Array(scopes).map(&:to_s), key_id: "#{ServiceCredential::KEY_PREFIX}#{'0' * 20}")
    probe.validate
    errors["name"] = "Name #{probe.errors[:name].first}." if probe.errors[:name].any?
    errors["scopes"] = "Scopes #{probe.errors[:scopes].first}." if probe.errors[:scopes].any?
    raise Invalid, errors if errors.any?

    ServiceCredential.transaction do
      issued = ServiceCredential.issue!(name:, scopes:, expiry:, created_by: operator(actor), now:)
      credential = issued.record
      Audit.record(actor:, action: Audit::Actions::SERVICE_CREDENTIAL_CREATED, target: credential,
                   changes: { "name" => credential.name, "key_id" => credential.key_id, "scopes" => credential.scopes,
                              "expiry" => expiry.to_s, "expires" => ServiceCredentials.expires_text(credential) })
      issued
    end
  end

  # Revokes the credential at once, whatever its expiry. A credential already revoked is left as it is and false is
  # returned (no entry); an expired one is revoked too, so it shows as revoked. Locks the row first, as replace does.
  def revoke!(credential, actor:, now: Time.current)
    ServiceCredential.transaction do
      credential.lock!
      next false if credential.revoked?

      before = credential.state(now)
      credential.revoke!(now)
      Audit.record(actor:, action: Audit::Actions::SERVICE_CREDENTIAL_REVOKED, target: credential,
                   changes: { "name" => credential.name, "key_id" => credential.key_id, "state" => [ before, "revoked" ] })
      true
    end
  end

  # Replace (owner, 2026-12-04; a lineage id, owner 2026-12-04 on the re-check of #349). In one short transaction: the old
  # credential's row FOR UPDATE, a refusal if it is revoked or expired, the old credential revoked, a new credential with
  # the same name, scopes, and lineage and an expiry chosen anew, and one audit entry naming both. No host is touched:
  # hosts record their lineage (hosts.created_by_lineage_id), so the successor manages every one of them from the commit,
  # and the old secret none. Constant time, however many hosts the lineage has.
  #
  # Lock order, so replace and in-flight operator API writes never interleave: the old credential's row FOR UPDATE first.
  # Every operator API write locks its credential row FOR SHARE (OperatorApi::Write) before any host or the hostname
  # lock, and re-checks it under that lock. So a write by the old credential either holds its share lock first, and the
  # replace waits for it to commit (the host it made or changed is its lineage's, so the successor's), or it arrives
  # after, waits, and finds the credential revoked (401) with nothing written. The old row is revoked before the
  # successor is inserted, as the one-live-credential-per-lineage index requires.
  class Replace
    # Returns ServiceCredential::Issued for the new credential. Raises ReplaceRefused (nothing written) for a revoked or
    # expired credential, ArgumentError for an expiry outside ServiceCredential::EXPIRIES.
    def self.call(credential, expiry:, actor:, now: Time.current) = new(credential, expiry:, actor:, now:).call

    def initialize(credential, expiry:, actor:, now: Time.current)
      @credential = credential
      @expiry = expiry.to_s
      @actor = actor
      @now = now
    end

    def call
      ServiceCredential.expires_at_for(@expiry, @now) # refuses another expiry before anything is locked
      ServiceCredential.transaction do
        old = ServiceCredential.lock("FOR UPDATE").find(@credential.id)
        raise ReplaceRefused, "this credential is #{old.state(@now)}; only an active credential can be replaced" unless old.usable?(@now)

        old.revoke!(@now)
        issued = ServiceCredential.issue!(name: old.name, scopes: old.scopes, expiry: @expiry, created_by: ServiceCredentials.operator(@actor),
                                          replaced_from: old, now: @now)
        successor = issued.record
        Audit.record(actor: @actor, action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED, target: successor,
                     changes: { "name" => successor.name, "scopes" => successor.scopes, "id" => [ old.id, successor.id ],
                                "key_id" => [ old.key_id, successor.key_id ], "expiry" => @expiry,
                                "expires" => [ ServiceCredentials.expires_text(old), ServiceCredentials.expires_text(successor) ] })
        issued
      end
    end
  end

  # When a credential expires, as its audit entries record it: an ISO 8601 time, or "never".
  def expires_text(credential) = credential.expires_at&.utc&.iso8601 || "never"

  # The operator a change is made by, or nil for the system (a rake task: "command line").
  def operator(actor) = actor.is_a?(Operator) ? actor : nil
end
