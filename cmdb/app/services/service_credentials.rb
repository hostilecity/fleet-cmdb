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

  # Replace (owner, 2026-12-04; batched, owner 2026-12-04 on review of #349). In one short transaction, a new credential
  # with the same name and scopes and an expiry chosen anew is created, the old one is revoked and linked to it
  # (replaced_by_id), and one audit entry names both, with the number of hosts to move. The successor manages those
  # hosts at once, through its lineage (ServiceCredential#managed_hosts), and the old secret manages none. The hosts'
  # created_by_service_credential_id then moves to the successor in batches (HostMove), each its own short transaction,
  # so no replace holds a fleet's host rows for long; a second entry records the move's end.
  #
  # Lock order, so replace and in-flight operator API writes never interleave: the old credential's row FOR UPDATE first.
  # Every operator API write locks its credential row FOR SHARE (OperatorApi::Write) before any host or the hostname
  # lock, and re-checks it under that lock. So a write by the old credential either holds its share lock first, and the
  # replace waits for it to commit (its host is then moved with the rest), or it arrives after, waits, and finds the
  # credential revoked (401) with nothing written. No host is locked in the short transaction.
  class Replace
    # How long the request that replaces moves hosts itself before leaving the rest to ServiceCredentialHostMoveJob.
    INLINE_BUDGET = 2.seconds

    # Returns ServiceCredential::Issued for the new credential. Raises ReplaceRefused (nothing written) for a revoked or
    # expired credential, ArgumentError for an expiry outside ServiceCredential::EXPIRIES. budget: how long to move hosts
    # here (nil: until done, as the rake task does); what is left goes to the job.
    def self.call(credential, expiry:, actor:, now: Time.current, budget: INLINE_BUDGET) = new(credential, expiry:, actor:, now:, budget:).call

    attr_reader :hosts_to_move, :move

    def initialize(credential, expiry:, actor:, now: Time.current, budget: INLINE_BUDGET)
      @credential = credential
      @expiry = expiry.to_s
      @actor = actor
      @now = now
      @budget = budget
    end

    def hosts_moved = move ? move.moved : 0

    def finished? = hosts_to_move.zero? || move&.finished

    def call
      ServiceCredential.expires_at_for(@expiry, @now) # refuses another expiry before anything is locked
      issued = ServiceCredential.transaction { replace! }
      return issued if @hosts_to_move.zero?

      @move = move_inline(issued.record)
      ServiceCredentialHostMoveJob.perform_later(issued.record.id) unless @move.finished || @move.superseded
      issued
    end

    private

    # The replace has committed and the new secret must still reach the caller, so a failure while moving (a lock
    # timeout, a lost connection) is logged and left to the job, which carries on from where the batches stopped.
    def move_inline(successor)
      HostMove.new(successor, actor: @actor).run(budget: @budget)
    rescue ActiveRecord::ActiveRecordError => e
      Rails.logger.error("[service_credentials] moving hosts to #{successor.key_id} stopped (#{e.class}); the job carries on")
      HostMove::Result.new(moved: moved_so_far(successor), finished: false, superseded: false)
    end

    # What the committed batches moved, read back from the hosts; 0 when even that fails.
    def moved_so_far(successor)
      @hosts_to_move - Host.where(created_by_service_credential_id: successor.lineage_ids - [ successor.id ]).count
    rescue ActiveRecord::ActiveRecordError
      0
    end

    def replace!
      old = ServiceCredential.lock("FOR UPDATE").find(@credential.id)
      raise ReplaceRefused, "this credential is #{old.state(@now)}; only an active credential can be replaced" unless old.usable?(@now)

      issued = ServiceCredential.issue!(name: old.name, scopes: old.scopes, expiry: @expiry, created_by: ServiceCredentials.operator(@actor),
                                        replaced_from: old, now: @now)
      successor = issued.record
      # The old credential's hosts and those its own predecessors had not moved yet: their count, over the partial index.
      @hosts_to_move = Host.where(created_by_service_credential_id: old.lineage_ids).count
      successor.update_columns(hosts_to_move: @hosts_to_move, host_move_finished_at: (@now if @hosts_to_move.zero?))
      old.update!(revoked_at: @now, replaced_by: successor)
      Audit.record(actor: @actor, action: Audit::Actions::SERVICE_CREDENTIAL_REPLACED, target: successor,
                   changes: { "name" => successor.name, "scopes" => successor.scopes, "id" => [ old.id, successor.id ],
                              "key_id" => [ old.key_id, successor.key_id ], "expiry" => @expiry,
                              "expires" => [ ServiceCredentials.expires_text(old), ServiceCredentials.expires_text(successor) ],
                              "hosts_to_move" => @hosts_to_move })
      issued
    end
  end

  # Moves the hosts of a credential's lineage to it, in batches (Replace). Each batch is one short transaction: the target
  # credential's row FOR SHARE first (the lock order of every operator API write), then at most BATCH_SIZE host rows of one
  # predecessor, locked FOR UPDATE in id order, as every writer that locks several hosts does, and moved. Locked rows are
  # waited for, never skipped, so no host is left behind. A batch that finds the target replaced meanwhile stops: the
  # newer replace's move takes the whole lineage. When no host is left, the target is marked finished and the move's
  # end is audited, once, under the target's row lock FOR UPDATE. Safe to run twice at once, and to run again after a
  # crash: it carries on from what the hosts' column says.
  class HostMove
    BATCH_SIZE = 1_000

    Result = Data.define(:moved, :finished, :superseded)

    def initialize(target, actor:, batch_size: BATCH_SIZE)
      @target_id = target.id
      @actor = actor
      @batch_size = batch_size
      @cursors = {}
    end

    # Moves until done, or until budget seconds have passed (then returns unfinished, for the job to resume).
    def run(budget: nil)
      deadline = budget && (clock + budget.to_f)
      moved = 0
      loop do
        step = move_batch
        return Result.new(moved:, finished: false, superseded: true) if step == :superseded

        moved += step
        if step.zero?
          return Result.new(moved:, finished: true, superseded: false) if finish!

          @cursors.clear # rows another mover had locked when this pass went by: go round again
        end
        return Result.new(moved:, finished: false, superseded: false) if deadline && clock >= deadline
      end
    end

    private

    def move_batch
      ApplicationRecord.transaction do
        target = ServiceCredential.lock("FOR SHARE").find(@target_id)
        next :superseded if target.replaced_by_id

        moved = 0
        (target.lineage_ids - [ target.id ]).each do |from|
          next if @cursors[from] == :done

          ids = select_batch(from)
          if ids.empty?
            @cursors[from] = :done
            next
          end
          moved = Host.where(id: ids, created_by_service_credential_id: from).update_all(created_by_service_credential_id: target.id)
          @cursors[from] = ids.last
          break
        end
        moved
      end
    end

    def select_batch(from)
      Host.connection.select_values(Host.sanitize_sql_array([ <<~SQL.squish, from, @cursors[from] || 0, @batch_size ]), "Move service credential hosts")
        SELECT id FROM hosts WHERE created_by_service_credential_id = ? AND id > ? ORDER BY id LIMIT ? FOR UPDATE
      SQL
    end

    # True once the move is over (here or by another mover); false while a predecessor still has hosts.
    def finish!
      ServiceCredential.transaction do
        target = ServiceCredential.lock("FOR UPDATE").find(@target_id)
        next true if target.host_move_finished_at || target.replaced_by_id
        next false if Host.where(created_by_service_credential_id: target.lineage_ids - [ target.id ]).exists?

        target.update_columns(host_move_finished_at: Time.current)
        Audit.record(actor: @actor, action: Audit::Actions::SERVICE_CREDENTIAL_HOSTS_MOVED, target:,
                     changes: { "name" => target.name, "key_id" => target.key_id, "hosts_moved" => target.hosts_to_move })
        true
      end
    end

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  # When a credential expires, as its audit entries record it: an ISO 8601 time, or "never".
  def expires_text(credential) = credential.expires_at&.utc&.iso8601 || "never"

  # The operator a change is made by, or nil for the system (a rake task: "command line").
  def operator(actor) = actor.is_a?(Operator) ? actor : nil
end
