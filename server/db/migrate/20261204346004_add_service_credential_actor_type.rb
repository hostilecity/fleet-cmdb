# The audit log gains the service_credential actor (OP-CREDS #346, ADR 0033 "Audit"): operator API writes, credential
# changes they cause, and the task cancellations those writes make record the credential as actor.
#
# Widening audit_entries_actor_type_valid is DDL on the audit log. Once ops/postgres/audit-guard.sql has run, the app's
# role cannot do it: the guard's event triggers refuse it, and the constraint recurses into audit_entries_default, the
# superuser's default partition, which the app's role does not own (so disabling the triggers alone is not enough).
# This migration therefore checks first, and while the guard is in place refuses before it changes anything, with
# UPGRADE_STEP: bin/docker-entrypoint keeps the container up without serving, and the PostgreSQL superuser pauses the
# guard (disables both event triggers and drops the empty default partition), restarts the container, then runs
# audit-guard.sql again, which puts both back (docs/operations/upgrades.md, docs/operations/install-server.md).
#
# Outside a transaction, so the check of every row does not hold the audit log's ACCESS EXCLUSIVE lock: the new
# constraint is added NOT VALID in a short transaction (lock_timeout 3 s), then validated, which takes a lock that
# lets audit writes go on (SHARE UPDATE EXCLUSIVE). Every existing row already passes, since the set only grows.
class AddServiceCredentialActorType < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  # The text bin/docker-entrypoint looks for (as BackfillPackageSets').
  UPGRADE_STEP = "fleet-cmdb upgrade step needed".freeze
  CONSTRAINT = "audit_entries_actor_type_valid".freeze
  WIDENED = %w[operator host system service_credential].freeze
  NARROWED = %w[operator host system].freeze
  RUNBOOK = "The PostgreSQL superuser pauses the audit log's guard (ALTER EVENT TRIGGER fleet_audit_guard_ddl DISABLE; " \
            "ALTER EVENT TRIGGER fleet_audit_guard_drop DISABLE; DROP TABLE public.audit_entries_default; in one transaction, " \
            "connected as install-server.md says), then on the server VM: docker restart fleet-cmdb; then the superuser runs " \
            "ops/postgres/audit-guard.sql again, which puts the guard back (docs/operations/upgrades.md, \"The service_credential audit actor (#346)\").".freeze

  def up = replace_constraint(WIDENED)

  def down = replace_constraint(NARROWED)

  # Why the app's role cannot change the constraint now, or nil.
  def guard_in_the_way
    triggers = select_values(<<~SQL.squish)
      SELECT evtname FROM pg_catalog.pg_event_trigger
      WHERE evtname IN ('fleet_audit_guard_ddl', 'fleet_audit_guard_drop') AND evtenabled <> 'D' ORDER BY evtname
    SQL
    return "the audit log's guard is on (event triggers #{triggers.join(' and ')} are enabled)" if triggers.any?

    owner = select_value(<<~SQL.squish)
      SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c
      WHERE c.oid = pg_catalog.to_regclass('public.audit_entries_default') AND c.relowner <> (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user)
    SQL
    "public.audit_entries_default belongs to #{owner}, not to the app's role" if owner
  end

  private

  def replace_constraint(types)
    if (reason = guard_in_the_way)
      raise "#{UPGRADE_STEP}: the audit log's actor types must be widened for service credentials, and #{reason}, " \
            "so the app cannot change the audit log; nothing was changed. #{RUNBOOK}"
    end
    transaction do
      execute "SET LOCAL lock_timeout = '3s'"
      remove_check_constraint :audit_entries, name: CONSTRAINT
      add_check_constraint :audit_entries, "actor_type IN (#{types.map { |type| quote(type) }.join(', ')})", name: CONSTRAINT, validate: false
    end
    validate_check_constraint :audit_entries, name: CONSTRAINT
  end
end
