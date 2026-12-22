# Service credentials for the operator API (OP-CREDS #346, ADR 0033, FR-S.6): a named secret a provisioning tool sends
# to /api/operator/v1, stored only as a SHA-256 digest with a non-secret key id starting "svc_" (as agent credentials,
# FR-S.1). Scopes and expiry are fixed at creation; a credential is revoked, or replaced by a new one (replaced_from_id),
# never edited or deleted. created_by_operator_id is NULL for one the rake task made ("command line").
#
# Lineage (owner, 2026-12-04, re-check of #349): a new credential starts a lineage whose id is its own id; replace gives
# the successor its predecessor's lineage_id. Hosts store the lineage that created them (hosts.created_by_lineage_id),
# so replace moves no host: the credential that may act on a host is the live credential of its lineage. The database
# keeps the lineage honest: a root's lineage_id is its own id and a successor's is not; a successor's lineage is its
# predecessor's (a composite foreign key); a successor's id is above its predecessor's (no cycle); and at most one
# credential per lineage is unrevoked. And a guard trigger (db/functions/service_credentials_guard_v01.sql, owner
# 2026-12-05) holds against plain SQL too: a successor can be inserted only for an unrevoked predecessor, which the insert
# itself revokes, so no credential can join a lineage except by replacing its live credential; id, lineage_id, and
# replaced_from_id never change; revoked_at is written once; no row is deleted or truncated. The app's role owns the
# trigger, as it does hosts_guard: it stops mistakes and plain SQL, not the table's owner, so no superuser step is needed.
#
# last_used_at and last_used_from are written outside the request's transaction, at most every 5 minutes or at once
# from a new address (ServiceCredential#record_use!).
class CreateServiceCredentials < ActiveRecord::Migration[8.1]
  SCOPES = %w[hosts:preregister hosts:read compliance:read hosts:reenroll hosts:retire].freeze

  def change
    create_table :service_credentials do |t|
      t.string :name, limit: 100, null: false
      t.string :scopes, array: true, null: false
      t.string :key_id, limit: 64, null: false
      t.string :secret_digest, limit: 64, null: false
      t.bigint :lineage_id, null: false
      t.references :created_by_operator, foreign_key: { to_table: :operators }, index: false
      t.references :replaced_from, index: { unique: true }
      t.datetime :expires_at
      t.datetime :revoked_at
      t.datetime :last_used_at
      t.string :last_used_from, limit: 45
      t.timestamps
    end
    add_index :service_credentials, :key_id, unique: true
    # The target of the composite foreign keys below (a credential and its lineage).
    add_index :service_credentials, %i[id lineage_id], unique: true
    # At most one live (unrevoked) credential per lineage.
    add_index :service_credentials, :lineage_id, unique: true, where: "revoked_at IS NULL", name: "index_service_credentials_one_live_per_lineage"
    add_foreign_key :service_credentials, :service_credentials, column: %i[replaced_from_id lineage_id], primary_key: %i[id lineage_id],
                                                                name: "fk_service_credentials_successor_inherits_lineage"
    add_check_constraint :service_credentials, "cardinality(scopes) > 0 AND scopes <@ ARRAY[#{SCOPES.map { |s| "'#{s}'" }.join(', ')}]::varchar[]",
                         name: "service_credentials_scopes_valid"
    add_check_constraint :service_credentials, "key_id LIKE 'svc\\_%'", name: "service_credentials_key_id_prefix"
    add_check_constraint :service_credentials, "(replaced_from_id IS NULL) = (lineage_id = id)", name: "service_credentials_lineage_root"
    add_check_constraint :service_credentials, "replaced_from_id IS NULL OR replaced_from_id < id", name: "service_credentials_replaced_from_earlier"
    create_function :service_credentials_guard
    create_trigger :service_credentials_guard, on: :service_credentials
    create_trigger :service_credentials_no_truncate, on: :service_credentials
  end
end
