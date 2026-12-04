# Service credentials for the operator API (OP-CREDS #346, ADR 0033, FR-S.6): a named secret a provisioning tool sends
# to /api/operator/v1, stored only as a SHA-256 digest with a non-secret key id starting "svc_" (as agent credentials,
# FR-S.1). Scopes and expiry are fixed at creation; a credential is revoked, or replaced by a new one (replaced_from_id),
# never edited or deleted. created_by_operator_id is NULL for one the rake task made ("command line").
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
      t.references :created_by_operator, foreign_key: { to_table: :operators }, index: false
      t.references :replaced_from, foreign_key: { to_table: :service_credentials }, index: { unique: true }
      t.datetime :expires_at
      t.datetime :revoked_at
      t.datetime :last_used_at
      t.string :last_used_from, limit: 45
      t.timestamps
    end
    add_index :service_credentials, :key_id, unique: true
    add_check_constraint :service_credentials, "cardinality(scopes) > 0 AND scopes <@ ARRAY[#{SCOPES.map { |s| "'#{s}'" }.join(', ')}]::varchar[]",
                         name: "service_credentials_scopes_valid"
    add_check_constraint :service_credentials, "key_id LIKE 'svc\\_%'", name: "service_credentials_key_id_prefix"
  end
end
