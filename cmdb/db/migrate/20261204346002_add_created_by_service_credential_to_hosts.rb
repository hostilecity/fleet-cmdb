# The service credential that pre-registered a host through the operator API (OP-CREDS #346, ADR 0033 "Own hosts only").
# NULL for every host made in the dashboard, by onboarding, or before the API. Set only by API pre-registration
# (OP-HOSTS), and changed only when the credential is replaced (ServiceCredentials::Replace moves its hosts).
#
# DDL only, so it is short: a nullable column without a default rewrites no row. add_column takes an ACCESS EXCLUSIVE
# lock on hosts until this transaction commits, so it gives up if the lock is not granted within 3 s (as
# 20261204343001 does). The foreign key is added NOT VALID, which reads no row; 20261204346003 validates it and builds
# the index concurrently.
class AddCreatedByServiceCredentialToHosts < ActiveRecord::Migration[8.1]
  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :hosts, :created_by_service_credential_id, :bigint
    add_foreign_key :hosts, :service_credentials, column: :created_by_service_credential_id, validate: false
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    remove_column :hosts, :created_by_service_credential_id
  end
end
