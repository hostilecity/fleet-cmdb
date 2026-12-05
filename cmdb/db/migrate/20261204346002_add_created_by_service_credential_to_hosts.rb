# The service credential, and its lineage, that pre-registered a host through the operator API (OP-CREDS #346,
# ADR 0033 "Own hosts only"). NULL for every host made in the dashboard, by onboarding, or before the API. Set only by
# API pre-registration (OP-HOSTS), and never changed: created_by_service_credential_id records which credential made the
# host; created_by_lineage_id is what authorization reads (a credential acts on the hosts of its own lineage, so replace
# moves no host). One composite foreign key keeps the two consistent: the lineage is the creator's. Version 2 of
# hosts_guard, with a trigger on the two columns, refuses any change to them after the insert (owner, 2026-12-05).
#
# DDL only, so it is short: nullable columns without a default rewrite no row. add_column takes an ACCESS EXCLUSIVE lock
# on hosts until this transaction commits, so it gives up if the lock is not granted within 3 s (as 20261204343001
# does). The foreign key is added NOT VALID, which reads no row; 20261204346003 validates it and builds the index
# concurrently.
class AddCreatedByServiceCredentialToHosts < ActiveRecord::Migration[8.1]
  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :hosts, :created_by_service_credential_id, :bigint
    add_column :hosts, :created_by_lineage_id, :bigint
    add_check_constraint :hosts, "(created_by_service_credential_id IS NULL) = (created_by_lineage_id IS NULL)", name: "hosts_created_by_lineage_with_credential", validate: false
    add_foreign_key :hosts, :service_credentials, column: %i[created_by_service_credential_id created_by_lineage_id], primary_key: %i[id lineage_id],
                                                  name: "fk_hosts_created_by_service_credential", validate: false
    # CREATE OR REPLACE in place: fx's update_function drops the function first, which its triggers depend on.
    execute Rails.root.join("db/functions/hosts_guard_v02.sql").read
    create_trigger :hosts_created_by_guard, on: :hosts
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    drop_trigger :hosts_created_by_guard, on: :hosts
    execute Rails.root.join("db/functions/hosts_guard_v01.sql").read
    remove_column :hosts, :created_by_lineage_id
    remove_column :hosts, :created_by_service_credential_id
  end
end
