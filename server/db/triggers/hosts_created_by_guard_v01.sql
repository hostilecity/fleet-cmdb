CREATE TRIGGER hosts_created_by_guard
  BEFORE UPDATE OF created_by_service_credential_id, created_by_lineage_id ON hosts
  FOR EACH ROW
  EXECUTE FUNCTION hosts_guard();
