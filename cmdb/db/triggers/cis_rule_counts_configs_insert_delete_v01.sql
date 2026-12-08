CREATE TRIGGER cis_rule_counts_configs_insert_delete
  AFTER INSERT OR DELETE ON host_configs
  FOR EACH ROW
  EXECUTE FUNCTION cis_rule_counts_host();
