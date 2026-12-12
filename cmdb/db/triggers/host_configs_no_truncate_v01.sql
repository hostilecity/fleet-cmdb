CREATE TRIGGER host_configs_no_truncate
  BEFORE TRUNCATE ON host_configs
  FOR EACH STATEMENT
  EXECUTE FUNCTION cis_rule_counts_truncate_guard();
