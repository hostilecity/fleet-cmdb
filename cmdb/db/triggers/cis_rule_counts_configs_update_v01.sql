CREATE TRIGGER cis_rule_counts_configs_update
  AFTER UPDATE OF host_id ON host_configs
  FOR EACH ROW
  WHEN (OLD.host_id <> NEW.host_id)
  EXECUTE FUNCTION cis_rule_counts_host();
