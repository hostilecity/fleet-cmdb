CREATE TRIGGER cis_rule_counts_hosts_insert
  AFTER INSERT ON hosts
  FOR EACH ROW
  EXECUTE FUNCTION cis_rule_counts_host();
