CREATE TRIGGER cis_rule_count_hosts_no_truncate
  BEFORE TRUNCATE ON cis_rule_count_hosts
  FOR EACH STATEMENT
  EXECUTE FUNCTION cis_rule_counts_truncate_guard();
