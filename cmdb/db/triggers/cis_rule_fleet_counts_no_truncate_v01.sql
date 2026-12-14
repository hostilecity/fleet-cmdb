CREATE TRIGGER cis_rule_fleet_counts_no_truncate
  BEFORE TRUNCATE ON cis_rule_fleet_counts
  FOR EACH STATEMENT
  EXECUTE FUNCTION cis_rule_counts_truncate_guard();
