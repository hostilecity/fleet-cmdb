CREATE TRIGGER cis_rule_counts_hosts_update
  AFTER UPDATE OF enrollment_state ON hosts
  FOR EACH ROW
  WHEN ((OLD.enrollment_state = 'retired') IS DISTINCT FROM (NEW.enrollment_state = 'retired'))
  EXECUTE FUNCTION cis_rule_counts_host();
