CREATE TRIGGER cis_rule_counts_results_delete
  AFTER DELETE ON cis_results
  REFERENCING OLD TABLE AS old_rows
  FOR EACH STATEMENT
  EXECUTE FUNCTION cis_rule_counts_results();
