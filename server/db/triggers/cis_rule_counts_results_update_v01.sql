CREATE TRIGGER cis_rule_counts_results_update
  AFTER UPDATE ON cis_results
  REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
  FOR EACH STATEMENT
  EXECUTE FUNCTION cis_rule_counts_results();
