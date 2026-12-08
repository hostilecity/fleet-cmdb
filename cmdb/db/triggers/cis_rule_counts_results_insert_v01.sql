CREATE TRIGGER cis_rule_counts_results_insert
  AFTER INSERT ON cis_results
  REFERENCING NEW TABLE AS new_rows
  FOR EACH STATEMENT
  EXECUTE FUNCTION cis_rule_counts_results();
