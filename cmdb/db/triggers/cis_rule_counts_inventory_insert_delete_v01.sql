CREATE TRIGGER cis_rule_counts_inventory_insert_delete
  AFTER INSERT OR DELETE ON host_inventories
  FOR EACH ROW
  EXECUTE FUNCTION cis_rule_counts_host();
