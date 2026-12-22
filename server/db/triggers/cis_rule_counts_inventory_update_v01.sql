CREATE TRIGGER cis_rule_counts_inventory_update
  AFTER UPDATE ON host_inventories
  FOR EACH ROW
  WHEN ((OLD.stable -> 'os') IS DISTINCT FROM (NEW.stable -> 'os') OR OLD.host_id <> NEW.host_id)
  EXECUTE FUNCTION cis_rule_counts_host();
