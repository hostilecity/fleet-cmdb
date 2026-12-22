CREATE TRIGGER host_compliance_summaries_inventory_update
  AFTER UPDATE ON host_inventories
  FOR EACH ROW
  WHEN ((OLD.stable #>> '{os,pretty_name}') IS DISTINCT FROM (NEW.stable #>> '{os,pretty_name}')
        OR (OLD.stable #>> '{os,id}') IS DISTINCT FROM (NEW.stable #>> '{os,id}')
        OR (OLD.stable #>> '{os,version_id}') IS DISTINCT FROM (NEW.stable #>> '{os,version_id}')
        OR OLD.host_id <> NEW.host_id
        OR OLD.received_at IS DISTINCT FROM NEW.received_at)
  EXECUTE FUNCTION host_compliance_summaries_changed();
