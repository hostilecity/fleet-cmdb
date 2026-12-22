CREATE OR REPLACE FUNCTION cis_rule_counts_host()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- A change that can move a host between keys of the per-rule fleet counts (UB-CIS-COUNTS #415): a new host, one
  -- retired or brought back (hosts), a new or changed operating system (host_inventories), a first config report
  -- (host_configs). Row triggers with WHEN clauses, so the writes that cannot move a host (heartbeats, a report with the
  -- same os, every config report after the first) call nothing.
  IF TG_TABLE_NAME = 'hosts' THEN
    PERFORM cis_rule_counts_sync(ARRAY[NEW.id]);
  ELSE
    PERFORM cis_rule_counts_sync(CASE TG_OP WHEN 'INSERT' THEN ARRAY[NEW.host_id] WHEN 'DELETE' THEN ARRAY[OLD.host_id]
                                            ELSE ARRAY[LEAST(OLD.host_id, NEW.host_id), GREATEST(OLD.host_id, NEW.host_id)] END);
  END IF;
  RETURN NULL;
END;
$$;
