CREATE OR REPLACE FUNCTION host_baseline_changed()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- Marks a host whose baseline state can have changed (kind 16, UB-DEVIATIONS #388), for host_compliance_summaries_flush
  -- at commit. Row triggers whose WHEN clauses leave the other changes out.
  IF TG_OP = 'DELETE' THEN
    PERFORM host_compliance_summaries_mark(ARRAY[OLD.host_id], 16::smallint);
    RETURN NULL;
  END IF;

  -- A config report or a matching run that changes nothing else still counts for a host that is not known to match: the
  -- first one of a rebuilt machine. One probe of the summary's primary key; every other one marks nothing.
  IF TG_OP = 'UPDATE' THEN
    IF TG_TABLE_NAME = 'host_configs' THEN
      IF OLD.baseline_state = NEW.baseline_state
         AND (NEW.baseline_state = 2 OR NOT EXISTS (SELECT 1 FROM host_compliance_summaries s WHERE s.host_id = NEW.host_id AND s.baseline_state = 2)) THEN
        RETURN NULL;
      END IF;
    ELSIF TG_TABLE_NAME = 'host_vulnerability_evaluations' THEN
      IF (OLD.kernel_not_matched, OLD.kernel_release) IS NOT DISTINCT FROM (NEW.kernel_not_matched, NEW.kernel_release)
         AND NOT EXISTS (SELECT 1 FROM host_compliance_summaries s WHERE s.host_id = NEW.host_id AND s.baseline_state = 2) THEN
        RETURN NULL;
      END IF;
    END IF;
  END IF;

  PERFORM host_compliance_summaries_mark(ARRAY[NEW.host_id], 16::smallint);
  RETURN NULL;
END;
$$;
