CREATE OR REPLACE FUNCTION cis_rule_counts_os_version(stable jsonb)
RETURNS text
LANGUAGE sql
IMMUTABLE PARALLEL SAFE
AS $$
  -- The os-release version_id applies_to's versions are compared with: a string, else NULL (UB-CIS-COUNTS #415; see
  -- cis_rule_counts_os_id).
  SELECT CASE WHEN jsonb_typeof(stable -> 'os' -> 'version_id') = 'string' THEN stable -> 'os' ->> 'version_id' END
$$;
