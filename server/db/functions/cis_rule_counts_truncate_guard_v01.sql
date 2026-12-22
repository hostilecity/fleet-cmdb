CREATE OR REPLACE FUNCTION cis_rule_counts_truncate_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- TRUNCATE fires no row or statement triggers, so it would leave the per-rule fleet counts wrong (UB-CIS-COUNTS #415).
  RAISE EXCEPTION '% is not truncated: the rules list''s fleet counts are built from it (delete the rows instead, or run bin/rails rules:rebuild_counts afterwards with this trigger disabled)', TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END;
$$;
