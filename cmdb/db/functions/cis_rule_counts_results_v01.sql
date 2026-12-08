CREATE OR REPLACE FUNCTION cis_rule_counts_results()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  rows_sql text;
  host_ids bigint[];
BEGIN
  -- Appends what a statement on cis_results changed in the per-rule fleet counts (UB-CIS-COUNTS #415): minus one for
  -- each old row, plus one for each new row, under its host's key in cis_rule_count_hosts (platform and report state),
  -- summed per (rule, rule version, platform, reported, result). Only hosts in the fleet are counted. A host with no
  -- key row yet is left out: the backfill adds its results as they are once it reaches it, under the host's row lock,
  -- which every writer of results holds (CisEvaluation, CisEvaluation::StaleRows).
  --
  -- Nothing is updated in place: rows are only appended, so parallel evaluation chunks never wait for each other here,
  -- and CisRuleCounts.fold! adds them up later. Queries over the transition tables run through EXECUTE, so they are
  -- planned for this statement's rows (as host_compliance_summaries_changed v02, #224).
  IF TG_OP = 'INSERT' THEN
    rows_sql := 'SELECT host_id, cis_rule_id, cis_rule_version_id, result, 1 AS hosts FROM new_rows';
  ELSIF TG_OP = 'DELETE' THEN
    rows_sql := 'SELECT host_id, cis_rule_id, cis_rule_version_id, result, -1 AS hosts FROM old_rows';
  ELSE
    -- An update that leaves every row's key as it was (a re-evaluation with nothing changed) appends nothing and
    -- locks nothing.
    rows_sql := $q$
      SELECT o.host_id, o.cis_rule_id, o.cis_rule_version_id, o.result, -1 AS hosts
        FROM old_rows o JOIN new_rows n ON n.id = o.id
       WHERE (o.host_id, o.cis_rule_id, o.cis_rule_version_id, o.result) IS DISTINCT FROM (n.host_id, n.cis_rule_id, n.cis_rule_version_id, n.result)
      UNION ALL
      SELECT n.host_id, n.cis_rule_id, n.cis_rule_version_id, n.result, 1
        FROM old_rows o JOIN new_rows n ON n.id = o.id
       WHERE (o.host_id, o.cis_rule_id, o.cis_rule_version_id, o.result) IS DISTINCT FROM (n.host_id, n.cis_rule_id, n.cis_rule_version_id, n.result)
    $q$;
  END IF;

  EXECUTE format('SELECT ARRAY(SELECT DISTINCT host_id FROM (%s) r ORDER BY host_id)', rows_sql) INTO host_ids;
  IF cardinality(host_ids) = 0 THEN
    RETURN NULL;
  END IF;

  -- The hosts' keys cannot move until this transaction ends (cis_rule_counts_sync takes them FOR UPDATE).
  PERFORM 1 FROM cis_rule_count_hosts c WHERE c.host_id = ANY (host_ids) ORDER BY c.host_id FOR SHARE;

  EXECUTE format($q$
    INSERT INTO cis_rule_count_deltas (cis_rule_id, cis_rule_version_id, os_id, os_version, reported, result, hosts)
    SELECT r.cis_rule_id, r.cis_rule_version_id, c.os_id, c.os_version, c.reported, r.result, sum(r.hosts)
      FROM (%s) r JOIN cis_rule_count_hosts c ON c.host_id = r.host_id AND c.counted
     GROUP BY r.cis_rule_id, r.cis_rule_version_id, c.os_id, c.os_version, c.reported, r.result
    HAVING sum(r.hosts) <> 0
  $q$, rows_sql);
  RETURN NULL;
END;
$$;
