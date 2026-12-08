CREATE OR REPLACE FUNCTION cis_rule_counts_sync(host_ids bigint[])
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
  pending bigint[] := host_ids;
  done bigint[];
BEGIN
  -- Brings each host's row in cis_rule_count_hosts in line with the host (UB-CIS-COUNTS #415): whether it is in the
  -- fleet (counted), its platform (the os-release id and version_id of its inventory, read as CisRules::Evaluator reads
  -- them: CisPlatformCounts::OS_ID and OS_VERSION) and whether it has sent a config report. When one of these changed,
  -- the host and its CIS results move: minus one at the old key, plus one at the new, appended to cis_rule_count_deltas.
  -- A host with no row yet (made now, or not reached by the backfill) gets one, and its results are added as they are.
  --
  -- Its rows are locked first, in host id order, and read in later statements, so they see what the locks' holders
  -- committed. cis_rule_counts_results takes the same rows FOR SHARE before it reads a key, so a host never moves while
  -- another transaction counts a result under its old key, nor the other way round.
  WHILE pending IS NOT NULL AND cardinality(pending) > 0 LOOP
    PERFORM 1 FROM cis_rule_count_hosts c WHERE c.host_id = ANY (pending) ORDER BY c.host_id FOR UPDATE;

    WITH truth AS (
      SELECT h.id AS host_id, h.enrollment_state <> 'retired' AS counted,
             CASE WHEN jsonb_typeof(i.stable -> 'os' -> 'id') = 'string' AND (i.stable -> 'os' ->> 'id') ~ '[^[:space:]]'
                  THEN i.stable -> 'os' ->> 'id' END AS os_id,
             CASE WHEN jsonb_typeof(i.stable -> 'os' -> 'version_id') = 'string' THEN i.stable -> 'os' ->> 'version_id' END AS os_version,
             EXISTS (SELECT 1 FROM host_configs hc WHERE hc.host_id = h.id) AS reported
        FROM hosts h LEFT JOIN host_inventories i ON i.host_id = h.id
       WHERE h.id = ANY (pending)
    ), was AS (
      SELECT t.*, o.host_id IS NOT NULL AS existed, COALESCE(o.counted, false) AS old_counted,
             o.os_id AS old_os_id, o.os_version AS old_os_version, o.reported AS old_reported
        FROM truth t LEFT JOIN cis_rule_count_hosts o ON o.host_id = t.host_id
    ), changed AS (
      SELECT * FROM was
       WHERE NOT existed OR (old_counted, old_os_id, old_os_version, old_reported) IS DISTINCT FROM (counted, os_id, os_version, reported)
    ), updated AS (
      UPDATE cis_rule_count_hosts c SET counted = m.counted, os_id = m.os_id, os_version = m.os_version, reported = m.reported
        FROM changed m WHERE m.existed AND c.host_id = m.host_id
      RETURNING c.host_id
    ), inserted AS (
      -- A row another transaction is inserting at the same time is waited for, then left to the next pass of the loop.
      INSERT INTO cis_rule_count_hosts (host_id, counted, os_id, os_version, reported)
      SELECT host_id, counted, os_id, os_version, reported FROM changed WHERE NOT existed ORDER BY host_id
      ON CONFLICT (host_id) DO NOTHING
      RETURNING host_id
    ), moved AS (
      SELECT m.* FROM changed m WHERE m.host_id IN (SELECT host_id FROM updated UNION ALL SELECT host_id FROM inserted)
    ), deltas AS (
      SELECT NULL::bigint AS cis_rule_id, NULL::bigint AS cis_rule_version_id, old_os_id AS os_id, old_os_version AS os_version,
             old_reported AS reported, NULL::varchar AS result, -1 AS hosts
        FROM moved WHERE old_counted
      UNION ALL
      SELECT NULL, NULL, os_id, os_version, reported, NULL, 1 FROM moved WHERE counted
      UNION ALL
      SELECT r.cis_rule_id, r.cis_rule_version_id, m.old_os_id, m.old_os_version, m.old_reported, r.result, -1
        FROM moved m JOIN cis_results r ON r.host_id = m.host_id WHERE m.old_counted
      UNION ALL
      SELECT r.cis_rule_id, r.cis_rule_version_id, m.os_id, m.os_version, m.reported, r.result, 1
        FROM moved m JOIN cis_results r ON r.host_id = m.host_id WHERE m.counted
    ), appended AS (
      INSERT INTO cis_rule_count_deltas (cis_rule_id, cis_rule_version_id, os_id, os_version, reported, result, hosts)
      SELECT cis_rule_id, cis_rule_version_id, os_id, os_version, reported, result, sum(hosts)
        FROM deltas
       GROUP BY cis_rule_id, cis_rule_version_id, os_id, os_version, reported, result
      HAVING sum(hosts) <> 0
    )
    SELECT ARRAY(SELECT host_id FROM truth WHERE host_id NOT IN (SELECT host_id FROM changed WHERE NOT existed)
                 UNION ALL SELECT host_id FROM inserted)
      INTO done;

    pending := ARRAY(SELECT p FROM unnest(pending) p WHERE p <> ALL (done) AND EXISTS (SELECT 1 FROM hosts h WHERE h.id = p));
  END LOOP;
END;
$$;
