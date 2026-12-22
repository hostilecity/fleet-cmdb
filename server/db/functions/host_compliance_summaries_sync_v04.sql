CREATE OR REPLACE FUNCTION host_compliance_summaries_sync(host_ids bigint[])
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  -- Copies the host's own fields the fleet list sorts and filters by, and its operating system name, into its
  -- summary row (#193), creating the row for a new host, so every sort has one index with the name tie-break.
  --
  -- v04 (UB-DASH, ADR 0036 decision 3): also the inventory's os-release ID (lower-cased) and VERSION_ID, and the host's
  -- distribution from them (host_distribution: the fleet profile's standard profile, 'other', or NULL), which the
  -- distribution filter reads through host_compliance_summaries_distribution, and the per-distribution totals group
  -- by, and its display name (host_distribution_name), which the Distribution sort reads through
  -- host_compliance_summaries_distribution_name. Only the host's current machine counts, as the operator API's
  -- HostDistribution says (review of #427, B1; review of #437): while the host is pending (a re-enrollment started), or
  -- once a re-enrollment is redeemed and its inventory is older than the newest credential (the previous machine's),
  -- the three are NULL and the name 'Not reported', until the rebuilt machine reports.
  IF host_ids IS NULL OR cardinality(host_ids) = 0 THEN
    RETURN;
  END IF;

  -- Lock first, then read the hosts in a later statement (a new snapshot under READ COMMITTED), as the refresh does.
  -- Called from host_compliance_summaries_flush, which has already locked these rows in one sorted statement.
  PERFORM 1 FROM host_compliance_summaries s WHERE s.host_id = ANY (host_ids) ORDER BY s.host_id FOR UPDATE;

  INSERT INTO host_compliance_summaries AS s (host_id, enrollment_state, status_rank, name_key, hostname, tags_key, agent_key, os_name,
                                              offline_last_seen_at, os_id, os_version_id, distribution, distribution_name)
  SELECT h.id, h.enrollment_state,
         host_compliance_status_rank(h.enrollment_state, l.liveness_status),
         lower(h.name), h.hostname,
         -- By the tag list as displayed (in entry order); no tags is NULL, so it sorts last.
         NULLIF(array_to_string(h.tags, ','), ''),
         -- Numeric by release (0.10.0 after 0.9.0); pre-release and build suffixes are ignored. numeric, not int:
         -- SemVer components are unbounded (review of #53). Anything but dotted numbers sorts last, never fails.
         CASE WHEN h.agent_version ~ '^[0-9]+(\.[0-9]+)*([-+].*)?$'
              THEN string_to_array(regexp_replace(h.agent_version, '[-+].*$', ''), '.')::numeric[] END,
         i.stable #>> '{os,pretty_name}',
         -- v03 (#343): the last heartbeat of an offline host, for the "Likely terminated" flag. An offline host sends no
         -- heartbeat (the next one makes it online, which changes the status and syncs this row again), so the copy
         -- stays exact while it is offline. NULL for every other status.
         CASE WHEN l.liveness_status = 'offline' THEN l.last_seen_at END,
         lower(os.id), os.version_id, host_distribution(os.id, os.version_id), host_distribution_name(os.id, os.version_id)
    FROM hosts h
    LEFT JOIN host_liveness l ON l.host_id = h.id -- the status (#192); no row is no heartbeat yet
    LEFT JOIN host_inventories i ON i.host_id = h.id
    -- The current machine's os (HostDistribution's rule), probing agent_credentials' host_id index.
    LEFT JOIN LATERAL (SELECT i.stable #>> '{os,id}' AS id, i.stable #>> '{os,version_id}' AS version_id
                        WHERE i.host_id IS NOT NULL AND h.enrollment_state <> 'pending'
                          AND NOT EXISTS (SELECT 1 FROM agent_credentials c WHERE c.host_id = i.host_id AND c.created_at > i.received_at)) os ON true
   WHERE h.id = ANY (host_ids)
  ON CONFLICT (host_id) DO UPDATE
     SET enrollment_state = EXCLUDED.enrollment_state, status_rank = EXCLUDED.status_rank, name_key = EXCLUDED.name_key,
         hostname = EXCLUDED.hostname, tags_key = EXCLUDED.tags_key, agent_key = EXCLUDED.agent_key, os_name = EXCLUDED.os_name,
         offline_last_seen_at = EXCLUDED.offline_last_seen_at, os_id = EXCLUDED.os_id, os_version_id = EXCLUDED.os_version_id,
         distribution = EXCLUDED.distribution, distribution_name = EXCLUDED.distribution_name
   WHERE (s.enrollment_state, s.status_rank, s.name_key, s.hostname, s.tags_key, s.agent_key, s.os_name, s.offline_last_seen_at,
          s.os_id, s.os_version_id, s.distribution, s.distribution_name)
         IS DISTINCT FROM
         (EXCLUDED.enrollment_state, EXCLUDED.status_rank, EXCLUDED.name_key, EXCLUDED.hostname, EXCLUDED.tags_key,
          EXCLUDED.agent_key, EXCLUDED.os_name, EXCLUDED.offline_last_seen_at, EXCLUDED.os_id, EXCLUDED.os_version_id,
          EXCLUDED.distribution, EXCLUDED.distribution_name);
END;
$$;
