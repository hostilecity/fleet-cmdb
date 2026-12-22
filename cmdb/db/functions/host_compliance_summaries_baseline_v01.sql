CREATE OR REPLACE FUNCTION host_compliance_summaries_baseline(host_ids bigint[])
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  -- Whether each host matches its distribution's baseline (0), deviates (1) or is not known to match (2), for the fleet
  -- list's Baseline filter (UB-DEVIATIONS #388, ADR 0036 sections 9 and 10; BaselineEvaluation::STATES). The config facts'
  -- own state is host_configs.baseline_state, which the server's code works out; this adds what the facts do not say:
  -- - a release outside the fleet profile has no baseline to match (1);
  -- - no current inventory, no config report, or one from before the host's newest credential (the previous machine's,
  --   HostDistribution's rule) is not known (2);
  -- - on Ubuntu, a running kernel this server does not know is a deviation, and one it has not checked is not known. A check
  --   counts only when it is of the kernel the inventory names, and it, the inventory and the package report are not older
  --   than the newest credential: else it was the previous machine's, or an earlier kernel's (BaselineEvaluation.kernel_sql).
  -- Called from host_compliance_summaries_flush, which has already locked these rows in one sorted statement, and from the
  -- rebuild, so it locks them first and reads in a later statement, as host_compliance_summaries_sync does.
  IF host_ids IS NULL OR cardinality(host_ids) = 0 THEN
    RETURN;
  END IF;

  PERFORM 1 FROM host_compliance_summaries s WHERE s.host_id = ANY (host_ids) ORDER BY s.host_id FOR UPDATE;

  UPDATE host_compliance_summaries s SET baseline_state = n.state
    FROM (SELECT o.host_id,
                 CASE WHEN o.distribution = 'other' THEN 1
                      WHEN o.distribution IS NULL OR c.host_id IS NULL
                           OR EXISTS (SELECT 1 FROM agent_credentials a WHERE a.host_id = o.host_id AND a.created_at > c.received_at) THEN 2
                      WHEN c.baseline_state = 1 OR (k.not_matched AND o.distribution LIKE 'Ubuntu:%') THEN 1
                      WHEN c.baseline_state = 0 AND (o.distribution NOT LIKE 'Ubuntu:%' OR NOT k.not_matched) THEN 0
                      ELSE 2
                 END::smallint AS state
            FROM host_compliance_summaries o
            LEFT JOIN host_configs c ON c.host_id = o.host_id
            LEFT JOIN LATERAL (SELECT e.kernel_not_matched AS not_matched
                                 FROM host_vulnerability_evaluations e
                                 JOIN host_inventories i ON i.host_id = e.host_id
                                 JOIN host_package_sets p ON p.host_id = e.host_id
                                WHERE e.host_id = o.host_id AND e.kernel_release = i.stable ->> 'kernel_version'
                                  AND NOT EXISTS (SELECT 1 FROM agent_credentials a WHERE a.host_id = e.host_id
                                                  AND a.created_at > LEAST(e.evaluated_at, p.received_at, i.received_at))) k ON true
           WHERE o.host_id = ANY (host_ids)) n
   WHERE s.host_id = n.host_id AND s.baseline_state <> n.state;
END;
$$;
