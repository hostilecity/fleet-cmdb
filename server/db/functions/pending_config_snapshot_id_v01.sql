CREATE OR REPLACE FUNCTION pending_config_snapshot_id(host bigint)
RETURNS bigint
LANGUAGE plpgsql
STABLE
PARALLEL SAFE
AS $$
DECLARE
  latest bigint;
  latest_at timestamp;
  aside record;
BEGIN
  -- The host's newest config snapshot, when some of its CIS results come from an older one, else NULL (#529): a changed
  -- config waits for CisEvaluationJob, or a rule change's run has re-evaluated only some rules on it. The one test behind
  -- the operator API's config_report_pending and the notices of the dashboard's pages.
  --
  -- A host evaluation names the newest snapshot on every evaluated row, so a host evaluated in full is never pending. A
  -- snapshot is written only when the config changed, so a report that changed nothing never makes one. A host with no
  -- evaluated row (no report, re-enrolled, no rule for its operating system) has no result to be behind.
  --
  -- The newest is CisEvaluation::LATEST_SNAPSHOT, rows set aside for a partition move (Partitions.with_set_aside) included.
  SELECT s.id, s.received_at INTO latest, latest_at FROM config_snapshots s WHERE s.host_id = host ORDER BY s.received_at DESC, s.id DESC LIMIT 1;
  IF to_regclass('public.config_snapshots_default_moving') IS NOT NULL THEN
    SELECT s.id, s.received_at INTO aside FROM config_snapshots_default_moving s WHERE s.host_id = host ORDER BY s.received_at DESC, s.id DESC LIMIT 1;
    IF aside.id IS NOT NULL AND (latest IS NULL OR (aside.received_at, aside.id) > (latest_at, latest)) THEN
      latest := aside.id;
    END IF;
  END IF;
  IF latest IS NULL THEN
    RETURN NULL;
  END IF;

  PERFORM 1 FROM cis_results r
    WHERE r.host_id = host AND r.result <> 'not_evaluated' AND (r.config_snapshot_id IS NULL OR r.config_snapshot_id < latest) LIMIT 1;
  RETURN CASE WHEN FOUND THEN latest END;
END;
$$;
