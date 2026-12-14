CREATE OR REPLACE FUNCTION host_distribution_name(os_id text, version_id text)
RETURNS text
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $$
  -- A host's distribution as the fleet views name it (UB-DASH, approved mockups ubuntu/fleet.html and words.html), and
  -- the key the fleet list's Distribution column sorts by ("sorts by display name, then host name"): the fleet
  -- profile's name (Ecosystems::DISTRIBUTION_NAMES: 'Debian 13', 'Ubuntu 26.04 LTS'), '<Release>: not in the fleet
  -- profile' outside it (FleetDistributions.release_name: the ID's first 32 characters capitalised, then VERSION_ID's
  -- first 16), or 'Not reported' when no os id is reported. Ruby says the same, and a spec checks that they agree.
  SELECT CASE host_distribution(os_id, version_id)
    WHEN 'Debian:13' THEN 'Debian 13'
    WHEN 'Ubuntu:26.04:LTS' THEN 'Ubuntu 26.04 LTS'
    WHEN 'other' THEN COALESCE(NULLIF(upper(left(os_id, 1)) || lower(substr(os_id, 2, 31)), ''), 'Unknown')
                      || COALESCE(' ' || left(version_id, 16), '') || ': not in the fleet profile'
    ELSE 'Not reported'
  END;
$$;
