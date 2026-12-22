CREATE OR REPLACE FUNCTION host_distribution(os_id text, version_id text)
RETURNS text
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $$
  -- A host's distribution for the fleet views (UB-DASH, ADR 0036 decision 3, ADR 0026): the standard profile of its
  -- os-release ID and VERSION_ID in the fleet profile (Ecosystems::TABLE: 'Debian:13', 'Ubuntu:26.04:LTS'), 'other' for
  -- a release outside it (Ecosystems::DISTRIBUTION_OTHER), or NULL when the inventory names no os id. ID is compared
  -- lower-cased and VERSION_ID exactly, never as a number, as Ecosystems.for_os compares them. A Pro host is a host of
  -- its release, so it reads as its release's profile.
  --
  -- Ecosystems::TABLE says the same in Ruby, and a spec checks that the two agree row by row: a change to the table
  -- needs a new version of this function and a recount of the summaries (bin/rails compliance_summaries:rebuild).
  SELECT CASE
    WHEN os_id IS NULL THEN NULL
    WHEN lower(os_id) = 'debian' AND version_id = '13' THEN 'Debian:13'
    WHEN lower(os_id) = 'ubuntu' AND version_id = '26.04' THEN 'Ubuntu:26.04:LTS'
    ELSE 'other'
  END;
$$;
