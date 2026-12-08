CREATE OR REPLACE FUNCTION advisory_cve_ids(advisory_id varchar, aliases varchar[])
RETURNS varchar[]
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $$
  -- An advisory's CVE ids (UB-CVE-IDS, ADR 0036 section 4): its id and every alias, each with a distribution prefix
  -- removed (Ecosystems::ADVISORY_PREFIXES: DEBIAN-, UBUNTU-), kept when what is left is a CVE id, sorted and
  -- distinct. AdvisoryCves.of says it in Ruby; a spec checks that the two agree, prefixes included.
  SELECT ARRAY(
    SELECT DISTINCT s.cve FROM (
      SELECT regexp_replace(u.id, '^(DEBIAN-|UBUNTU-)', '')::varchar AS cve
      FROM unnest(array_prepend(advisory_id, aliases)) AS u(id)) AS s
    WHERE s.cve ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'
    ORDER BY s.cve);
$$;
