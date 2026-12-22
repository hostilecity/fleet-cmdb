CREATE OR REPLACE FUNCTION cis_rule_counts_os_id(stable jsonb)
RETURNS text
LANGUAGE sql
IMMUTABLE PARALLEL SAFE
AS $$
  -- The os-release id CisRules::Evaluator matches applies_to against (os_known?): a string that is not blank in Ruby's
  -- sense, else NULL (os unknown). The bracket is CisRules::Evaluator::PRESENT_SQL, Ruby's white space whatever the
  -- database's locale ([:space:] would miss a no-break space; review of #424). One copy for the counts' triggers, the
  -- reconcile and CisPlatformCounts; spec/models/cis_rule_counts_os_spec.rb checks that it is PRESENT_SQL and agrees
  -- with the evaluator. Inlined by the planner.
  SELECT CASE WHEN jsonb_typeof(stable -> 'os' -> 'id') = 'string'
               AND (stable -> 'os' ->> 'id') ~ '[^\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]'
              THEN stable -> 'os' ->> 'id' END
$$;
