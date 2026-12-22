# ADR 0034: An import's run re-matches only the hosts whose chunk verdicts changed

- Status: Accepted (approved by the owner, 2026-12-02; PR #332)
- Decision issue: #273
- Requirements: `FR-2.4`, `NFR-1`
- Supersedes: [ADR 0028](0028-content-addressed-package-sets.md) build note 4, for an advisory import's run. Re-matches of how packages are matched keep it.

## Context

Since #272, every amd64 and arm64 Debian host's signed kernel image is matched as source `linux`. An import's run batched the hosts on every set holding a chunk with a changed source (ADR 0028, build note 4), so an import that changed any `linux` advisory, which Debian does most days, re-matched every such host. Most of that work changes nothing: an advisory's text or aliases changed, or a new CVE is fixed below the installed kernel.

Build note 4 chose every chunk with a changed source because of a race. A host's own report can match a chunk again between the import's commit and its run. The run's own match then finds the verdicts already new, and comparing before and after would miss the other hosts on that chunk.

#273 listed three options. This builds the first one, fanning out only to sets whose chunk verdicts changed. The others were coalescing consecutive kernel imports' runs, and matching kernel images only at the running kernel's version. The owner closed both as not needed (2026-12-02), and no issue tracks them.

## Decision

1. **Every match records when a chunk's verdicts changed.** `chunk_evaluations.verdicts_version` is a number from that column's own sequence. A match compares each chunk's new verdicts (every column of `chunk_matches`, the base bucket included) and its not-evaluated list with what is stored, under the chunk locks. A chunk that changed is rewritten and gets a new number, drawn after the advisory data was read. An unchanged chunk keeps its rows and its number, and gets only the new stamp.
2. **An import's run has a bound.** `VulnerabilityMatchJob.after_import` draws it from the same sequence inside the import's transaction, before the data commits (an OSV import, or a tracker import that changed backports' versions). Sequences are not transactional, so any match that can see the import's data draws a larger number, whoever runs it: the run itself, or a host's own report in between, even one that read an older stamp before the import committed.
   - **The sequence keeps `CACHE 1`**, PostgreSQL's default, as the migration creates it. With a larger cache each session takes a block of numbers in advance, so a later draw in another session can return a smaller number, and that ordering breaks. Do not tune it.
3. **Its hosts** are those on sets holding a chunk numbered above the bound, by the set they are on and by the set their findings were last moved from, plus the hosts with no evaluation with data. The owner accepted the moved-from set (2026-12-02): it slightly widens build note 4's rule, which looked only at the current set, so a host that is not evaluated now has the findings it keeps triaged from the new bases, as triage runs do.
   - The sets are found once, as the run splits, with one probe of the sets' GIN index per changed chunk, and stored in `advisory_run_sets`. Each batch probes that table by key, so its cost follows its own hosts, not changed chunks times sets (review of #332).
   - The hosts are read as one `IN` over a `UNION` with the hosts never evaluated, not an `OR`. PostgreSQL re-reads an OR'd subquery that is too large to hash for every host.
4. **Kills, resumes and supersession.** The number commits with the rows, and the bound is fixed in the run's scope, so a page matched again after a kill finds its rows equal and keeps its number.
   - **At its split,** a run supersedes the runs it covers, and splits with the lowest of their bounds. If one of them has no bound, it splits with none, under build note 4's rule, which covers both. So a failed re-match without a bound is superseded as before, and Data sources clears.
   - **Once split,** its hosts are fixed. A fan-out that runs again (a resume, a retry, or a second fan-out) supersedes only covered runs whose bound is at or above its own. A covered run whose row became visible after the split, with a lower bound, is left to run (review of #332).
5. **Re-matches of how packages are matched** (`vulnerabilities:rematch`, `vulnerabilities:rematch_backports`, #270's migration) have no bound and keep build note 4's rule. A change of code or configuration draws no number before reports start using it.
   - **Exception, for a migration only** (#465, `20261221465001`): a re-match that a migration queues may have a bound when the bound is drawn before any process matches the new way. The deploy removes the old containers, and the new one migrates before it serves or runs a job, so every chunk the change moves gets a larger number. The condition does not hold for a re-match started on a running server (`vulnerabilities:rematch`), nor where old and new processes run side by side: those keep having no bound.

## Why no host is missed

A host's transitions read its set's chunk verdicts and not-evaluated lists. So its findings move only when one of those changes: a finding opens, moves, or resolves with its verdict, and a `keep_only` verdict (#274) is a verdict like any other. Every such change caused by the import's data is written by a match that drew its number after reading that data, so it is above the bound.

There is one exception. When a verdict is gone, the transitions also read advisory data to decide whether to resolve the finding, not only to name the resolution. `VulnerabilityMatcher::Run#resolved` (`cmdb/app/services/vulnerability_matcher.rb:480`) leaves a backport's finding open (`next`) while a release it can be built from tracks nothing for its source. That reads `AdvisoryPackage`, and `Backports.from_versions`, which depends on the time (`versions_fresh?`).
- **Before,** such a finding was looked at again on every import of its source. **Now** that happens only when a verdict on the host's set changes.
- It needs the chunk's `keep_only` verdict and the resolution to disagree, which takes a freshness change between the match and the transitions. So it is rare, and it leaves the finding open, which is the cautious direction.

## Consequences

- An import that changes an advisory's text, aliases, or a range no installed version is in re-matches no host. One that changes what a kernel is affected by, or its fix, still re-matches every host on that kernel's chunks, as it must.
- An unchanged chunk is no longer rewritten when it is matched again, so a kernel import writes far less to `chunk_matches`.
- The migration adds a column with a constant default, then attaches the sequence: no rewrite of `chunk_evaluations`. Rows from before the upgrade read 0. One index build over the table. A second migration adds the empty `advisory_run_sets` table.
- **`advisory_run_sets` volume.** A run writes one row per set it reaches, at its split. A kernel-wide change at a million hosts writes about 900,000 rows, about 70 MB with the key, in the split's transaction (about 12 to 15 s with the host read, under the run row locks; [upgrades.md](../operations/upgrades.md#re-matching-only-the-hosts-whose-chunk-verdicts-changed-273)). The rows are deleted after the commit that finishes or supersedes the run, about 0.3 s for 900,000, which leaves as many dead tuples for autovacuum after every such run. Runs that reach few sets write and delete few rows.
- **Who keeps them.** A failed run keeps its rows on purpose: its retry (**Re-match the remaining hosts**) carries on from its remaining batches, which find their hosts only through them, so deleting them on failure would skip every changed host. They go when the run is retried and finishes, or when a later import's run covers it and supersedes it. A failed run that nobody retries and no later import covers keeps them indefinitely, because the 30-day prune deletes only finished and superseded runs. Rows whose after-commit delete was lost to a crash go with their run, by the prune's cascade, 30 days after it finished.
- Measured in [upgrades.md](../operations/upgrades.md#re-matching-only-the-hosts-whose-chunk-verdicts-changed-273).
