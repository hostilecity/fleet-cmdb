# ADR 0034: An import's run re-matches only the hosts whose chunk verdicts changed

- Status: Proposed (needs the owner's OK; #273)
- Decision issue: #273
- Requirements: `FR-2.4`, `NFR-1`
- Supersedes: [ADR 0028](0028-content-addressed-package-sets.md) build note 4, for an advisory import's run. Re-matches of how packages are matched keep it.

## Context

Since #272, every amd64 and arm64 Debian host's signed kernel image is matched as source `linux`. An import's run batched the hosts on every set holding a chunk with a changed source (ADR 0028, build note 4), so an import that changed any `linux` advisory, which Debian does most days, re-matched every such host. Most of that work changes nothing: an advisory's text or aliases changed, or a new CVE is fixed below the installed kernel.

Build note 4 chose every chunk with a changed source because of a race. A host's own report can match a chunk again between the import's commit and its run. The run's own match then finds the verdicts already new, and comparing before and after would miss the other hosts on that chunk.

#273 listed three options. This builds the first one, fanning out only to sets whose chunk verdicts changed. The others were coalescing consecutive kernel imports' runs, and matching kernel images only at the running kernel's version, which needs the inventory in matching and belongs with #259.

## Decision

1. **Every match records when a chunk's verdicts changed.** `chunk_evaluations.verdicts_version` is a number from that column's own sequence. A match compares each chunk's new verdicts (every column of `chunk_matches`, the base bucket included) and its not-evaluated list with what is stored, under the chunk locks. A chunk that changed is rewritten and gets a new number, drawn after the advisory data was read. An unchanged chunk keeps its rows and its number, and gets only the new stamp.
2. **An import's run has a bound.** `VulnerabilityMatchJob.after_import` draws it from the same sequence inside the import's transaction, before the data commits (an OSV import, or a tracker import that changed backports' versions). Sequences are not transactional, so any match that can see the import's data draws a larger number, whoever runs it: the run itself, or a host's own report in between, even one that read an older stamp before the import committed.
3. **Its hosts** are those on sets holding a chunk numbered above the bound, by the set they are on and by the set their findings were last moved from, plus the hosts with no evaluation with data.
4. **Kills, resumes and supersession.** The number commits with the rows, and the bound is fixed in the run's scope, so a page matched again after a kill finds its rows equal and keeps its number. A run with a bound supersedes only runs with one, and splits with the lowest of their bounds.
5. **Re-matches of how packages are matched** (`vulnerabilities:rematch`, `vulnerabilities:rematch_backports`, #270's migration) have no bound and keep build note 4's rule. A change of code or configuration draws no number before reports start using it.

## Why no host is missed

A host's transitions read only its set's chunk verdicts and not-evaluated lists (plus advisory data when a verdict is gone, to name the resolution). So its findings move only when one of those changes. A resolution needs its verdict to go, and a `keep_only` verdict (#274) is a verdict like any other. Every such change caused by the import's data is written by a match that drew its number after reading that data, so it is above the bound.

## Consequences

- An import that changes an advisory's text, aliases, or a range no installed version is in re-matches no host. One that changes what a kernel is affected by, or its fix, still re-matches every host on that kernel's chunks, as it must.
- An unchanged chunk is no longer rewritten when it is matched again, so a kernel import writes far less to `chunk_matches`.
- The migration adds a column with a constant default, then attaches the sequence: no rewrite of `chunk_evaluations`. Rows from before the upgrade read 0. One index build over the table.
- Measured in [upgrades.md](../operations/upgrades.md#re-matching-only-the-hosts-whose-chunk-verdicts-changed-273).
