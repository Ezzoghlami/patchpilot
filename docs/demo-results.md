# Demo results and interpretation

## Reported comparison

The README records the following results for the demo application after two pull requests:

| Metric | Before | After |
|---|---:|---:|
| Total findings | 566 | 239 |
| P1 findings | 10 | 0 |
| Known-exploited findings | 2 | 0 |

A later scan recorded 241 total findings and still 0 P1 findings. The README notes that totals depend on the vulnerability database at scan time.

## What the numbers demonstrate

For this specific demo comparison, the candidate image had fewer total findings, no P1 findings under PatchPilot's ranking rules, and no known-exploited findings reported by the scan at that time. The project also records before/after P1 identifiers in its Kubernetes VulnerabilityReport resources when a replacement is observed and successfully scanned.

## What the numbers do not demonstrate

- They do not prove that the image contains no vulnerabilities.
- They do not guarantee that a future scan will return the same totals.
- They do not establish that every finding is exploitable in the running application.
- They do not prove application compatibility, functional correctness, or production readiness.
- They do not establish that all namespaces or all container types are protected by admission policies.

## Reproducing and reporting results

Use the end-to-end script in a disposable environment and preserve its output, scan timestamps, and relevant image digests. Report the scanner/database context and distinguish a skipped check from a passed check. Avoid presenting the demo figures as general PatchPilot performance guarantees.
