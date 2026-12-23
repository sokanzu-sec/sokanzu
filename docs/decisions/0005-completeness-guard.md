# 0005. A run that read too little uploads, imports and closes nothing

Status: Accepted

## Context

Cartography logs many read errors (throttling, an expired token, a 403) and still exits 0. The DefectDojo import
uses `close_old_findings=true`, so a path a fix removed closes on the next run. On a partial map that is a disaster:
every path that rests on the missing part closes as if fixed, and its triage history goes with it.

## Decision

Before anything is uploaded, the sync counts what this run read, per target, with this run's update tag:

| Target | Counts |
|---|---|
| each mapped account | EC2 instances, IAM policy statements |
| each mapped cluster | pods, nodes |

It compares them with the newest `counts/<UTC time>.json` in the bucket. A count that is zero, or less than half of
that baseline, fails the run: no dump upload, no import, nothing closes, and the reader keeps the last complete map.
The run also fails when an expected account is not in the graph as synced by this run (a stub node Cartography
writes for an account named in another account's trust does not count).

The baseline is written only after the import and the Strix hints succeeded, so the newest one is always the last
successful run.

## Residual risk

- A partial read that loses no more than half of a count passes, for example a pod list that breaks off after more
  than half of the pods. The findings that rest only on the missing part close; they reopen on the next complete
  run.
- Reads that are not counted (role trusts, for example) are not guarded.
- A new account or cluster has no baseline, so only zero fails it; one that really has no EC2 instance or no pod
  cannot be mapped.
- A real drop of more than half (a decommissioned node group) fails every night until someone deletes the
  baseline (docs/runbooks/operating-the-nightly-job.md).

## Consequences

The guard is a cheap, explainable heuristic, not a proof of completeness. It errs towards failing a run, which only
delays fresh findings by a day.
