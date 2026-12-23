# Operating the nightly job

Namespace `sokanzu`. CronJob `sokanzu-sync` at 02:00 UTC daily, `sokanzu-reasoner` at 09:00 UTC on Sundays, both
`concurrencyPolicy: Forbid` and `backoffLimit: 0`: a rerun repeats every read (or every LLM call), so the next
scheduled run is the retry.

## Run it now

```bash
kubectl -n sokanzu create job --from=cronjob/sokanzu-sync sokanzu-sync-$(date +%s)
kubectl -n sokanzu logs -f job/<name> -c sync      # the run
kubectl -n sokanzu logs job/<name> -c writer       # the Neo4j writer and its dump
kubectl -n sokanzu create job --from=cronjob/sokanzu-reasoner sokanzu-reasoner-$(date +%s)
```

A healthy sync log, in order: two or more `running: … cartography …` lines, `facts: N assume edges`, `facts: N
EC2NodeClasses in <cluster>`, `facts: N edges rest on an unevaluated condition`, `strix hints: <product>: …`, one
`paths: <query>: N rows` per query that found something, `uploading … dumps/…`, `deleted pod sokanzu/neo4j-reader-0`,
`DefectDojo: N path(s) -> test T`, `strix hints: s3://…`, `DefectDojo: N new path picture(s)`, `done: <UTC time>`.

## Query the reader

```bash
kubectl -n sokanzu port-forward pod/neo4j-reader-0 7687:7687   # stays on 127.0.0.1
cypher-shell -a bolt://127.0.0.1:7687 -u neo4j \
  "MATCH (i:EC2Instance) WHERE i.metadatahttpputresponsehoplimit > 1 RETURN count(i)"
```

The password is `NEO4J_READER_PASSWORD` in the `sokanzu` Secret. Every write is refused.

## Failures

| Log says | Means | Do |
|---|---|---|
| `Cartography did not map account(s) <id>` | the account was listed but not synced by this run: usually the read role cannot be assumed (missing role, wrong ExternalId, the trust's `aws:PrincipalArn` does not name the sync role, or the sync role lacks `sts:AssumeRole` on it) | fix the role or the sync role's policy; the previous map stays live |
| `incomplete read: <target> <what>: <n> (last successful run: <m>)` | the completeness guard: a count is zero or below half of the last successful run's ([0005](../decisions/0005-completeness-guard.md)) | find the read error earlier in the log (throttling, 403, timeout). If the drop is real (a decommissioned node group, a cluster drained), drop the baseline below |
| `the Strix hand-off needs both STRIX_PRODUCTS_FILE and STRIX_RESULTS_BUCKET, or neither` | half-configured hand-off; nothing was read or uploaded | set both or remove both |
| a 403 from the Kubernetes API on `ec2nodeclasses` | the cluster's ClusterRole lacks `karpenter.k8s.aws` read | apply `examples/mapped-cluster` there; the run fails before the upload by design, so no finding closes on data it could not read |
| `the writer container failed` / `timed out waiting for …/dumped` | Neo4j exited or the dump failed or took over 30 minutes | the writer's log; usually memory (raise the writer's limit and heap together) |
| `DefectDojo import skipped: no DEFECTDOJO_API_TOKEN` | the Secret or its key is missing | not an error: the map and the hints still update |
| an HTTP error after `uploading` | DefectDojo or S3 refused; the new map is live, the baseline and the hints were not updated | fix and wait for the next run; findings stay as they were |
| `strix hints: <product>: not in the map` (warning) | no mapped production cluster runs that product's pods | expected until such a cluster is mapped; check the namespace or name prefix and `STRIX_CLUSTER_SUFFIX` |

Drop the baseline after a real drop, so the next run fails only on zero:

```bash
aws s3 rm "s3://<DUMP_BUCKET>/counts/" --recursive
```

## The reader is not Ready

Before the first successful sync there is no dump: the `fetch-dump` init container fails with `no dump in …/dumps/
yet; run the sync first` and retries. That is by design (a read-only Neo4j cannot create an empty database). Run
the sync; it restarts the reader on the new dump.

## The reasoner

`no LLM_API_KEY: nothing to do` or `no DEFECTDOJO_API_TOKEN: nothing to do`: a Secret is missing, the reasoner exits
0. `ranked N of M path(s); steps of K withheld, S step(s) rejected`: K paths got their own checked edges instead of
the model's steps; a high S over several weeks says the model or its prompt needs attention. `no active finding for
…: not imported yet?`: the reasoner ran before a sync imported that path; it is noted next week.
