# Architecture

![Sōkanzu architecture](images/architecture.svg)

Sōkanzu runs as two Kubernetes CronJobs and one StatefulSet in one namespace (`deploy/kustomize/base`), all from
two images: `ghcr.io/sokanzu-sec/sokanzu` (Python, the pinned Cartography and this package) and the official Neo4j
5.26 Community image. The reasons for each choice are in [decisions/](decisions/README.md).

This page describes what is built (0.1.0). Decisions 0012 to 0018 are accepted and not built; nothing below does
what they describe yet.

## The nightly run

One pod, two containers sharing an emptyDir `/handoff`:

```
sync container (sokanzu sync)                              writer container (Neo4j, 127.0.0.1)
 1  Cartography: every account in accounts.txt  ─────────▶  graph
    (one run, each account through its read role)
    → every account must be in the graph as synced by this run
 2  Cartography: every cluster in clusters.txt  ─────────▶  graph
    (one run per cluster, as the read role of its account; its EKS access entry)
    + list the cluster's Karpenter EC2NodeClasses
    completeness guard: counts vs the last successful run's (counts/ in the bucket)
 3  facts: assume edges from the trust policies (iam:ListRoles), EC2NodeClasses, unverified_keys
    named queries → /handoff/paths.json;  Strix hints → /handoff/hypotheses/*.md (when configured)
    touch /handoff/synced  ────────────────────────────────▶  stop Neo4j, dump → /handoff/neo4j.dump
                           ◀────────────────────────────────  touch /handoff/dumped
 4  upload dumps/<UTC time>.dump and paths/<UTC time>.json; delete pod neo4j-reader-0 (it reloads)
 5  DefectDojo reimport (one finding per row); hints → hypotheses/<product>.md; counts/<UTC time>.json
 6  attach each active finding's path picture when its finding does not have it yet
```

Any failure in steps 1-3 writes `/handoff/failed` instead: the writer stops without a dump, nothing is uploaded and
the reader keeps the last complete map. A failure in steps 4-6 fails the Job after the new map is live; the counts
(the guard's baseline) are written only once the import and the hints succeeded, and pictures come last.

## The reader

`neo4j-reader-0`: an init container (`sokanzu fetch-dump`) copies the newest `dumps/*.dump`; the Neo4j container
(`reader.sh`) loads it, sets the password from the `sokanzu` Secret and runs with
`server.databases.default_to_read_only=true` and Cypher's network access blocked. Before the first sync there is no
dump: the init container fails and the pod stays not Ready, by design (a read-only Neo4j cannot create an empty
database). Its data is an emptyDir: the dump in S3 is the state.

## The weekly reasoner

`sokanzu reason` reruns the named queries on the reader, asks an LLM (any OpenAI-compatible endpoint) to rank the
paths and explain each in steps, verifies every step's edge in the graph and adds one note per ranked DefectDojo
finding ([0006](decisions/0006-checked-steps-only.md)). Without `LLM_API_KEY` or `DEFECTDOJO_API_TOKEN` it does
nothing.

## Facts

What Cartography does not draw, added after it runs (`src/sokanzu/facts.py`, [0004](decisions/0004-iam-condition-handling.md)):

| Added | Why |
|---|---|
| `(principal)-[:AP_CAN_ASSUME {via, external_id, statement, has_condition, condition_keys}]->(role)` | the role trusts the principal, its whole account (`:root`) or `*`, and the principal's own policy allows `sts:AssumeRole` on it; `aws:PrincipalArn` evaluated, other keys marked |
| `unverified_keys` on `STATEMENT`, `TRUSTS_AWS_PRINCIPAL` and every edge that gives a role to a service's resource | the condition keys nobody evaluated; the queries and the reasoner read this first |
| `(:KubernetesCluster)-[:RESOURCE]->(:KarpenterEC2NodeClass {name, hop_limit, http_tokens, http_endpoint, role})-[:AP_INSTANCE_ROLE]->(:AWSRole)` | Karpenter replaces nodes all day; the class holds the IMDS setting even when none of its nodes runs. Karpenter's defaults apply where the spec leaves a field out |

Every fact carries `source: 'sokanzu-facts'` where it is a node or edge of its own.

## Paths

A query is a file in `src/sokanzu/queries/` (or a directory named by `QUERIES_DIR`): header lines, then Cypher.

```cypher
// title: Pods reach their node's instance role through IMDS
// severity: High
// regression: IMDS hop limit 1 with IMDSv2 required on every node, or no metadata route from pods
MATCH ...
RETURN <key> AS key, <title> AS title, path, <grant> AS extension, {...} AS details
```

| Column | Meaning |
|---|---|
| `key` | list of stable strings (ARNs, cluster ids) that identify the path across runs |
| `title` | one line naming the hops |
| `severity` | optional; overrides the header's for this row (for example Medium for a path resting on an unevaluated condition) |
| `path` | the cited path; every node and edge exists in the graph |
| `prefix`, `extension` | optional paths that end where `path` starts, or start where it ends |
| `details` | a map of counts and properties |

Each row is serialised with every node's Cartography `id`, so an edge is cited as `(from id, type, to id)`: the
verifier re-checks exactly those edges. The row's finding key hashes the query name, the severity and `key`, so a
path keeps one DefectDojo finding across runs, and a severity change opens a new finding and closes the old one.
The `regression` header names the fix that removes the path; the finding says "Closed by: …".

| Query | Finds |
|---|---|
| `pod-node-role-imds` | pods on instances whose metadata service allows more than one hop (or IMDSv1), one row per cluster and node role, with the role's broadest data-reading or identity-moving grant |
| `nodeclass-imds-hop-limit` | the same, from the Karpenter EC2NodeClass setting |
| `workload-cross-account-assume` | a workload identity (an IRSA role: every pod, and every CI step that runs as a pod) that can assume a role in another account; Medium when it rests on an unevaluated condition |

## The image

`Dockerfile`, two stages on `python:3.13-slim` (pinned by multi-arch digest):

1. **Build.** `uv sync --locked` installs Cartography 0.145.0 and everything it needs into `/opt/sokanzu` from
   `uv.lock`, checking every wheel against the hash in the lock. `src/sokanzu` is copied into that environment, not
   built. The only network access is the package index, and nothing is fetched that the lock does not pin.
2. **Runtime.** The same base without pip (or the copy in `ensurepip`) and without setuid or setgid bits, plus
   `/opt/sokanzu`, owned by root. The process runs as uid 10001 and owns no file in the image, so it cannot change
   the code it runs.

`uv.lock` is the one list of versions: the tests install from it (`just setup`) and the image installs from it, so
the tests run against the code the image runs. `pyproject.toml` pins Cartography, boto3, kubernetes and neo4j
exactly, and CI checks the built image against those pins (`just image-check`). The versions of the other packages
are held by `[tool.uv] constraint-dependencies` at what the Cartography 0.145.0 image shipped, which Sōkanzu was
built on before ([0019](decisions/0019-own-image-base.md)).

Dependabot opens pull requests for a new digest or patch release of the Python image (the operating system and the
interpreter together), for the uv image, and in `uv.lock` for the development tools (pytest, ruff) and the pins of
kubernetes and Cartography, as far as the constraints allow. While the constraints are in place it cannot move any
other Python package in the image, also not for a security fix: that bump is made by hand
([how](runbooks/appsec-scans.md#a-result-fix-it-or-set-it-aside-in-the-repository)).

Entry point: `python -m sokanzu <sync | reason | fetch-dump | token | cartography | version>`.

## Security boundaries

| Boundary | How |
|---|---|
| The map reads, never writes | the read role is SecurityAudit plus a deny on data reads; the cluster role lists exactly what Cartography reads and no Secrets ([integration](integration.md)) |
| Nobody but the sync writes the graph | the writer listens on 127.0.0.1 inside the sync pod, without a Service |
| Consumers cannot change the graph | the reader's database is read-only for every user |
| The graph cannot be read out over the network | Cypher's IP blocklist covers every address; the reader accepts Bolt from its namespace only |
| The model cannot invent or act | read-only Cypher is its only tool, with limits; code checks every step; no cloud identity, no Kubernetes token, egress only to the reader, the LLM endpoint and DefectDojo |
| No production identifier reaches the tester | the Strix hints are fixed generic text ([0010](decisions/0010-strix-hints-without-identifiers.md)) |
| A pod cannot borrow the node's role | every NetworkPolicy excludes 169.254.169.254; the IRSA token reaches the sync container only |
| The reader never holds the map's cross-account rights | separate cloud identities: the sync's assumes the read roles; the reader's reads dumps only |
| The restricted Pod Security Standard | enforced on the namespace; every container non-root, read-only root filesystem, no privilege escalation, all capabilities dropped |

## What the map does not hold

- Kubernetes Secrets: the cluster role cannot list them (a list returns every value). Cartography links a pod to a
  Secret only through the Secret's node, so the map holds no pod-to-Secret link.
- SCPs, RCPs and permission boundaries: not evaluated.
- Most IAM conditions: see [0004](decisions/0004-iam-condition-handling.md), including the trust-policy Deny limit.
- Findings of other scanners: not yet attached to the graph (roadmap).
