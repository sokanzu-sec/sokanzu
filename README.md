# Sōkanzu (相関図)

[![ci](https://github.com/sokanzu-sec/sokanzu/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sokanzu-sec/sokanzu/actions/workflows/ci.yml)
[![appsec](https://github.com/sokanzu-sec/sokanzu/actions/workflows/appsec.yml/badge.svg?branch=main)](https://github.com/sokanzu-sec/sokanzu/actions/workflows/appsec.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sokanzu-sec/sokanzu/badge)](https://scorecard.dev/viewer/?uri=github.com/sokanzu-sec/sokanzu)

**Attack paths across AWS and Kubernetes, found by code, explained by an LLM, checked by code, decided by a
person.**

Sōkanzu ("correlation diagram") maps your AWS accounts and EKS clusters with
[Cartography](https://github.com/cartography-cncf/cartography) into Neo4j every night, adds the facts Cartography
does not draw, runs a library of named Cypher queries, and sends one unverified finding per attack path to
[DefectDojo](https://github.com/DefectDojo/django-DefectDojo), with the path as numbered steps and as a picture.
Once a week an LLM ranks the paths and explains them in steps, and code checks every step against the graph before
anything is published. Optionally, it hands each application a generic hint for [Strix](https://github.com/usestrix/strix)
to try to prove on staging.

## Findings are dots, attacks are lines

Scanners report single weaknesses, each true alone:

- this node's instance metadata service allows 3 network hops;
- this node role can read every SSM parameter;
- this pod runs on that node.

None says "a shell in this pod reads our production secrets". That sentence is a line through three dots:

```
pod ─RUNS_ON─▶ node ─IS_INSTANCE─▶ EC2 instance (hop limit 3) ─STS_ASSUMEROLE_ALLOW─▶ node role ─▶ ssm:GetParameter on *
```

Sōkanzu finds the lines. The two chains it was built for both cross the border between Kubernetes and AWS IAM,
which is why no AWS-only or Kubernetes-only tool sees them:

| Query | Finds |
|---|---|
| `pod-node-role-imds` | pods that reach their node's instance role through IMDS (hop limit above 1, or IMDSv1), with the role's broadest data or identity grant |
| `nodeclass-imds-hop-limit` | the same, from the Karpenter EC2NodeClass that decides it, even while no node of it runs |
| `workload-cross-account-assume` | a workload identity (IRSA: every pod, every CI step that runs as a pod) that can assume a role in another account, including through a trust of its whole account (`:root`) or of `*` |

![A path picture, drawn by code from the graph](docs/images/path-picture-example.png)

## How it works

![Architecture](docs/images/architecture.svg)

- **Engine first.** Named queries in git find the paths: the same input gives the same rows every day, and a query
  doubles as a regression test for the fix that removes its path. In what is built today the LLM never decides what
  a path is; [0012](docs/decisions/0012-llm-proposed-paths.md) (accepted, not built) lets it also propose paths, as
  findings.
- **Conditions are evaluated or marked, never ignored.** `aws:PrincipalArn` is evaluated; any other IAM condition
  keeps the path, one severity lower, labelled `unverified condition: <keys>`.
- **A partial map changes nothing.** Cartography logs read errors and exits 0; a completeness guard stops a run
  that read far less than the last one, so no finding closes on missing data.
- **Read-only by construction.** The writer lives on 127.0.0.1 inside the nightly pod; everyone else queries a
  reader whose database refuses writes and whose Cypher cannot open a network connection. Neo4j Community, no
  licence.
- **Checked steps only.** The LLM's explanation is a list of steps, each one edge; code publishes them only if every
  edge is in the graph and on the path.
- **The map is a crown jewel.** The read role reads metadata, never data; the cluster role cannot list Secrets;
  nothing leaves for the tester but generic text.

More: [concepts from zero](docs/concepts.md), [architecture](docs/architecture.md), [decisions](docs/decisions/README.md).

## Quickstart

No cloud access needed. Requires [uv](https://docs.astral.sh/uv/), [just](https://just.systems) and a Docker engine.

```bash
just setup
just demo        # a throwaway Neo4j on 127.0.0.1, a synthetic map, the whole engine
```

It prints four paths found in a synthetic map (fake accounts `111111111111` and `222222222222`), writes the
DefectDojo report, the pictures and the Strix hints to `demo/out/`, and leaves Neo4j Browser on
http://127.0.0.1:17474 for you to explore. `just demo-down` removes it. Then:
[local quickstart](docs/runbooks/local-quickstart.md) (including a map of your own AWS).

```bash
just test-all    # every test, including the queries against a real Neo4j
just lint
just image       # linux/amd64 and linux/arm64
just appsec      # the security scans CI runs, in pinned containers
```

## Deploy

Sōkanzu runs as two CronJobs and a StatefulSet in one namespace, from `deploy/kustomize/base` and the image
`ghcr.io/sokanzu-sec/sokanzu:<version>` (signed with cosign, SBOM attached). Your deployment supplies the read
role in each account, two roles for the sync and the reader, a bucket, an EKS access entry per cluster, and
DefectDojo and LLM settings: [integration](docs/integration.md), with a complete fake-valued example in
[deploy/kustomize/examples](deploy/kustomize/examples/README.md). Operating it:
[runbooks](docs/runbooks/README.md).

## Status

Alpha: first release 0.1.0. Three path queries, AWS and EKS only. Not evaluated: SCPs, RCPs, permission boundaries,
most IAM conditions and some Deny statements in trust policies ([0004](docs/decisions/0004-iam-condition-handling.md)).
Every path is a hypothesis until a person or a test proves it. Next: [roadmap](docs/roadmap.md).

## Security

A deployed map describes how to break into your infrastructure. Keep the reader, the bucket and any local copy as
private as your secrets. To report a vulnerability in Sōkanzu itself, see [SECURITY.md](SECURITY.md).

The repository scans itself on every change and every week: Opengrep, osv-scanner, Trivy and zizmor report to
GitHub code scanning, and OpenSSF Scorecard scores how the repository is kept
([AppSec scans](docs/runbooks/appsec-scans.md)).

## License

Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). Where it came from: [provenance](docs/provenance.md).
