# Local quickstart

The fastest way to understand an attack graph is to click through one. Neo4j Browser draws each query result as a
picture: start from one pod and expand outward.

## A. The demo map (no cloud access, about 2 minutes)

Needs [uv](https://docs.astral.sh/uv/), [just](https://just.systems) and a Docker engine.

```bash
just setup     # the locked Python environment
just demo      # a throwaway Neo4j on 127.0.0.1, the synthetic map, the engine; prints the paths
```

`just demo` starts Neo4j 5.26 Community with its data in memory, loads `demo/graph.cypher` (two fake accounts, one
fake EKS cluster), runs what the nightly sync runs after Cartography (facts, every named query, the Strix hints) and
writes what the sync would send on to `demo/out/`: `paths.json`, `findings.json` (the DefectDojo report),
`pictures/*.png` and `hypotheses/*.md`. Expect four paths: the pod → node → IMDS → node role chain (twice: from the
pods and from the Karpenter EC2NodeClass) and two cross-account assumes, one Medium because its trust rests on an
`aws:SourceVpc` condition nobody evaluated. A trust narrowed by `aws:PrincipalArn` to other roles and a pod on a node
with hop limit 1 do not become paths.

Then open Neo4j Browser at http://127.0.0.1:17474 (connect to `bolt://127.0.0.1:17687`, user `neo4j`, password
`sokanzu-demo`) and try:

```cypher
MATCH path = (p:KubernetesPod)-[:RUNS_ON]->(:KubernetesNode)-[:IS_INSTANCE]->(i:EC2Instance)
             -[:STS_ASSUMEROLE_ALLOW]->(r:AWSRole)
WHERE i.metadatahttpputresponsehoplimit > 1
RETURN path
```

Return the path, not the end points, or Browser has no links to draw. Click a label chip (for example
`KubernetesPod`) and set its caption to `name`; double-click a circle to expand its links. `just demo-down` stops
it; nothing is kept. Ports: `SOKANZU_DEMO_HTTP_PORT`, `SOKANZU_DEMO_BOLT_PORT`.

## B. A map of your own AWS (about 15 minutes)

This reads real configuration with your own credentials. Read the cautions first.

```bash
# 1. A Neo4j bound to this machine only (data in memory: stop it and the map is gone).
docker run -d --rm --name sokanzu-local --label io.sokanzu.local=mine \
  -p 127.0.0.1:7474:7474 -p 127.0.0.1:7687:7687 \
  --mount type=tmpfs,destination=/data -e NEO4J_AUTH=neo4j/choose-a-local-password \
  neo4j:5.26.35-community
# 2. Cartography from the same image Sōkanzu runs (or pip install cartography==0.145.0 into Python 3.13).
#    Use an AWS config file that holds ONLY the profiles you want: --aws-sync-all-profiles maps every one.
docker run --rm --network host -v "$PWD/aws-config:/aws-config:ro" -e AWS_CONFIG_FILE=/aws-config \
  -e NEO4J_PASSWORD=choose-a-local-password ghcr.io/sokanzu-sec/sokanzu:0.1.0 cartography \
  --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j --neo4j-password-env-var NEO4J_PASSWORD \
  --selected-modules aws --aws-sync-all-profiles --aws-regions us-east-1
```

For Kubernetes, add a run with `--selected-modules kubernetes --k8s-kubeconfig <file>` and a kubeconfig that holds
only the cluster you want. On Linux `--network host` reaches the host's 127.0.0.1; with Docker Desktop or a VM-based
engine, use the engine's host address instead.

Cautions:

- **This is a map of how to break in.** Keep Neo4j on 127.0.0.1. Never commit or share a dump; remove it after
  use: `docker rm -f sokanzu-local`.
- **It runs as you.** Your credentials are usually wider than the read role; Cartography only reads, but the
  provider's audit log records every call under your name.
- **No facts step.** Plain Cartography does not draw the `:root`-trust edges, so the cross-account query finds less
  than the real job does. `demo/run_demo.py` shows how the job adds them (`sync.analyze`).

## C. The tests

```bash
just test        # unit tests; the real-Neo4j tests are skipped
just test-all    # every test, on a disposable Neo4j on 127.0.0.1:17689
just lint
just image       # the image for linux/amd64 and linux/arm64, loaded locally
```
