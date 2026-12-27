# Concepts, from zero

Read this once, top to bottom. It assumes you know what an AWS IAM role and a Kubernetes pod are, nothing more.

## 1. The problem: findings are dots, attacks are lines

Scanners give you lists. Each item is true alone: "this node allows instance metadata hop limit 3", "this role can
read every SSM parameter", "this pod runs on that node". None of them says "an attacker who gets a shell in this pod
can read our production secrets". That sentence is a line through three dots. An attack path is that line, and to
find lines you need a map that knows how the dots connect.

An attacker does not think in lists. An attacker thinks in chains.

## 2. The analogy

| Part | Plays the role of | Does |
|---|---|---|
| Cartography | surveyor | walks every AWS account and cluster, read-only, and writes down what exists and how it connects |
| Neo4j | atlas | stores the map in a form that is fast to follow from point to point |
| Facts step | corrections to the atlas | adds roads the surveyor cannot see (`:root` trusts, hop limits) and leaves out roads a condition closes |
| Named queries | route planner | asks fixed questions: "is there a road from any pod to a role that reads secrets?" |
| LLM reasoner | tour guide | ranks the routes and tells the story of each in plain words |
| Verifier | fact-checker | checks that every road the guide names is in the atlas; if one is not, the story is withheld |
| DefectDojo | ticket desk | keeps one finding per route, with an owner, so a person acts on it |
| Strix | field tester | goes to staging and tries to walk a route that starts at an app |

## 3. Engine, inbox, prover

If DefectDojo never queries the graph, what is the graph for? It is a split of jobs, the same one a logging stack
has:

| Logging world | Security world (Sōkanzu) | Job |
|---|---|---|
| a log shipper | Cartography + facts | collect |
| a log store | Neo4j | store and answer any question |
| the store's explore UI | Neo4j Browser | raw exploration |
| alert rules | named Cypher queries | fixed questions on a schedule |
| the alert's ticket | DefectDojo | someone owns and fixes it |

**Sōkanzu is the engine**: only it knows how things connect. **DefectDojo is the inbox**, not the dashboard: it
holds copies of the rows the queries produce. **Strix is the prover**: it tries the weakness on staging and returns
proof or nothing.

| Question | Who answers | Kind of answer |
|---|---|---|
| What is weak? | scanners (Prowler, Trivy, nuclei, ZAP …) | single findings (dots) |
| How do the weak things connect? | Sōkanzu | hypotheses (lines) from configuration |
| Which line matters most, and why? | the reasoner and its verifier | a ranked, checked explanation |
| Can someone actually walk it? | Strix (staging), a person | proof, or nothing |

The map says "could". A tester says "can". A path stays unverified until a person or a test proves it.

## 4. What Cartography is

An open-source tool (CNCF Sandbox) that calls cloud and Kubernetes APIs with read-only rights and writes what it
finds into a graph. For this project it writes, among much else:

```
(:KubernetesPod)-[:RUNS_ON]->(:KubernetesNode)
(:KubernetesNode)-[:IS_INSTANCE]->(:EC2Instance)
(:EC2Instance)-[:STS_ASSUMEROLE_ALLOW]->(:AWSRole)
(:AWSRole)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement)
(:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal)
(:KubernetesServiceAccount)-[:ASSUMES_ROLE]->(:AWSRole)
```

It builds the map; it does not find paths in a general way. It is the only maintained tool we found that links
Kubernetes objects to AWS IAM in one graph, and the chains that matter cross that border
([0002](decisions/0002-cartography-as-the-map.md)).

## 5. What Neo4j is

A graph database: nodes (things) and relationships (arrows between things). You ask in Cypher, a query language
that looks like ASCII art of the path you want:

```cypher
// "Find any pod whose node can give out a role that can read SSM parameters"
MATCH (p:KubernetesPod)-[:RUNS_ON]->(:KubernetesNode)-[:IS_INSTANCE]->(i:EC2Instance)
      -[:STS_ASSUMEROLE_ALLOW]->(r:AWSRole)-[:POLICY]->()-[:STATEMENT]->(s)
WHERE i.metadatahttpputresponsehoplimit > 1
  AND 'ssm:GetParameter' IN s.action
RETURN p.name, r.name
```

(Illustrative; the real query is `src/sokanzu/queries/pod-node-role-imds.cypher`.)

Why a graph and not SQL: a path has an unknown number of hops. In SQL each hop is another join, and "any number of
hops" is a recursive query that is slow and hard to read. A graph database follows arrows directly; the question
looks like the answer.

Why two Community instances: the writer exists only inside the nightly job; it builds the map, then stops
(Community can dump only a stopped database). The reader loads the newest dump read-only. People and the LLM query
only the reader. Read-only comes from the design, not from a paid feature
([0003](decisions/0003-neo4j-community-ce-2.md)).

## 6. How it finds paths, step by step

1. **Build from zero each night.** Cartography maps the accounts and clusters into an empty writer. A fresh map has
   no stale data. If an expected account is missing or a count collapsed, the run fails, so a partial map never
   replaces a full one ([0005](decisions/0005-completeness-guard.md)).
2. **Add facts.** A role that trusts a whole account (`:root`) gets a "can assume" edge from each principal of that
   account whose own policy allows it. `aws:PrincipalArn` is evaluated; no edge when it does not match. A condition
   that cannot be evaluated keeps the edge, marked with its keys
   ([0004](decisions/0004-iam-condition-handling.md)). Each Karpenter NodeClass's hop limit and node role are added.
3. **Run named queries.** Fixed Cypher in git: the same input always gives the same rows. Each row is one path with a
   severity.
4. **Send to DefectDojo.** Each row becomes one finding, unverified, keyed by the path itself and its severity: the
   same path tomorrow updates the same finding, a fixed path closes, a changed severity opens a new one. The finding
   shows the path as numbered steps and as a picture.
5. **Reason, weekly.** An LLM ranks the paths and explains each one in steps; each step cites one edge as
   `(from, relationship, to)`.
6. **Verify.** Code checks each cited edge against the graph: a membership test, not more AI. The explanation is
   published only if every step passes ([0006](decisions/0006-checked-steps-only.md)).
7. **Prove.** A path whose first hop is an application becomes a generic hint for Strix, which tries it on staging
   and reports proof or nothing ([0010](decisions/0010-strix-hints-without-identifiers.md)).

**The core idea: engine first, LLM second.** The deterministic engine finds paths. The LLM only ranks and explains.
The verifier makes sure the explanation matches the map. LLMs that write their own graph queries fail often, and
LLM-built attack graphs are mostly noise, so in what is built today the LLM never decides what a path is.
[0012](decisions/0012-llm-proposed-paths.md) (accepted, not built) lets it also propose paths, as findings marked
model-proposed and unproven, kept apart from the ones code found and still checked edge by edge.

## 7. The two chains it was built for

```
chain 1  pod ─RUNS_ON─▶ node ─IS_INSTANCE─▶ EC2 instance (metadata hop limit 3)
             ─STS_ASSUMEROLE_ALLOW─▶ node role ─POLICY─▶ ─STATEMENT─▶ ssm:GetParameter on *

chain 2  ServiceAccount ─ASSUMES_ROLE─▶ workload role (trusted by the cluster's OIDC provider)
             ─AP_CAN_ASSUME─▶ admin role in another account (its trust: the whole first account, :root)
```

`just demo` loads a synthetic map with both, plus two near misses that must not become paths
([runbooks/local-quickstart.md](runbooks/local-quickstart.md)).
