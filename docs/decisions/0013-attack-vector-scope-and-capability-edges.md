# 0013. The whole attack vector in both directions, on seven capability edges derived by code

Status: Accepted, not built (2026-12-27). Extends the verifier of 0006; builds on 0004. Corrected 2026-12-27, after
acceptance, in two places: see "Corrections after acceptance".

## Context

Sōkanzu 0.1.0 holds three queries over one corner of the map: a pod that reaches its node's role, the same from the
Karpenter node class, and a workload identity that can assume a role in another account. Each query is a long
pattern over raw Cartography edges. Raw patterns do not compose: every new chain is a new long query.

The goal is the whole attack vector over AWS and Kubernetes, in both directions: client → AWS edge → Kubernetes →
pods → layer 7 services, on to identities and data, and back out. It must not depend on one organisation's shape,
and many security tools must be able to feed it (0014).

A design investigation on 2026-12-25 looked at what the map already holds. Its sources were Cartography at the
pinned tag 0.145.0 and this repository at 0.1.0. It had no cloud access, so nothing below was checked on a real
deployment.

- **Cartography already writes almost the whole inbound chain** (read in its model classes; schema generated from
  them): DNS record, CloudFront distribution, WAF, load balancer, listener, target group, Ingress, Gateway,
  HTTPRoute, Service, pod, container, image. It also writes GuardDuty and Inspector findings as nodes. The generated
  schema has 71 modules; `aws` has 180 node kinds and 601 relationship patterns, `kubernetes` 28 and 128 (measured).
- **Sōkanzu most likely syncs all of it today** (reasoned): it runs Cartography with every AWS module and no
  resource filter (read, sync.py), and the example cluster role already lists services, ingresses, gateways and HTTP
  routes.
- **Cartography collapses the middle of the chain itself** (measured: its own loaders and exposure jobs, with its
  own test fixture, into Neo4j 5.26.35 Community): the graph then held
  `(:AWSLoadBalancerV2)-[:EXPOSE]->(:KubernetesPod)`, and the pod and its container had `exposed_internet = true`.
- **One query found one path across the border** (measured, on that graph plus hand-written nodes in Cartography's
  shapes): public DNS name → load balancer → pod → ServiceAccount → IRSA role → role in another account → bucket.
- **Gaps** (read): no node for the external client to start a path from; no edge from a CloudFront distribution to a
  load-balancer origin; WAF rules are not modelled, only that a WAF is attached; Ingress path rules are one
  property, not edges; no pod IP; no `privileged` flag on a container; no edge that says what a ServiceAccount can
  do in its cluster; no permission edge to SSM parameters; no network edge from a pod to a database; DNS names
  hosted outside Route 53 are absent.
- **Not run**: Cartography's `ontology` stage, which links a DNS record to an Ingress, a container to its image and
  an image to its source repository. Sōkanzu does not select it. Its jobs are listed from Cartography's own
  introspection, not observed.

Prior art, read in each project's documentation or paper:

- MulVAL's logical attack graph: derivation nodes are "and", derived facts are "or", and its size "is always
  polynomial in the size of the network, whereas in the worst case a scenario attack graph's size could be
  exponential". The lesson: store derived edges, never enumerated paths.
- KubeHound: "All edges in the KubeHound graph represent attacks with a net "improvement" in an attacker's position
  or a lateral movement opportunity." 26 edges, each documented with source, destination, technique, prerequisites,
  checks and defences.
- BloodHound OpenGraph: only "traversable" edges take part in pathfinding, where the starting node "can take control
  of the ending node to a degree that lets an attacker abuse the ending node's outgoing edges".

## Options

| Option | For | Against |
|---|---|---|
| A. Keep long queries over raw Cartography edges | Nothing new to build or verify | Does not compose; one path search cannot cover all chains |
| B. Take KubeHound's catalogue of 26 edges as it is | Proven vocabulary with a page per attack | In-cluster techniques only; Sōkanzu needs the layers around the cluster too |
| C. Let each tool's plugin write nodes and edges | Least work in the core | A plugin that writes edges can invent a path |
| **D. Seven typed capability edges, derived by code from structure, each carrying its basis** | One vocabulary for every layer; one search over typed edges; the verifier's guarantee is kept | Rules to write and document; a new step in the nightly run |

## Decision

**Scope.** The full attack vector over AWS and Kubernetes, in both directions, environment agnostic, fed by many
security tools. Nothing in the vocabulary names an organisation, a naming scheme or a product; the environment is
data (0009).

**One graph, three kinds of content.**

1. *Structure*: what exists and how it is wired. Cartography plus the facts step, rebuilt from nothing every night,
   as today (0017).
2. *Capability edges*: seven typed edges that read "control of A gives B under condition C". Code derives them from
   structure.
3. *Observations*: what other tools report. They attach only through exact typed keys (0014).

**The seven edges.** The prefix `AP_` and the edge `AP_CAN_ASSUME` exist today (0004). Six of the seven have a
derivation in the table; the derivation of `AP_EXECUTES` is open.

| Edge | Meaning | Derived from | Marked when nobody evaluated it |
|---|---|---|---|
| `AP_REACHES` | a position at A can open a connection to B | `DNS_POINTS_TO`, `PROTECTS`, `ELBV2_LISTENER`, `EXPOSE`, `USES_LOAD_BALANCER`, `TARGETS`, `ROUTES`, `exposed_internet`, security group edges; outbound: routes and gateways | WAF rules, security groups, NACLs, NetworkPolicy, authentication at layer 7 |
| `AP_EXECUTES` | reaching A lets the attacker run code as workload B | open: what structure the edge is derived from is not decided. A weakness on A, B, B's image or B's repository is its `requires` precondition and sets its `support`, not its existence | the weakness is the precondition (0015) |
| `AP_ESCAPES` | control of container A gives control of node B | `host_pid`, `host_network`, `host_path_volume_paths` on the pod; `added_capabilities`, `allow_privilege_escalation` on the container; `RUNS_ON` | the `privileged` flag, which Cartography lacks |
| `AP_HOLDS` | control of A gives the credentials of identity B | `USES_SERVICE_ACCOUNT`; `ASSUMES_ROLE`; `RUNS_ON` + `IS_INSTANCE` + `STS_ASSUMEROLE_ALLOW` with the IMDS properties; `AP_INSTANCE_ROLE` | token automount, hop limit, IMDSv2 |
| `AP_CAN_ASSUME` | identity A can become identity B | the existing fact | 0004, unchanged |
| `AP_CAN_ACCESS {verb}` | identity A can read, write or administer resource B | Cartography's permission edges (`CAN_READ`, `CAN_WRITE`, `GET_SECRET` and others); policy statements for services without such an edge; RBAC bindings | condition keys, SCPs, permission boundaries, resource policies |
| `AP_SUPPLIES` | control of A decides what B runs or serves | `PACKAGED_FROM`, `HAS_IMAGE`, `REPO_IMAGE`; `SERVES_FROM` (a bucket behind a distribution) | tag mutability, signature policy |

**Five properties on every `AP_` edge.**

| Property | Content |
|---|---|
| `rule` | the id of the derivation rule, for example `imds-hop-limit`, `irsa`, `lb-exposes-pod` |
| `basis` | the raw edges and node properties the rule read, as `(from id, type, to id)` |
| `requires` | preconditions structure cannot establish, for example `weakness:code-exec`; empty for a purely structural edge |
| `unverified` | what nobody evaluated, for example `iam-condition:aws:SourceIp`, `waf-rules`, `networkpolicy`, `scp` |
| `support` | `none`, `weakness`, `proven` or `observed`, with the ids of the observations (0015) |

This extends the rule of 0004 from IAM to every layer: evaluated, or marked, never ignored.

**The verifier is extended** (0006): for a capability edge it checks that the edge exists and that every entry of
its `basis` exists in the graph.

**Both directions.**

```
inbound   internet ─AP_REACHES─▶ DNS name ─AP_REACHES─▶ load balancer ─AP_REACHES─▶ pod
          pod ─AP_EXECUTES {requires weakness}─▶ container
          container ─AP_HOLDS─▶ ServiceAccount ─AP_HOLDS─▶ IRSA role ─AP_CAN_ASSUME─▶ role in another account
          container ─AP_HOLDS {imds-hop-limit}─▶ node role
          container ─AP_ESCAPES─▶ node ─AP_HOLDS─▶ node role
          role ─AP_CAN_ACCESS {read}─▶ bucket, secret, parameter, database
          repository ─AP_SUPPLIES─▶ image ─AP_SUPPLIES─▶ container

outbound  data movement      identity ─AP_CAN_ACCESS {read}─▶ data, then compute ─AP_REACHES─▶ internet
          identity movement  AP_HOLDS, then a chain of AP_CAN_ASSUME (chain 2 of 0001)
          back to the client identity ─AP_CAN_ACCESS {write}─▶ bucket ─AP_SUPPLIES─▶ distribution ─AP_REACHES─▶ client
```

A synthetic `internet` node is added so that an inbound path has a start.

**The three queries of 0.1.0 keep working as they are.** The capability edges are added next to them. The two
chains of 0001 become:

```
chain 1  (container)-[:AP_HOLDS {rule: 'imds-hop-limit'}]->(node role)
chain 2  (ServiceAccount)-[:AP_HOLDS {rule: 'irsa'}]->(role)-[:AP_CAN_ASSUME]->(role)
```

The names of the seven edges, their derivations and the five properties are the investigation's design. They are
reasoned from what was read and measured, and are not a fact until built and tested.

## Corrections after acceptance

Made on 2026-12-27, after this record was accepted. They change no decision.

- **Six edges have a derivation; one is open.** The title and option D say "seven capability edges derived by
  code". The table gives a derivation for six. What structure `AP_EXECUTES` is derived from is not decided, as its
  row says. A sentence under "The seven edges" now says so.
- **Chain 1 starts at the container.** The diagram under "Both directions" draws the `imds-hop-limit` rule from the
  container, and the line for chain 1 drew the same rule from `(pod)`. The line now reads `(container)`, the node
  at which `AP_EXECUTES` ends. Like every name here it is the investigation's design, not a fact until built.

## Consequences

- A new query reads "from a source of kind X to a target of kind Y over `AP_` edges" (0017 says how such a wide
  question may be asked).
- Every rule needs a page in KubeHound's layout: source, destination, technique, prerequisites, checks, and what
  removes the edge. The last part is what a query's `regression` header says today.
- `unverified` will be long at first. Egress is not evaluated at all today, so every outbound `AP_REACHES` carries
  `unverified: [egress]`. Paths over the network layers stay hypotheses until rules for security groups,
  NetworkPolicy and WAF exist.
- `AP_EXECUTES` exists only with a precondition. What is reported when no weakness is known is decided in 0015.
- A capability edge depends on many raw edges at once, as `AP_CAN_ASSUME` depends on every principal and every
  trust. One new role can add edges anywhere, so these edges are rebuilt in full each night (0017).
- The verifier still checks against the graph. A wrong raw edge gives a wrong capability edge that passes the check.
- Not verified: the shape of a real deployed graph; whether the read role's `SecurityAudit` policy covers Route 53,
  CloudFront, WAF and GuardDuty reads; the speed of a search over `AP_` edges (0017's measurements used ten raw edge
  types on synthetic graphs).
- Follow-ups noted by the investigation, not decided here: selecting Cartography's `ontology` stage after a test on
  a real map; moving the queries and the demo from the compatibility label `EC2Instance` to `AWSEC2Instance` before
  Cartography 1.0 removes it; using KubeHound's edge names as `rule` values under `AP_ESCAPES` and `AP_HOLDS`; a
  BloodHound OpenGraph exporter (roadmap).

## Sources

- The attack-vector data model investigation, written 2026-12-25 and not kept in this repository. It read
  Cartography at tag `0.145.0` (https://github.com/cartography-cncf/cartography) and ran its loaders against a Neo4j
  5.26.35 Community container.
- MulVAL: Ou, Govindavajhala and Appel, USENIX Security 2005; Ou, Boyer and McQueen, CCS 2006
  (https://www.cse.usf.edu/~xou/publications/ccs06.pdf).
- KubeHound: https://kubehound.io/reference/attacks/. BloodHound OpenGraph:
  https://bloodhound.specterops.io/opengraph/developer/edges.
