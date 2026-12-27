# Roadmap

Not promises: the next things worth building, in rough order. An item gets a decision record when it is built, or
earlier when its direction had to be settled first: 0009 and 0012 to 0018 were accepted on 2026-12-27 and are not
built ([decisions](decisions/README.md)).

| Item | What | Why |
|---|---|---|
| Environment as data | each account and cluster carries its environment as a property; queries and hints filter by it; a query for paths from a lower environment into a higher one ([0009](decisions/0009-central-graph-environment-as-data.md), option D, accepted) | cross-environment paths are among the most valuable, and naming conventions are brittle |
| Proven-by-Strix link | when Strix proves the first hop of a path (request and response), link that proof to the path's finding and raise it from hypothesis to proven; a missing proof never closes a path ([0015](decisions/0015-finding-shape-and-severity.md)) | the map says "could", the tester says "can"; today a person makes that link by hand |
| Trust-policy Deny read | evaluate every Deny statement of a role's trust policy, conditional ones included, so a path a Deny blocks is dropped or marked ([0004](decisions/0004-iam-condition-handling.md), "documented limit") | today such a path is drawn without a mark |
| BloodHound CE evaluation | its OpenGraph custom kinds and pathfinding as an open-source attack-path UI or engine over this graph ([0002](decisions/0002-cartography-as-the-map.md), [0008](decisions/0008-no-own-ui-yet.md)) | a shared interactive view without building one |
| Packaging | how others consume a release: the container image today; evaluate a Helm chart, a Kustomize remote base by tag, or both | the first external consumer will want one supported way |
| Findings on the graph | attach what other tools report to the graph entities it is about, through exact typed keys only: a host finding to its load balancer, a cloud check to its resource, a runtime alert to its pod. First sources: DefectDojo, AWS GuardDuty and Falco, with an observation store ([0014](decisions/0014-observations-source-plugins-event-store.md)) | an application weakness becomes the first hop of a path |
| More path queries | internet-exposed workload → ServiceAccount → role with data reads; `iam:PassRole` chains; re-use of published Apache-2.0 privilege-escalation queries; from there the whole attack vector over seven capability edges ([0013](decisions/0013-attack-vector-scope-and-capability-edges.md)) | the library is three queries today |
| Container-escape edges | `AP_ESCAPES` edges derived from the pod and container properties Cartography writes (host namespaces, host mounts, capabilities), with the `privileged` flag from another tool ([0013](decisions/0013-attack-vector-scope-and-capability-edges.md)); KubeHound is the first benchmark ([0018](decisions/0018-benchmarks-kubehound-then-prowler.md)) | Cartography has no such edge |

Possible later, not decided and not in the order above: a harness layer of Sōkanzu's own. The Visa Vulnerability
Agentic Harness itself will not be run or fed into the graph
([0018](decisions/0018-benchmarks-kubehound-then-prowler.md)).
