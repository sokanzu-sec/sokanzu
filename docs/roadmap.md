# Roadmap

Not promises: the next things worth building, in rough order. Each would get a decision record when it is built.

| Item | What | Why |
|---|---|---|
| Environment as data | each account and cluster carries its environment as a property; queries and hints filter by it; a query for paths from a lower environment into a higher one ([0009](decisions/0009-central-graph-environment-as-data.md), option D) | cross-environment paths are among the most valuable, and naming conventions are brittle |
| Proven-by-Strix link | when Strix proves the first hop of a path (request and response), link that proof to the path's finding and raise it from hypothesis to proven | the map says "could", the tester says "can"; today a person makes that link by hand |
| Trust-policy Deny read | evaluate every Deny statement of a role's trust policy, conditional ones included, so a path a Deny blocks is dropped or marked ([0004](decisions/0004-iam-condition-handling.md), "documented limit") | today such a path is drawn without a mark |
| BloodHound CE evaluation | its OpenGraph custom kinds and pathfinding as an open-source attack-path UI or engine over this graph ([0002](decisions/0002-cartography-as-the-map.md), [0008](decisions/0008-no-own-ui-yet.md)) | a shared interactive view without building one |
| Packaging | how others consume a release: the container image today; evaluate a Helm chart, a Kustomize remote base by tag, or both | the first external consumer will want one supported way |
| Findings on the graph | attach other scanners' findings (from DefectDojo) to the graph nodes they are about: a host finding to its load balancer, an image CVE to its container, a cloud check to its resource | an application weakness becomes the first hop of a path |
| More path queries | internet-exposed workload → ServiceAccount → role with data reads; `iam:PassRole` chains; re-use of published Apache-2.0 privilege-escalation queries | the library is three queries today |
| Container-escape edges | a second input for in-cluster escape edges (privileged pods, host mounts, node takeover) | Cartography has none |
