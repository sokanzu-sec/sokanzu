# Decisions

Architecture decision records: what was decided, why, and what was given up. Each has a status; a later record that
changes one says so in both.

Records 0012 to 0018 were accepted together on 2026-12-27, before anything in them was built: "Accepted, not built"
means the direction is decided and the code does not do it yet. They say of each claim whether it was measured,
read in a source, or reasoned, and what was not verified.

The calls those records and their review left open were settled later on 2026-12-27. Each answer is in the record
it concerns, in a section "Settled after acceptance", with a dated note in the status line; the earlier text is
kept. What is still only proposed is listed there as "proposed, to be confirmed".

| # | Decision | Status |
|---|---|---|
| [0001](0001-architecture-option-b.md) | Own graph, deterministic path engine, LLM as analyst, code verifier (option B) | Accepted; one principle superseded by 0012 |
| [0002](0002-cartography-as-the-map.md) | Cartography builds the map | Accepted; the image it runs in changed by 0019 |
| [0003](0003-neo4j-community-ce-2.md) | Neo4j Community, two instances: a pod-local writer and a read-only reader (CE-2) | Accepted |
| [0004](0004-iam-condition-handling.md) | Evaluate aws:PrincipalArn, mark every other condition; the trust-policy Deny limit | Accepted; "one severity lower" does not stack with 0015 (note) |
| [0005](0005-completeness-guard.md) | A run that read too little uploads, imports and closes nothing | Accepted |
| [0006](0006-checked-steps-only.md) | The LLM explains only in steps whose edge code finds in the graph | Accepted; changed by 0012, extended by 0013 |
| [0007](0007-deterministic-path-pictures.md) | A path's picture is a pure function of its identity | Accepted |
| [0008](0008-no-own-ui-yet.md) | No own graph UI yet: DefectDojo for action, Neo4j Browser for exploring | Accepted |
| [0009](0009-central-graph-environment-as-data.md) | One central graph, with the environment as data (option D) | Accepted, not built |
| [0010](0010-strix-hints-without-identifiers.md) | Hints for Strix carry the kind of path, never an identifier | Accepted |
| [0011](0011-name-sokanzu.md) | The name Sōkanzu (相関図), `sokanzu` in identifiers | Accepted |
| [0012](0012-llm-proposed-paths.md) | An LLM may propose attack paths, as findings | Accepted, not built |
| [0013](0013-attack-vector-scope-and-capability-edges.md) | The whole attack vector in both directions, on seven capability edges derived by code | Accepted, not built |
| [0014](0014-observations-source-plugins-event-store.md) | Observations from other tools: source plugins, exact typed keys and an event store | Accepted, not built |
| [0015](0015-finding-shape-and-severity.md) | Structural finding identity, two severity bands, positive-only proof, one finding per choke point | Accepted, not built |
| [0016](0016-agent-facing-interface.md) | Agents ask typed questions, with caller identity, limits and audit; no raw Cypher for agents | Accepted, not built |
| [0017](0017-engine-neo4j-plus-in-memory-step.md) | Neo4j stays the store, with an in-memory reachability step in Go; the nightly rebuild stays | Accepted, not built |
| [0018](0018-benchmarks-kubehound-then-prowler.md) | Benchmarks: KubeHound first, then Prowler Attack Paths | Accepted, not run |
| [0019](0019-own-image-base.md) | The image is built on `python:3.13-slim`, with Cartography from the project's own lock | Accepted; the Go binary and the later steps not built |
