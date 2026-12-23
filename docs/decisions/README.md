# Decisions

Architecture decision records: what was decided, why, and what was given up. Each has a status; a later record that
changes one says so in both.

| # | Decision | Status |
|---|---|---|
| [0001](0001-architecture-option-b.md) | Own graph, deterministic path engine, LLM as analyst, code verifier (option B) | Accepted |
| [0002](0002-cartography-as-the-map.md) | Cartography builds the map | Accepted |
| [0003](0003-neo4j-community-ce-2.md) | Neo4j Community, two instances: a pod-local writer and a read-only reader (CE-2) | Accepted |
| [0004](0004-iam-condition-handling.md) | Evaluate aws:PrincipalArn, mark every other condition; the trust-policy Deny limit | Accepted |
| [0005](0005-completeness-guard.md) | A run that read too little uploads, imports and closes nothing | Accepted |
| [0006](0006-checked-steps-only.md) | The LLM explains only in steps whose edge code finds in the graph | Accepted |
| [0007](0007-deterministic-path-pictures.md) | A path's picture is a pure function of its identity | Accepted |
| [0008](0008-no-own-ui-yet.md) | No own graph UI yet: DefectDojo for action, Neo4j Browser for exploring | Accepted |
| [0009](0009-central-graph-environment-as-data.md) | One central graph, with the environment as data (option D) | Proposed, not built |
| [0010](0010-strix-hints-without-identifiers.md) | Hints for Strix carry the kind of path, never an identifier | Accepted |
| [0011](0011-name-sokanzu.md) | The name Sōkanzu (相関図), `sokanzu` in identifiers | Accepted |
