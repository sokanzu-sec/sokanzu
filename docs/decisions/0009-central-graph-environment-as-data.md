# 0009. One central graph, with the environment as data (option D)

Status: Accepted, not built (accepted 2026-12-27; proposed before)

## Context

An organisation runs several environments (production, staging, tooling …) across several accounts and clusters.
Some of the most valuable paths cross environments: a staging workload whose role can assume a production role, a
tooling account trusted by every other account. Today Sōkanzu maps whatever `accounts.txt` and `clusters.txt` list
into one graph, and the only notion of environment is a naming convention: the Strix hints treat a cluster as
production when its name ends with `STRIX_CLUSTER_SUFFIX` (`-production` by default).

## Options

| Option | Cross-environment paths | Cost |
|---|---|---|
| A. One deployment and graph per environment | Invisible: each graph ends at its own accounts | N deployments; the same role appears in several graphs |
| B. One graph, environment inferred from names | Visible, but every query and hint depends on a naming convention | None now; brittle |
| C. One database per environment in one server | Invisible across databases | Multi-database is an Enterprise feature |
| **D. One central graph; each account and cluster carries its environment as a property** | Visible and queryable | A field in the targets files and one property per node |

## Decision

D. One central graph, built by one deployment. The targets files say which environment each account and cluster
belongs to; the sync writes it as a property (for example `sokanzu_environment`) on the `AWSAccount` and
`KubernetesCluster` nodes after Cartography runs. Queries and hints filter and report by that property instead of by
names, and a new query can ask the question options A and C cannot: which path leaves a lower environment and
reaches a higher one.

Accepted before the first source plugin is built, because two later decisions rest on it: the instance bindings of
[0014](0014-observations-source-plugins-event-store.md) and the per-caller environment scopes of
[0016](0016-agent-facing-interface.md).

## Consequences (when built)

- The Strix hint selection moves from the name suffix to the property; `STRIX_CLUSTER_SUFFIX` goes away.
- Adding the environment to a row's `key` would change every finding key and reopen every finding once; adding it to
  `details` only does not. To be decided with the first query that needs it.
- One deployment holds read access to every environment, which is already true of the read roles today; the map
  stays a crown jewel (0003).
