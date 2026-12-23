# 0008. No own graph UI yet: DefectDojo for action, Neo4j Browser for exploring

Status: Accepted

## Context

A graph invites a graph UI. But every UI over this graph is a new way to read a map of how to break in.

## Decision

- People who must act use DefectDojo, where each path is a finding with an owner, the path as steps and its picture
  (0007).
- Engineers explore with Neo4j Browser against the reader (port-forward) or a local copy, bound to 127.0.0.1.
- No dashboard tool in front of the map: NeoDash is no longer maintained, and the Grafana Neo4j data source plugin
  is community-only and had not been updated in a long time. NeoDash is fine on a laptop for exploring a local map
  (docs/runbooks/neodash-local.md).
- Build more only when a workflow needs it, for example a role's blast radius next to Strix's proof.

## Consequences

Nothing new to secure, authenticate or keep alive. The cost: no shared interactive view; the roadmap lists
BloodHound CE as the open-source attack-path UI to evaluate.
