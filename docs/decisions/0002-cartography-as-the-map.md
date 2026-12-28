# 0002. Cartography builds the map

Status: Accepted. Changed by [0019](0019-own-image-base.md) (2026-12-28): Cartography is still pinned to 0.145.0, but
is installed from the project's own `uv.lock` into Sōkanzu's image and no longer runs in its own image, pinned by
digest.

## Context

The map must hold AWS identities and resources and Kubernetes workloads in one graph, linked: pod → node → EC2
instance → instance role, and ServiceAccount → IRSA role.

## Options (checked when the decision was made)

| Tool | Why or why not |
|---|---|
| **Cartography** (CNCF Sandbox, Apache-2.0) | The only maintained tool found that links Kubernetes objects to AWS IAM (instance roles, IRSA) in one graph; 80+ modules; very active. Builds the map, finds no general paths: that is our engine's job |
| A vendor's attack-path feature (Cartography inside) | Only inside the vendor's full app, AWS only, pins an older Cartography |
| A cloud provider's exposure graph | No Kubernetes pod, RBAC or IRSA model found; console only |
| A Kubernetes attack-graph tool (escape edges) | Deep in-cluster catalogue, no link to AWS IAM; development had slowed to dependency bumps |
| A Kubernetes posture scanner with paths | Fixed path shape; its network edges come from NetworkPolicy objects, which many clusters do not enforce |
| BloodHound CE | Built for Active Directory and Entra; its AWS collector was young; needed Neo4j 4.4, which cannot share Cartography's Neo4j 5 (roadmap: evaluate again) |
| PMapper, awspx, ZeusCloud | Dormant or abandoned |
| Steampipe, CloudQuery | Inventory in SQL, no path computation |

## Decision

Cartography, pinned by version and image digest (0.145.0), run in its own image with the sokanzu package added.

## Consequences

- Neo4j 5.23 or later is required (Cartography writes only to Neo4j; Memgraph is not supported: it lacks Cypher
  syntax Cartography uses).
- What Cartography does not model, the facts step adds or marks (0004): trusts of a whole account (`:root`) or of
  `*`, Karpenter EC2NodeClass IMDS settings, the condition keys nobody evaluated.
- Cartography logs many read errors and still exits 0, hence the completeness guard (0005).
- Cartography 0.145.0 raises on a trust policy statement with `NotPrincipal`; the sync hands its IAM transform the
  roles without those statements and reads them itself (sync.py `run_cartography`).
- `--aws-regions` deletes data for regions not listed, so the region list is configuration, not a default.
