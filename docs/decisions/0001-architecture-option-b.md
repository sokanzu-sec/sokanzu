# 0001. Own graph, deterministic path engine, LLM as analyst, code verifier (option B)

Status: Accepted. One principle is superseded by [0012](0012-llm-proposed-paths.md) (2026-12-27, not built): "the
LLM only ranks and explains" no longer limits what the LLM may do; it may also propose paths, as findings marked
model-proposed and unproven. Everything else here stands, and the text below is kept as written.

## Context

A typical security stack finds single weaknesses: one image, one host, one account at a time (Prowler, Trivy,
nuclei, ZAP and the like). A vulnerability manager such as DefectDojo ranks them by severity. Nothing connects them
into a path:

```
internet ─▶ DNS ─▶ load balancer / WAF ─▶ route ─▶ Service ─▶ Pod ─▶ image CVE
                                                        ├─▶ ServiceAccount ─▶ IRSA role ─▶ S3 / SSM / RDS
                                                        └─▶ Node ─▶ node role (IMDS) ─▶ ...
                                            IAM trust ─▶ other account ─▶ ...
```

Two real chains motivated the work, and people found both by hand; no link of either was a high finding alone:

1. pod → node → the instance metadata service (hop limit above 1) → the node role → `ssm:GetParameter` on `*`;
2. a CI workload's role → a role in another account that trusts the CI account's root → admin of that account.

Both cross the border between Kubernetes and AWS IAM.

## Options

| | A. Vendor attack paths + copilot | **B. Own graph + engine** | C. Federated graphs, LLM joins | D. Cloud-native managed |
|---|---|---|---|---|
| AWS IAM paths | curated queries | named queries (conditions marked, 0004) | via the vendor | best (SCPs, RCPs) |
| Kubernetes → IRSA → IAM | no | yes (one graph) | LLM join | not found |
| Pod → node role (chain 1) | no | yes (query + facts) | LLM join | no |
| Container escape edges | no | no (a later input) | yes | no |
| Hallucination control | medium | **high (verifier)** | low | high (no LLM) |
| Prompt-injection surface | read-only MCP | read-only, no egress | widest | small |
| New stateful stores | several | one Neo4j | three | none |
| Code we own | little | most | prompts + joins | little |

- A (a vendor's attack-path feature over its own Cartography copy, with an agent over its MCP server) is AWS only,
  needs the vendor's full app stack, and sees neither chain.
- C (several graphs, each with its own query language, joined by an LLM) puts the least reliable step on the
  model. Published measurements: strong models write wrong Cypher about 28% of the time zero-shot (about 12% with
  database-checked correction), and LLM-built attack graphs were 83.9% noise paths in one study. It also depends on
  a Kubernetes graph tool whose development had stalled, and on a Gremlin MCP server without a read-only mode.
- D (a cloud provider's exposure findings and attack-path graph) evaluates IAM best, including SCPs and RCPs, but
  models no Kubernetes RBAC, pods or IRSA, ignores third-party findings and shows its graph only in a console.

## Decision

B. Cartography maps AWS and Kubernetes into one Neo4j graph; a small facts step adds what Cartography does not draw;
named Cypher queries in git find the paths; the LLM only ranks and explains; code checks every edge the LLM cites;
DefectDojo holds one unverified finding per path; a person decides.

## Consequences

- Both chains are queries that return the same rows every day. A query doubles as a regression test: when the fix
  for a path merges, its row disappears and its finding closes.
- We own the facts step and the query library. Cartography ignores most IAM conditions, so some paths are false
  positives until checked (0004 says which).
- No container-escape edges; a later input can add them.
- Neo4j is a new stateful service (0003 keeps it stateless in practice: the map is rebuilt nightly).
- Borrowed for later: the vendor's Apache-2.0 privilege-escalation queries, the cloud provider's internal-access
  analysis as a verifier for crown-jewel resources, and an exploitation tool to prove the top paths (0010).
