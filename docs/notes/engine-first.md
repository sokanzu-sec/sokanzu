# Let code find the path, let the LLM explain it

> Note, 2026-12-27: [0012](../decisions/0012-llm-proposed-paths.md) (accepted, not built) changes one point of this
> note. An LLM may also propose paths, as findings marked model-proposed and unproven, so "No LLM in this step"
> (step 2) holds for the named queries only. The note is kept as it was written.

Scanners give you a list of findings. An attacker does not think in lists; an attacker thinks in chains: "this pod
can reach that node role, and that role can read every SSM parameter". Sōkanzu turns cloud and Kubernetes inventory
into a graph and looks for chains. The order matters:

1. **Map.** Cartography reads AWS and Kubernetes and writes nodes (roles, pods, instances) and edges (RUNS_ON,
   TRUSTS, ASSUMEROLE_ALLOW) into Neo4j.
2. **Find.** Named Cypher queries in git find the paths. No LLM in this step.
3. **Explain.** The LLM ranks the paths and tells the story. Code then checks each edge of the story against the
   graph and withholds a story with an edge the graph does not hold.
4. **Prove.** A path that starts at an application goes to a tester as "try to prove this" on staging.

**Why deterministic queries first.** Published measurements put zero-shot Cypher written by strong models at about
28% wrong, and LLM-built attack paths at about 84% noise in one study. A query in git gives the same answer every
day; you can review it, and you can use it as a regression test.

**Why not one vendor's attack paths, a cloud provider's exposure graph, or a Kubernetes attack graph alone.** The
first two see AWS only: they do not see pod → node → IAM role. The third sees Kubernetes only. The chains that matter
cross that border. A federated design asks the LLM to do the joins between the graphs, and that is exactly where
LLMs fail.

**Anecdote: Cartography could not see the worst chain.** The first local graph found the pod → node role chain at
once: hundreds of pods on nodes with metadata hop limit 3, and a node role with `ssm:GetParameter` on `*`. The
second chain was invisible: a deployment role in one account trusted the whole of another account (`:root`).
Cartography draws a TRUSTS edge to the `:root` principal but no "can assume" edge from the roles in that account, so
a small facts step writes those edges. Lesson: a graph tool shows only what its model understands. An empty query
result does not prove "safe".

**Why Neo4j Community, two instances.** One writer gets the nightly sync; a second instance is restored from the
writer's dump and is the only one the LLM and people can reach. The spike passed every check: read-only holds, only
the allowed procedures load, the official MCP server works on the reader, and the dump of a few accounts is a few
MB and takes seconds. The dump is also the backup. Enterprise would give real read-only users, at the price of a
licence; a managed service would move the map of your infrastructure out of your accounts.

**Why a new read role per account.** A scanner's existing role could be reused, but every new trust makes a role a
bigger target. One role for one reader is easy to audit and easy to remove.
