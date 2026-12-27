# 0016. Agents ask typed questions, with caller identity, limits and audit; no raw Cypher for agents

Status: Accepted, not built (2026-12-27). Rests on 0009; applies the line of 0010 to agents. Amended 2026-12-27,
after acceptance: the reasoner's own tool is settled; see "Settled after acceptance". The earlier text is kept.

## Context

Other agents will want to ask the map questions: a triage assistant, a coding agent that checks what a change
exposes, a tester that wants the paths through one service.

What exists is one tool for one in-house job. The weekly reasoner gives its model read-only Cypher on the reader,
with 10 calls per run, 50 rows and 20,000 characters per call and a 20 s server-side timeout (read, reasoner.py;
0006). The reader refuses writes and its Cypher cannot open a network connection (0003). But every Neo4j Community
user is an administrator, so anyone who can reach Bolt can read the whole map (0003).

That is acceptable for one job with no cloud identity. As an interface for other agents, read-only Cypher is the
whole map, 50 rows at a time (reasoned). Three more facts shape the choice:

- Names in the map are written by anyone who can name a role, a pod, a namespace, a tag or a DNS record (0006). With
  observations the set would grow to finding titles, rule names, URLs and file paths, which is one reason tool text
  never enters the graph (0014).
- An agent's prompts may leave the boundary through its model provider. 0010 already keeps every identifier away
  from a tester for that reason.
- A lesson read in the Visa Vulnerability Agentic Harness: removing a tool from the list a model sees is not enough.
  Its code notes that excluding a tool "only un-advertises (a forged call still runs)", and it refuses the call at
  execution instead.

Nothing here was built or measured. No concurrent load was measured either (0017).

## Options

| Option | For | Against |
|---|---|---|
| A. Read-only Cypher on the reader, or the Neo4j MCP server in read-only mode (the spike in 0003 passed) | Exists; answers anything | The whole map to whoever asks; an unbounded path query is one typo away (0017); names arrive unseparated from ids |
| **B. A small service in front of the reader with typed questions, a caller identity, limits and an audit record** | The answer is bounded by the question; identifiers can be withheld per caller | A service to build, run and secure |

Who may receive identifiers:

| Option | For | Against |
|---|---|---|
| A. Nobody: kinds and counts only | Nothing sensitive leaves | Too little for an agent that must act on one resource |
| **B. Per caller: only agents whose model runs inside the boundary** | The line of 0010, drawn per caller | A scope per caller to configure and review |
| C. Every authenticated caller | Simplest | Production identifiers reach outside model providers |

## Decision

1. **Typed questions.** An agent asks one of a fixed set of questions with typed parameters. No raw Cypher for
   agents.
2. **Caller identity.** Every caller is a named workload.
3. **Limits** per caller.
4. **Audit**: one record per call.
5. **Identifiers per caller**, only for agents whose model runs inside the boundary. Every other caller gets kinds
   and counts.
6. **A disallowed call is refused at execution**, not only left out of the list of tools (borrowed, see Context).
   The service fails closed.

### The working design

From the investigation. Reasoned; details may change when it is built.

| Question | Returns | Bound |
|---|---|---|
| `list_paths(query?, severity?, environment?, support?)` | path ids, query, severity, support level, kinds of the hops | page size; a total per day |
| `get_path(id)` | the steps as `(kind, id) -[edge type]-> (kind, id)`, each edge's `rule`, `unverified`, `support` | one path |
| `paths_through(reference)` | the paths an entity sits on | one typed reference; no wildcard |
| `reach_from(reference, direction, max_hops)` | entities reachable over `AP_` edges, as kinds and counts first, ids on a second call | `max_hops` capped; result capped |
| `explain_edge(from, type, to)` | the rule, its basis, what was not evaluated | one edge |
| `what_closes(id)` | the query's `regression` line | one path |
| `schema()` | the edge vocabulary and the reference types | static |

Not offered: Cypher, "list every role", any export, any write, any question whose answer is every entity of a kind.

- *Identity.* A short-lived token the platform already issues (a projected ServiceAccount token with an audience, or
  an OIDC token). No shared password. Bolt stays closed to agents by NetworkPolicy.
- *Scope per caller.* Which environments (0009), which questions, identifiers or none.
- *Limits.* Calls per minute, rows per call, and a daily budget of distinct entities returned. The budget is the
  control against reading the map out slowly.
- *Audit.* Caller, question, parameters, row count, a hash of the answer and the time of the map it was answered
  from; written outside the reader, append-only.
- *Trusted and untrusted fields.* Opaque ids and enumerated kinds go in trusted fields. Names go in a field marked
  untrusted, with control characters removed, angle brackets escaped and a length cap.
- *Honest answers.* Each answer carries the map's time and the support level of each path (0015), so an agent cannot
  present a hypothesis as a fact without dropping fields.
- *No tool that acts.* The service only reads. A successful injection can bend what an agent says, not what the map
  holds or what the cloud does.
- *An adapter, not a second interface.* An MCP server can be a thin layer over the same questions.

## Consequences

- A new always-on service: something to secure, authenticate and keep alive, which 0008 avoided for a UI. It is
  built when the first agent needs it.
- The reader stays read-only and Bolt stays closed to agents (0003).
- **Settled 2026-12-27 (see "Settled after acceptance"); was open: the reasoner's own tool.** 0006 gives the weekly
  reasoner read-only Cypher. This record is about agents that call Sōkanzu from outside it and does not change 0006.
  Whether the reasoner moves to typed questions too is to be decided when the service exists.
- If an agent's explanation goes back into a finding, code checks each cited edge first (0006), and for a capability
  edge its basis too (0013).
- The same rule covers any second tool the reasoner gains: a call outside its permitted set is refused at execution.
- Not verified: which questions agents will ask in practice; the cost of the service under concurrent load.

## Settled after acceptance

Settled by the project owner on 2026-12-27, after this record was accepted. Nothing here is built.

- **The reasoner keeps its Cypher tool until the typed-question service exists**, with a timeout and a test for the
  banned open-ended form of 0017. "No raw Cypher for agents" (Decision, point 1) is about agents that call Sōkanzu
  from outside it, as before.

Proposed, to be confirmed (not settled above):

- That the reasoner moves to typed questions once the service exists. The sentence above implies it and does not
  say how.
- What the timeout covers beyond the 20 s server-side limit the tool has today (Context), and where the test runs.

## Sources

- The attack-vector data model investigation, written 2026-12-25 and not kept in this repository.
- The comparison with the Visa Vulnerability Agentic Harness
  (https://github.com/visa/visa-vulnerability-agentic-harness, tag `v1.7.0`); the quote is from
  `vvaharness/backends/harness/deepagents/permit_tools.py`.
