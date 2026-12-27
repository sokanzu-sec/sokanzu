# 0006. The LLM explains only in steps whose edge code finds in the graph

Status: Accepted. Changed by [0012](0012-llm-proposed-paths.md) and extended by
[0013](0013-attack-vector-scope-and-capability-edges.md) (2026-12-27, neither built): a path the model proposes is
not one of the week's rows (step 3) and passes the edge check instead, and for a capability edge the verifier also
checks its basis. Note, 2026-12-27, later: that edge check on a proposed path is a rule of 0012, accepted there in
its own right; this record checks the steps of an explanation and never said it. The text below is kept as written
and describes what is built.

## Context

The weekly reasoner asks an LLM to rank the week's paths and explain them for the engineer who must fix them. The
model's input includes names from the mapped systems, which anyone who can name a role or a pod controls (prompt
injection), and a model can describe an edge that does not exist (hallucination).

## Decision

1. Rows: the reasoner reruns every named query on the read-only reader; the same rows the nightly sync imported.
2. Ranker: the model gets the rows, each wrapped as `<untrusted-data>` (with `<` and `>` escaped so nothing can close
   the tag), and one tool: read-only Cypher on the reader, in a read transaction with a 20 s server-side timeout, at
   most 50 rows and 20,000 characters per call and 10 calls per run. It answers one JSON object: per path a rank and
   a list of steps; a step is one edge `{from, type, to}` plus one sentence about that edge only.
3. Verifier (code, no model): a ranked path must be one of this week's rows; every step's edge must exist in the
   graph with that type between those node ids, and touch a node on the path. The steps are published only when
   there is at least one and all pass. Otherwise all are withheld; the note says why and lists the path's own
   edges, checked in the graph and written by code. Code checks the edge of a step, not the wording of its sentence
   (cut at 300 characters).
4. Conditions: an edge with unevaluated keys (0004) is printed with `unverified condition: <keys>`, and a path that
   rests on one says "not confirmed". A step citing `STS_ASSUMEROLE_ALLOW` from an AWS principal fails: that edge
   ignores conditions; `AP_CAN_ASSUME` holds them.
5. Output: one DefectDojo note per ranked finding. Nothing is marked verified.

Why steps and not free prose: prose cannot be checked by code, and one wrong sentence in a confident paragraph is
the failure we are guarding against. A step either names an edge the graph holds or it is dropped.

## Consequences

- The worst a prompt injection can do is shape a note on a finding of the Sōkanzu product: the reasoner has no
  cloud identity, no Kubernetes token, no write tool and no egress except the reader, the LLM endpoint and
  DefectDojo.
- Spend is capped by the LLM key's own budget and the tool-call limit.
- The sentence of a published step is still model text: the note says "Rank and step sentences come from an LLM;
  not verified. A person decides."
