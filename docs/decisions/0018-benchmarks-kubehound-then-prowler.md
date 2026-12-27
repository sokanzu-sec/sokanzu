# 0018. Benchmarks: KubeHound first, then Prowler Attack Paths

Status: Accepted, not run (2026-12-27). Amended 2026-12-27, after acceptance: the Visa harness will not be run or
fed into the graph; see "Settled after acceptance". The earlier text is kept.

## Context

Sōkanzu has not been compared with another tool on the same input. A comparison on 2026-12-25 started from the Visa
Vulnerability Agentic Harness and found that it is not a like-for-like project: it scans source code in one
repository, with a model as finder and judge, and reads no live cloud account and no cluster. It is a design
reference (0014, 0015 and 0016 borrow from it) and a possible source of application findings. It is a poor benchmark
for what Sōkanzu does.

The open-source projects that do Sōkanzu's job, each read in its README and repository metadata only, not in its
code:

| Project | What it is | Against Sōkanzu (reasoned) |
|---|---|---|
| Prowler, Attack Paths | "Attack Paths automatically extends every completed AWS scan with a graph that combines Cartography's cloud inventory with Prowler findings." Neo4j or Neptune; AWS only; an MCP server and an AI assistant on top | The closest. The same base (Cartography into Neo4j), scanner findings already on the graph, an LLM on top. AWS only, so it misses both chains Sōkanzu was built for |
| KubeHound | "A Kubernetes attack graph tool allowing automated calculation of attack paths between assets in a cluster." Queried with Gremlin | Covers the leg Sōkanzu lacks: in-cluster and container-escape edges. No link to AWS IAM that its README mentions |
| BloodHound CE with OpenGraph | A graph of identity and access relationships with a web UI | The engine-and-UI comparison; already on the roadmap for evaluation. Its AWS and Kubernetes coverage would have to be built as custom kinds |

None of the three pairs "code finds, a model explains, code checks the model" the way Sōkanzu does (reasoned). How
Prowler's assistant checks its model's output could not be confirmed without reading its code.

## Options

| Option | For | Against |
|---|---|---|
| A. Prowler Attack Paths first, then KubeHound | The same Cartography and Neo4j base, so differences lie in the engine and the LLM design, not the data. This was the comparison's recommendation | AWS only; needs its full application stack |
| **B. KubeHound first, then Prowler Attack Paths** | Tests the in-cluster leg that Sōkanzu lacks and 0013 adds (`AP_ESCAPES`, parts of `AP_HOLDS`) against the tool built for it | No AWS link; a different graph database and query language, so less is comparable one to one |
| C. BloodHound CE | Gives a UI answer too | Its coverage must be built first |
| D. All three in one matrix | The complete picture | Three setups before any answer |

## Decision

B. Benchmark against KubeHound first, then against Prowler Attack Paths.

The comparison recommended the other order. The project owner chose this one. What supports it, as this record reads
it (reasoned): KubeHound is the reference for the in-cluster and container-escape edges, the part of the scope that
is new in 0013, while Prowler Attack Paths tests the part Sōkanzu already has.

## Consequences

- Each benchmark gets its own write-up when it is run. What is measured, and on which map, is decided there. The
  comparison suggested a synthetic map, so that no real account is needed.
- Proposed, to be confirmed (as in 0012): no self-graded quality number is published from a benchmark.
- BloodHound CE stays a roadmap evaluation, not a benchmark.
- Not verified: anything about the three projects beyond their READMEs and repository metadata as of 2026-12-25.

## Settled after acceptance

Settled by the project owner on 2026-12-27, after this record was accepted.

- **The Visa Vulnerability Agentic Harness will not be run and will not be fed into the graph.** Only its ideas are
  borrowed, as 0012, 0014, 0015 and 0016 record. The Context calls it "a possible source of application findings";
  that no longer holds. It is not a benchmark and not a source plugin of 0014.

Possible later, not a decision:

- A harness layer of Sōkanzu's own may be planned. Nothing about it is decided: not that it will be built, and not
  what it would cover.

## Sources

- The comparison written 2026-12-25 and not kept in this repository.
- https://github.com/DataDog/KubeHound, https://github.com/prowler-cloud/prowler,
  https://github.com/SpecterOps/BloodHound; quotes are from each README.
