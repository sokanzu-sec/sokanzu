# 0017. Neo4j stays the store, with an in-memory reachability step in Go; the nightly rebuild stays

Status: Accepted, not built (2026-12-27). Builds on 0002 and 0003. Amended 2026-12-27, after acceptance: the order
of the cut in cloud reads and the reasoner's tool are settled; see "Settled after acceptance". The earlier text is
kept and marked where it changed.

## Context

0013 asks a wide question: which entry points reach which crown jewels, over typed edges, with no fixed number of
hops. An earlier review held that such a question forces a new engine. A measurement on 2026-12-25 tested that.

**How it was measured.** Neo4j 5.26.35 Community with the deployed writer's settings (heap 1 GiB, page cache 256
MiB), on one laptop that was not idle; in a 2-CPU, 1.9 GiB Linux VM, or directly on the host where a graph did not
fit the VM. Most figures are single runs. Synthetic graphs scale the demo's shape. 1x is 20 accounts and 8 clusters
(44,165 nodes, 75,958 edges), an estimate of a mid-size organisation; 10x is 442,709 nodes and 760,650 edges; 100x
is 4,424,313 and 7,603,605, a stress test and not a forecast. A worst-case variant, called flat below, has one role
that every account may assume. The wide question followed ten raw edge types and ignored conditions, so its pair
counts mean nothing for security. Not timed, because they need cloud access or systems that were out of scope:
Cartography's reads, the bucket, the DefectDojo import, the LLM step.

**What was measured.**

- *The path search is not what makes the nightly run slow.* At 10x the facts, the three queries and the hints take
  about 13 s; dump, load and reader start add about 24 s. The three named queries stay at or under 10 s each at
  100x.
- *Listing every path explodes early.* At 1x, counting paths takes 0.7 s up to 8 hops, 2.9 s up to 10, 17.4 s up to
  12, and does not finish in 20 s at 16 hops or unbounded. Two more hops cost about 5 to 16 times more work (from
  `PROFILE`: 4.9 million database hits at 8 hops, 170.5 million at 12).
- *Neo4j answers the open-ended question safely when it is written differently.* `DISTINCT` pairs: 0.57 s at 10x,
  2.6 s at 100x. `SHORTEST 1`, one witness path per pair: 1.9 s at 10x, 15.8 s at 100x. Both search breadth-first.
  Counting paths and returning distinct pairs look almost the same in Cypher and behave very differently; a person
  or a model can write the bad form by accident.
- *The worst case is where memory wins.* On 10x flat, `SHORTEST 1` takes 40 s, an in-memory search 2.7 s in Python,
  0.05 s in Go and 0.04 s in Rust. All four return the same 85,963 pairs and 764,081 hops.
- *Directed choke points are the real reason for an in-memory step.* In memory, dominators take 0.2 s in Python and
  0.01 s in Go at 10x. No form for them was found in Cypher or in the Graph Data Science documentation that was
  read; the choke-point procedures of Graph Data Science ignore edge direction, and an attack path has a direction.
- *Getting the edges out of Neo4j costs more than searching them.* 555,478 edges at 10x over Bolt with the Python
  driver: 2.4 to 15.5 s, depending on the form of the read, the machine and an optional driver accelerator.
- *A persistent map would save little.* Writing the graph again when nothing changed still takes 2.8 s at 1x,
  against 8.1 s into an empty database, and 22.3 s at 10x, against 33.5 s. The cloud reads are not saved at all:
  Cartography lists everything again to learn what changed (reasoned).

**What was read.** Cartography publishes no benchmark that was found. Single public reports put a sync of "dozens
and dozens" of accounts at about 3.5 hours, and one module on one account at about 17 hours. In the pinned 0.145.0,
accounts are synced one after another. Sōkanzu asks for every AWS module and sets no module filter, and its nightly
Job is stopped after 2 hours. Which of the reported slow spots are fixed in the pinned version was not checked.

**Language.** Go and Rust were equal within noise, and 45 to 65 times faster than Python on the all-pairs search.
Rust used 12 to 24% less memory and about 40% fewer lines. Neo4j's driver page lists Python, Go, Java, JavaScript
and .NET, and no Rust driver; one exists under Neo4j Labs, outside that list, and was not tested.

## Options

The engine for wide questions:

| Option | For | Against |
|---|---|---|
| A. Cypher only, with `SHORTEST 1` and `DISTINCT` | Nothing new | 40 s on the 10x worst case; no directed choke points |
| **B. Neo4j plus a small in-memory step** | Seconds or less at every size measured; directed dominators | A second component; the edges must be read out |
| C. Neo4j Graph Data Science | Neo4j's own in-memory route; ran without a licence | A GPL-3.0 plugin in an Apache-2.0 project; at most 4 CPU cores; its choke-point tools ignore direction; slower than `SHORTEST 1` at 100x as called in the measurement (over 60 s against 15.8 s) |
| D. Replace Neo4j | One engine | Cartography writes only to Neo4j (0002); it would save seconds in a job of minutes to hours |

The language of the in-memory step:

| Option | For | Against |
|---|---|---|
| Python | Already in the image; the whole in-memory job takes 3.5 s or less at 10x | 45 to 65 times slower on the search; about 270 s estimated on the worst case at 100x (reasoned, not run) |
| **Go** | As fast as Rust here; an official Neo4j driver; a 1.7 MB binary | A second toolchain in a Python project |
| Rust | Least memory and fewest lines | No official Neo4j driver, and reading from Neo4j is the larger cost |

Rebuild, or keep the map:

| Option | For | Against |
|---|---|---|
| **A. Rebuild every night** | No stale edge; no lasting copy of the map; the guarantees of 0003 and 0005 hold | Every read is paid again each night |
| B. A persistent writer | 65% fewer graph writes at 1x, 33% at 10x | No cloud read is saved. A stale edge hides a fix. The facts are not written for it: `AP_CAN_ASSUME` is merged and never deleted, and node classes are created anew on each run (read, facts.py). A long-lived writable database without user roles |
| C. An event-driven collector | Fresher than a day | A different product |

Cutting the cloud reads:

| Option | For | Against |
|---|---|---|
| A. Read everything | The most complete map for free exploration | Reads modules no query uses |
| **B. Read only the Cartography modules the queries need** (`--aws-requested-syncs`) | Keeps the fresh start; cuts where the hours are reported | The map is less complete for exploring. The gain needs one real run to measure |
| **C. After B, parallel jobs per account** | Accounts are read one after another today | More moving parts; see Consequences |

## Decision

1. **Neo4j stays the store and runs the named queries.**
2. **Open-ended path listing is banned.** A question with no fixed number of hops uses `SHORTEST 1` or `DISTINCT`.
3. **A small in-memory step is added** for reachability and choke points. It reads the attack edges once and
   computes what is reachable, one witness path, and directed dominators.
4. **It is written in Go.** Rust was set aside because Neo4j publishes no official Rust driver.
5. **The nightly rebuild stays. There is no persistent map.**
6. **Cloud reads are cut first by reading only the Cartography modules the queries need**, then by parallel jobs per
   account if a run still nears the 2-hour limit.
   *Note, 2026-12-27:* the order changed after acceptance: one real run is measured per module first, the cut
   follows what the queries and the derivation rules read, and parallel jobs are deferred (see "Settled after
   acceptance", 1).

The measurements did not force the choice of language: up to 10x Python is fast enough inside a job that cloud reads
dominate, and the investigation left the language open. Go was chosen by the project owner, with the driver as the
stated reason against Rust. What speaks for a compiled core beyond the nightly job is the agent-facing service of
0016, where many requests share one search and memory and start-up time count (reasoned; no concurrent load was
measured).

## Consequences

- A second language and toolchain in the build, the tests and the image. The image does not shrink: it still
  contains Cartography (measured: 1.57 GB unpacked on arm64).
- Neo4j stays the source of truth. The in-memory step computes over a copy of the edges, and the verifier still
  checks every edge in Neo4j (0006, 0013).
- Reading the edges through the Go driver was not measured. If it costs what the Python read cost, the read and not
  the search sets the step's time.
- Correctness work the prototype skipped (reasoned): an edge may be used only when its predicate holds (hop limit,
  conditions), and the shortest path may rest on an unverified condition while a longer clean path exists, so the
  search should prefer clean edges.
- The ban on open-ended listing is a written rule today. How it is enforced (a test over the query files, a timeout
  on the nightly queries, which have none) is not decided. (Settled 2026-12-27 for the reasoner's Cypher tool
  only: see "Settled after acceptance", 2.)
- **Settled 2026-12-27 (see "Settled after acceptance", 1); was open: the module list against the wider scope.**
  0013 needs more of the map (DNS, CloudFront, WAF, load balancers), and 0014 needs the GuardDuty nodes. "Only what
  the queries need" must therefore follow what the queries and the derivation rules read, or the cut removes their
  inputs.
- **Deferred 2026-12-27 with the parallel jobs themselves (see "Settled after acceptance", 1); was open: parallel
  jobs against the pod-local writer.** 0003 puts the writer on 127.0.0.1 inside the one sync pod,
  and the facts step needs every account in one graph, because a trust in one account names principals of another.
  How parallel per-account jobs feed one writer is to be designed before step 6 goes that far.
- Measured in the same work and not part of this decision: with the deployed heap, two fact writes of 0.1.0 fail at
  100x, because each runs in one transaction; the same Cypher in batches of 10,000 works. That is a separate fix.
- Not verified: any of this on a real map; the time of a real Cartography run per module.

## Settled after acceptance

Settled by the project owner on 2026-12-27, after this record was accepted. Nothing here is built.

1. **Cloud reads: measure first, then cut.** One real run is measured per module. Then the reads are cut to what
   the queries and the derivation rules read, not to what the queries alone need. Parallel jobs per account are
   deferred. This changes the order in point 6 of the Decision, which is kept as written above.
2. **The reasoner keeps its Cypher tool until the typed-question service of 0016 exists**, with a timeout and a
   test for the banned open-ended form (Decision, point 2).

Proposed, to be confirmed (not settled above):

- The same enforcement for the nightly query files: a test over them and a timeout on the nightly queries.
- When parallel jobs are taken up again, and how per-account jobs would feed the one writer of 0003.

## Sources

- The path-engine measurements, written 2026-12-25 and not kept in this repository; its generator and its three
  in-memory cores (Python, Go, Rust) are part of that report.
- Neo4j: shortest paths (https://neo4j.com/docs/cypher-manual/5/patterns/shortest-paths/), drivers
  (https://neo4j.com/docs/create-applications/), Graph Data Science
  (https://neo4j.com/docs/graph-data-science/current/introduction/).
- Cartography sync times: https://github.com/cartography-cncf/cartography/issues/257 and pull request 3531 in the
  same repository.
