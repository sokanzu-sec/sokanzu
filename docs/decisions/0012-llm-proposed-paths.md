# 0012. An LLM may propose attack paths, as findings

Status: Accepted, not built (2026-12-27). Supersedes one principle of 0001 and one rule of 0006: see "What this
supersedes". Amended 2026-12-27, after acceptance: five guard rails are confirmed and the edge check on a proposed
path is a rule of this record; see "Settled after acceptance". The earlier text is kept and marked where it changed.

## Context

Until this record one principle held without exception: code finds the paths, and the LLM never decides what a path
is (0001, the README's "Engine first", the note engine-first.md). The reasoner ranks and explains rows that named
queries produced, and its verifier refuses a ranked path that is not one of this week's rows (0006, step 3).

The principle has a cost. Coverage grows only as fast as people write queries, and the library holds three. 0013
widens the scope to every layer between a client and cloud data, in both directions. Nobody will write by hand every
chain that scope allows.

The evidence against a model that finds paths has not changed. It is repeated here so that the choice is read with
it in view:

- 0001 rejected its option C on published measurements: strong models wrote wrong Cypher about 28% of the time
  zero-shot (about 12% with database-checked correction), and LLM-built attack graphs were 83.9% noise paths in one
  study. (Read when 0001 was written; not read again for this record.)
- A comparison with an open-source, LLM-driven source-code scanner, the Visa Vulnerability Agentic Harness 1.7.0,
  shows what a model as finder costs. Its authors write: "Two scans of one repository can differ." Its chain stage
  builds chains from fixed rules in code; a model then reviews them and "proposes chains that the rules missed", and
  a chain with a hop that only the model claims is rendered `unproven`, apart from the proven ones. (Read in its
  documentation and, in spots, its code. Nothing was run.)
- That comparison recommended option B below. The project owner chose C.

## Options

| Option | For | Against |
|---|---|---|
| A. Never | Keeps "the LLM never decides what a path is" with no exception | Coverage grows only as fast as people write queries |
| B. The LLM may propose a new query; a person reviews and merges it | The model widens coverage; every path still comes from a named query in git, and the same input still gives the same rows | A review step and tests for each proposed query. This was the comparison's recommendation |
| **C. The LLM may propose paths, reported as findings** | Fastest coverage; the model can report a chain no query describes yet | Gives up "the same input gives the same rows" for these findings; brings back the noise risk 0001 named |

## Decision

C. An LLM may propose attack paths directly, and a proposed path is reported as a finding. Proposing paths is a goal
of the reasoner and of the recognition models it will use. Which models those are is not decided here.

The named queries stay. They remain the deterministic base: the same input gives the same rows, and a query doubles
as a regression test (0001). The model adds to them and replaces none.

## Guard rails

**That still hold** (earlier decisions, unchanged):

1. Code checks every cited edge against the graph (0006, step 3). A model-proposed path is a list of edges, each
   written as `{from, type, to}`, and each must exist with that type between those node ids. 0013 extends the check
   to the basis of a capability edge.
   *Note, 2026-12-27:* only the first sentence is an earlier decision. 0006 checks the steps of an explanation of a
   row; it says nothing about a proposed path. That the same check applies to every edge of a model-proposed path
   is a rule of this record, accepted in its own right (see "Settled after acceptance").
2. Nothing is marked verified. A person decides (0006, step 5).
3. Names from the mapped systems reach the model as untrusted data (0006, step 2).
4. The model cannot act: no cloud identity, no Kubernetes token, no write tool, egress only to the reader, the LLM
   endpoint and DefectDojo (0006). The reader refuses every write and its Cypher cannot open a network connection
   (0003).
5. An edge that rests on an unevaluated condition is printed with that condition, and its path is never called
   confirmed (0004; 0006, step 4).

**Proposed, to be confirmed** (suggestions of this record, not part of the accepted choice). *Note, 2026-12-27:*
five of the twelve were confirmed after acceptance and are marked below; the other seven stay proposed.

- *Marked.* (Confirmed 2026-12-27, as "marked model-proposed".) Every such finding says that a model proposed it and
  that it is unproven.
- *Kept apart.* (Confirmed 2026-12-27.) Model-proposed findings are never mixed with code-found paths: not in one
  list and not in one count.
- *No effect on other findings.* (Confirmed 2026-12-27.) A model-proposed finding never closes another finding and
  never raises one, in severity or in support (0015). A proposal the model does not repeat closes nothing either.
- *Identity.* The finding key is a hash of the proposal's ordered edge list, never of model text, so the same
  proposal on two runs is one finding. This is the structural identity 0015 requires.
- *A separate DefectDojo test.* Each list has its own test, so closing old findings in one never touches the other.
  This is one way to do "kept apart".
- *All or nothing.* (Confirmed 2026-12-27.) A proposal with one cited edge missing, or whose edges do not join end
  to start, is dropped whole, as 0006 withholds all steps when one fails. It is counted in the run's ledger with its
  reason (0014).
- *Lifetime by code.* (Confirmed 2026-12-27.) Once published, code checks the edges of every open model-proposed
  finding each night. The finding closes when an edge is gone or when a person closes it. Two runs of a model
  differ, so silence from the model is not a fix.
- *Severity cap.* A model-proposed finding is reported one severity lower than a named query would report the same
  reach, as a path that rests on something nobody evaluated is (0004, 0015). (Still proposed. If it is confirmed
  it does not stack with the other "one severity lower" rules: see "Settled after acceptance".)
- *A budget.* A cap on proposals per run; what exceeds it is counted, not published.
- *Rule or claim, per step.* Each step says whether its edge is a capability edge, where a rule in code says that
  control passes (0013), or a raw structure edge, where only the model says so.
- *The way out of "unproven".* A proposal that a person confirms becomes a named query or a derivation rule through
  a reviewed change. This keeps option B as the path from a proposal to a deterministic finding.
- *No self-graded number.* The share of proposals that pass the edge check is not published as a precision figure:
  the system would be grading its own output.

## Settled after acceptance

Settled by the project owner on 2026-12-27, after this record was accepted. Nothing here is built.

1. **Five guard rails are confirmed.** A model-proposed finding is:
   - *marked model-proposed*;
   - *kept apart* from code-found paths;
   - *without effect on other findings*;
   - *published all or nothing*;
   - given its *lifetime by code*.

   Each is described in the list above, which keeps its wording.
2. **The other seven stay proposed, to be confirmed**: identity, a separate DefectDojo test, the severity cap, a
   budget, rule or claim per step, the way out of "unproven", and no self-graded number.
3. **The edge check applies to model-proposed paths.** Code checks every cited edge of a proposed path against the
   graph. This is accepted as a rule of this record in its own right. It is not something 0006 already said: 0006
   checks the steps of an explanation of a row. Where this record or the status note of 0006 read as if the rule
   were an old one, this corrects it.
4. **"One severity lower" does not stack** (settled with 0015 and 0004). A finding is reported at most one step
   lower in total, whatever the number of reasons. The severity cap above stays proposed; if it is confirmed, it is
   one of those reasons and adds no second step.

Proposed, to be confirmed (not settled above):

- The exact words of the mark. "Marked model-proposed" is confirmed; whether the mark also says "unproven", as the
  list above suggests, is not.
- How "kept apart" is done in DefectDojo. A separate test is one way and stays proposed.

## What this supersedes

Marked in each place; the earlier text is kept as written.

| Text | Now |
|---|---|
| README.md, "Engine first": "The LLM never decides what a path is." | True of what is built. Corrected in place to say so and to point here |
| docs/concepts.md, section 6: "so the LLM never decides what a path is" | The same correction |
| docs/notes/engine-first.md, step 2: "No LLM in this step." | A dated note at the top of the note; the note itself is unchanged |
| 0001, Decision: "the LLM only ranks and explains" | Superseded as a limit on what the LLM may do. The rest of 0001 stands, including the rejection of its option C: the model still joins no graphs and writes nothing to the map |
| 0006, step 3: "a ranked path must be one of this week's rows" | Holds for ranking and explaining. A proposed path is by definition not a row; it passes the edge check instead, which is a rule of this record (see "Settled after acceptance") |

Not superseded: the named queries, the code verifier, "nothing is marked verified", and the limits on the reasoner's
tool.

## Consequences

- For model-proposed findings, the same input no longer gives the same findings. The paths code finds stay
  reproducible. This is one reason keeping the two apart is proposed above (confirmed since: see "Settled after
  acceptance").
- What the edge check proves: every cited edge is in the graph. What it does not prove: that the chain can be
  walked. An edge that exists need not pass control. For a capability edge a rule says that it does; for a raw edge
  only the model does. This is why marking such a finding unproven is proposed above (the mark "model-proposed"
  is confirmed since; the word "unproven" is still proposed).
- The verifier checks claims against the graph. When the graph is wrong, it confirms a wrong path (the lesson in
  0004's context). That limit is unchanged.
- Prompt injection gains a second effect. Before, the worst case was the wording of a note on a finding (0006). Now
  a name in the map can steer the model to propose a path, or to stay silent about one. The edge check bounds the
  first: the model cannot cite an edge that is not there. Nothing bounds the second, which is why the named queries
  stay and why it is proposed above that a missing proposal closes nothing (confirmed since, as part of "no effect
  on other findings").
- The noise 0001 named is a risk again. Not measured for Sōkanzu: how many proposals a real map yields, and what
  share a person accepts.
- People get more findings to triage in DefectDojo, of a less certain kind.

## Sources

- The comparison with the Visa Vulnerability Agentic Harness
  (https://github.com/visa/visa-vulnerability-agentic-harness, tag `v1.7.0`), written 2026-12-25 and not kept in
  this repository. Quotes are from its `README.md` and `docs/architecture.md`.
- 0001 and 0006 in this directory.
