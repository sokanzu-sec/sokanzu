# 0015. What a finding is: structural identity, two severity bands, positive-only proof, one finding per choke point

Status: Accepted, not built (2026-12-27). Builds on 0004, 0005 and 0007. Amended 2026-12-27, after acceptance: the
two open points and the meaning of the bands are settled; see "Settled after acceptance". The earlier text is kept
and marked where it changed.

## Context

Today one row of a named query is one finding. Its key hashes the query name, the severity and a list of stable
structural ids (paths.py, `finding_key`). A path that rests on an unevaluated IAM condition is reported one level
lower, labelled (0004). A path that disappears closes on the next run, which is why a partial map must close nothing
(0005).

0013 and 0014 put three new pressures on that shape.

- **A path may need a weakness.** `AP_EXECUTES` carries the weakness as a `requires` precondition (0013); a known
  weakness changes the edge's `support`, not its existence. In the join experiment (measured, synthetic records) a
  query gated on a code-execution weakness returned 1 path, and 0 after the weaknesses were removed; without the
  gate it returned 1 path from structure alone. If a row exists only while a weakness is present, a scanner outage
  removes the row and the import closes a finding nobody fixed. That is the failure of 0005 from a new cause
  (reasoned).
- **Evidence is volatile.** A weakness comes and goes with scanner runs and triage. A runtime event is about one
  moment.
- **A wide question returns more rows than people can read** (measured on synthetic graphs, 0017): at ten times a
  mid-size organisation the cross-account query alone returns 3,848 rows, and each is a finding. At a hundred times
  the three queries return 39,568. On the worst-case graph at that size "every entry point to every crown jewel" is
  8.4 million pairs. Drawing one path picture took 19 to 43 ms, so 39,568 pictures would take up to about 28
  minutes (about 12.5 minutes at 19 ms each; reasoned from a sample of 20). Directed choke points (dominators) over
  the same graphs took 0.2 s in Python and 0.01 s in Go at ten times.

One more input, read in the comparison with the Visa Vulnerability Agentic Harness: "A failed live test is not proof
of safety, and a live proof outranks a model's refutation."

## Options

Is a path with no known weakness a finding?

| Option | For | Against |
|---|---|---|
| A. No: a row only when a weakness or a proof supports the entry | Fewer findings | A scanner outage closes findings; a real path is hidden until a scanner sees its entry |
| **B. Yes, one severity lower, labelled** | The rule of 0004: mark the uncertainty, do not hide it. The finding stays alive when a scanner is down | Many rows |
| C. Yes, at full severity | Simplest | Reports a hypothesis as loudly as a supported path |

May evidence change a finding's severity?

| Option | For | Against |
|---|---|---|
| A. Never: tags and notes only | Stable findings | A path with a known exploitable entry looks like one without |
| **B. Weakness support moves a path between two bands, nightly only; events never do** | One controlled change | Severity is part of the finding key today (see Consequences) |
| C. Any evidence may | Most responsive | Events are too volatile to key anything on |

What is a wide finding?

| Option | For | Against |
|---|---|---|
| A. One per pair of entry point and crown jewel | Complete | Unreadable at scale: 8.4 million pairs in the worst case measured |
| B. One per crown jewel, with its nearest entry point | Stays under half a second everywhere measured, even in Python | Many jewels behind one weak point are still many findings |
| **C. One per choke point, listing what sits behind it, with one witness path as evidence** | One finding names the one thing to fix | Needs directed dominators, for which no form was found in Cypher (0017) |

## Decision

1. **Identity stays structural.** A finding's key holds only structural entities. No weakness, proof, runtime event
   or model text is part of it.
2. **A path with no known weakness is reported one severity lower, labelled**, for example "requires code execution
   in `<workload>`; no known weakness". This is how an unverified condition is handled today.
3. **Two bands.** Weakness support may move a path between the two bands, latent and supported. Only the nightly run
   may do so. Runtime events never change a finding's severity or its identity; they are evidence on a path that
   already exists.
4. **Positive-only proof.** A proof raises a path to proven. A missing or failed proof never closes a path and never
   lowers one.
   *Note, 2026-12-27:* "proven" is a support label, not a third band (see "Settled after acceptance", 2).
5. **A wide finding is one per choke point.** It lists what sits behind the choke point and carries one witness path
   as evidence.

## Consequences

- A scanner outage cannot close a path: the row comes from structure, and the weakness only moves its band. With the
  per-source guard of 0014, an outage does not move the band either: the last observations are kept, marked stale.
- Expect many latent rows. A threshold on what a path reaches may be needed; none is decided.
- **Settled 2026-12-27 (see "Settled after acceptance", 1); was open: severity is in the finding key today.** A
  severity change therefore opens a new finding and closes the old one, because DefectDojo keeps a matched finding's
  severity as first imported (paths.py). A path that moves between bands would lose its triage history at each move,
  which is against the intent of point 1. To be settled when this is built: take the band out of the key and update
  the severity another way, or express the band without the severity field.
- **Settled 2026-12-27 (see "Settled after acceptance", 3); was open: the identity of a choke-point finding.**
  Proposed here: the key is the choke point and the question asked; the list of what sits behind it is detail, not
  identity, so the finding survives a change in that list. The witness path must be chosen the same way on every
  run, as the queries pick their sample today (0007), or the picture would change every night.
- The proven-by-Strix link on the roadmap gets its rule from point 4. A proof on staging says something about
  production only through a shared image or repository (0010, 0014), so the link itself is still to be designed.
- 0012 proposes, and does not yet decide, that a model-proposed finding never raises or closes another finding. No
  proof is needed for such a finding to exist. (Confirmed in 0012 on 2026-12-27, after acceptance.)
- Not verified: how many latent paths a real map yields; whether a choke-point finding reads well to the person who
  must fix it.

## Settled after acceptance

Settled by the project owner on 2026-12-27, after this record was accepted. Nothing here is built.

1. **Severity leaves the finding key.** The band is shown as a label. Before this is built, one test establishes
   what DefectDojo does with a finding on re-import. Until then the code keeps severity in the key (paths.py), and
   a changed severity still opens a new finding.
2. **Two severity bands only**, latent and supported (Decision, point 3). "Proven" and "observed" are support
   labels (the `support` property of 0013), not further bands. A path is reported **at most one step lower in
   total**: the "one severity lower" rules do not stack. Those rules are the unevaluated condition of 0004, point 2
   of this record and, if it is confirmed, the severity cap proposed in 0012.
3. **A choke-point finding's identity is the choke point plus the question.** Only a question with no fixed number
   of hops is wide. The three named queries stay as they are: one row, one finding.

Proposed, to be confirmed (not settled above):

- How the band label is carried in DefectDojo, and whether its severity field also changes. The test in point 1
  comes first.
- Which band a path with a proof and no known weakness is in. Point 4 of the Decision says a proof "raises a path
  to proven"; with "proven" as a support label, that sentence names a label and not a third band.
- That the witness path is chosen the same way on every run (proposed under Consequences).

## Sources

- The attack-vector data model investigation (identity, bands, the gated query) and the path-engine measurements
  (row counts, choke points), both written 2026-12-25 and not kept in this repository. The measurements ran on
  synthetic graphs: 1x is 20 accounts and 8 clusters, an estimate of a mid-size organisation.
- The comparison with the Visa Vulnerability Agentic Harness
  (https://github.com/visa/visa-vulnerability-agentic-harness, tag `v1.7.0`); the quote is from its
  `docs/architecture.md`.
