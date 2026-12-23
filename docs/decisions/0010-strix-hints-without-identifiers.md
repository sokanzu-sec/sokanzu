# 0010. Hints for Strix carry the kind of path, never an identifier

Status: Accepted

## Context

The map says "could"; an exploitation tool says "can". Strix is an open-source autonomous application security
tester. Run against a staging deployment of a service, it can prove (with request and response) or fail to prove
that the first hop of a path exists, for example a server-side request an attacker controls. Two facts constrain a
hand-off:

- The map describes **production** configuration (pods on nodes with a permissive metadata hop limit, role names,
  what a role can read), while Strix tests **staging** and sends its instruction to its model provider. Identifiers
  in a hint would leave your boundary through the tester's model.
- The tester's instruction is built at run time, on the tester's own machine, from files it can reach.

## Options

| Option | For | Against |
|---|---|---|
| **A. Generated at run time, generic, no identifiers** | Daily, automatic, nothing sensitive leaves | Less specific: says what kind of path, not where |
| B. Same, with identifiers (role names, hop limits, what the role reads) | More useful to the tester | Production configuration goes to the tester's model provider |
| C. No runtime channel: a person copies a hypothesis into the tester's repository | Smallest change | Manual, rarely current |
| D. Defer until the tester has completed real runs | Nothing to prove end to end yet | Delays the "prove" step |

## Decision

A. The nightly sync writes one file per tester product, `hypotheses/<product>.md`, to the bucket the tester already
reads. Each is fixed text: which **kind** of path exists for that product's production pods (instance metadata
reach; a role in another account), never where: no ARN, account id, role, node, pod or cluster name. The text stays
within the tester's own rules: report an argument the server would fetch from the schema, unused; never request a
metadata or credential endpoint.

- A product's pods: a namespace named like the product, or a pod named `<product>-...`, in a cluster whose name ends
  with the production suffix (0009 will replace the suffix with data).
- Every product's file is overwritten on every successful run; an empty file means no hint, so a hint disappears
  once its path is gone. The log tells "none" (checked, no path) from "not in the map" (no production pod mapped).
- The hand-off is optional: without `STRIX_PRODUCTS_FILE` and `STRIX_RESULTS_BUCKET` it is off; one without the
  other fails the run before anything is uploaded.

The consumer side (fetching the files before a run, inserting them into the instruction with a size limit) belongs
to the tester's deployment: docs/integration.md, "Strix hand-off".

## Consequences

- A hint narrows what the tester looks for; it never widens its scope.
- A tester finding is proof for the application product; linking that proof back to the path finding is on the
  roadmap ("proven-by-Strix link").
