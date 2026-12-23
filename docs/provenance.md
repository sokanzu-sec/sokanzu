# Provenance

Sōkanzu began inside an employer's GitOps repository, as the attack-path layer of its security stack, and was built
there as a series of reviewed changes in December 2026. It was open-sourced with the employer's written approval
(the author's manager, 2026-12-23).

What moved here is the engine and everything needed to run, test and understand it: the sync, the facts, the
queries, the completeness guard, the DefectDojo output, the path pictures, the reasoner and its verifier, the Strix
hint generator, the Kubernetes base, the image, the tests, the decisions and the notes. Everything that described
the employer was removed or replaced with generic words or obviously fake values (account `111111111111` and the
like): account and resource identifiers, names of systems, people and tickets, and review discussions. The goals,
the threat model and the reasoning stayed.

What stayed with the employer is its deployment: overlay values, the infrastructure code for its roles, buckets and
access entries, and the configuration of its DefectDojo, LLM endpoint and Strix runner. docs/integration.md
describes that interface for anyone.

The history of this repository starts fresh; the earlier history belongs to the employer's repository.
