# Reading a path

A path finding in DefectDojo product `Sokanzu (attack paths)` is a **hypothesis built from configuration**. It is
active and unverified until a person or a test proves it.

## Anatomy of a finding

| Part | Says |
|---|---|
| Title | the hops in one line, for example `example-production pods -> node IMDS (hop limit 3) -> demo-node-role` |
| Severity | the query's, or Medium when the path rests on an IAM condition nobody evaluated |
| **Path** | numbered steps, one edge each: `` `KubernetesPod` name -[RUNS_ON]-> `KubernetesNode` name `` |
| Picture | the same path drawn as boxes and arrows (attached file `sokanzu-path-<hash>.png`); sampled pods, nodes and instances appear by kind only |
| Disclaimer | what the facts evaluate and what they do not (SCPs, boundaries, most conditions) |
| **Hops**, **Cited edges** | every node with its graph id, every edge as `(from id) -[TYPE]-> (to id)`; each exists in the graph of that run |
| **Details** | counts and properties, for example `pods: 2`, `hop_limits: [3]`, `condition: unverified condition: aws:SourceVpc` |
| Closed by | the change that removes the path (the query's `regression` header) |
| Notes | the weekly reasoner: rank, and either checked steps or the path's own edges with why the model's steps were withheld |

![A path picture](../images/path-picture-example.png)

## Check it

1. **Is every hop real today?** Port-forward the reader and run the cited edges, or open the query from
   `src/sokanzu/queries/` and run it.
2. **Read every `unverified condition`.** The facts evaluate `aws:PrincipalArn` only. A key such as `aws:SourceVpc`,
   `aws:PrincipalOrgID` or `aws:SourceIp` may close the path, or not; decide from the policy text.
3. **Check what the facts never see:** SCPs, RCPs and permission boundaries on the principals; a Deny in the target
   role's trust policy that names the source role under an account-root or `*` trust (documented limit,
   [0004](../decisions/0004-iam-condition-handling.md)).
4. **For an IMDS path, check the first hop:** can an attacker reach code execution or a server-side request in one
   of those pods? A tester such as Strix may get a generic hint for that product
   ([0010](../decisions/0010-strix-hints-without-identifiers.md)).
5. Mark it verified, a false positive or a risk accepted in DefectDojo. Sōkanzu never marks anything verified.

## How it closes

Fix the configuration (the `Closed by` line). The next complete run no longer finds the path and closes the
finding. A run that read too little closes nothing ([0005](../decisions/0005-completeness-guard.md)). A path whose
severity changes (a condition appeared or disappeared) opens a new finding and closes the old one.
