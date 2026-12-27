# 0004. Evaluate aws:PrincipalArn, mark every other condition; the trust-policy Deny limit

Status: Accepted. Note, 2026-12-27: [0015](0015-finding-shape-and-severity.md) (accepted, not built) adds a second
reason to report a path one severity lower. It was settled that the reasons do not stack: a path is reported at
most one step lower in total. The text below is kept as written and describes what is built.

## Context

A graph that drops IAM conditions lies in both directions.

- **It misses paths.** Cartography draws no "can assume" edge for a trust of a whole account
  (`arn:aws:iam::<account>:root`) or of every principal (`*`), and misses a trust naming a role of an account it
  syncs later. Chain 2 of 0001 was invisible for exactly this reason.
- **It invents paths.** A `:root` trust is often narrowed by a condition in the same statement:

  ```json
  "Principal": { "AWS": "arn:aws:iam::111111111111:root" },
  "Condition": { "ArnLike": { "aws:PrincipalArn": "arn:aws:iam::111111111111:role/ci-*" } }
  ```

  A first version of the facts step that ignored the condition made every admin role and every workload with
  `sts:AssumeRole` on `*` look able to assume the target: a false High. The verifier (0006) would even have
  "confirmed" it, because it checks claims against the graph, and the graph was wrong.

Cartography's own `STS_ASSUMEROLE_ALLOW` edge ignores the conditions of the trust and the grant and takes a
conditional Deny as a full one. It also marks every IRSA trust conditional, because of the `sub` condition that
picks its workload.

## Decision

The facts step (facts.py) reads every role's trust policy with `iam:ListRoles` and draws its own edge:

```
(principal)-[:AP_CAN_ASSUME {via: "direct-trust" | "account-root-trust" | "any-principal-trust",
                             external_id, statement, has_condition, condition_keys}]->(role)
```

for every principal that a trust and an Allow statement of its own let in. Action, NotAction, Resource and
NotResource are matched as IAM does (wildcards, case rules). One rule holds for the conditions of the trust, the
grant and any Deny in the principal's own policy:

- `aws:PrincipalArn` under ArnLike, ArnEquals, StringLike or StringEquals is **evaluated** against the principal;
  no edge when it does not match.
- Any other key is **not evaluated**: the edge is kept, with `has_condition` and the key in `condition_keys`, and a
  query reports it one level lower (High → Medium) with `unverified condition: <keys>`.
- An `sts:ExternalId` that the trust or the grant requires is recorded as `external_id`, not as a condition: an
  ExternalId committed to configuration is no barrier to someone who can read it.
- A Deny in the principal's own policy removes the edge only when it covers `sts:AssumeRole` on that role and no
  unevaluated key is left in it.
- Of several ways in, the edge describes the one with the fewest unevaluated keys and, among those, one that needs
  no ExternalId.

Every other edge the queries and the reasoner read gets `unverified_keys`: the condition keys nobody evaluated of a
policy statement, of a trust (without the `aws:PrincipalArn` it evaluates; none for a federated principal, whose
condition picks the workload), and of an edge that gives a role to a service's resource (an instance, a Lambda
function, an ECS task …; the keys of the role's trust of that service only).

Why not drop every edge with a condition: that trades false positives for false negatives. A hidden real path is
worse than a labelled uncertain one. Mark the uncertainty, do not hide it.

## The documented limit: Deny statements in a role's trust policy

Of the Deny statements in a role's **trust** policy, only an unconditional one naming the same principal as the
trust (the role, the account root or `*`), that principal's account or `*` is evaluated: it cancels the trust. A
path that any other one blocks, for example a Deny naming a single role under an account-root or `*` trust, is still
drawn, without a mark. Reading those is on the roadmap.

`NotPrincipal`: an Allow with it is drawn as a trust of every principal, marked conditional with the key
`NotPrincipal`; a Deny with it is one of those not evaluated.

## Not evaluated at all

SCPs, RCPs and permission boundaries; resource policies other than trusts; policy variables (`${...}`), which are
compared as plain text. A path is a hypothesis until a person or a test proves it, and every finding says so.

## Consequences

- Both errors are visible in the output: an edge that rests on an unevaluated key says which key.
- The reasoner may never call such a path confirmed, and its verifier refuses `STS_ASSUMEROLE_ALLOW` from an AWS
  principal (0006).
