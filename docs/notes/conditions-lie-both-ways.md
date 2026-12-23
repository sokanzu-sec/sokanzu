# A graph that drops IAM conditions lies in both directions

First, Cartography missed a real path: it draws no "can assume" edge for a `:root` trust. So a facts step was added
to draw those edges. Then review found the opposite bug: the new step drew edges that IAM would refuse.

Why? A `:root` trust is often narrowed by a condition in the same trust policy:

```json
"Principal": { "AWS": "arn:aws:iam::111111111111:root" },
"Condition": { "ArnLike": { "aws:PrincipalArn": "arn:aws:iam::111111111111:role/ci-*" } }
```

CI and deployment roles often use exactly this. The first version of the facts step ignored the condition, so any
admin role, or any workload with `sts:AssumeRole` on `*`, looked able to assume the production deployment role: a
false High finding. And the verifier would have "confirmed" it, because the verifier checks claims against the
graph, and the graph was wrong.

**The rule.** Evaluate `aws:PrincipalArn` (ArnLike, ArnEquals, StringLike, StringEquals, with wildcards) and draw no
edge when it does not match. For any other condition the code cannot evaluate, keep the edge, mark it
`has_condition` with its `condition_keys`, and report it one severity lower as "unverified condition".

**Why not drop every edge that has a condition.** That trades false positives for false negatives. A hidden real
path is worse than a labelled uncertain one. Mark the uncertainty; do not hide it.

**Lesson.** IAM access is the identity policy, the trust policy and their conditions together, plus SCPs and
permission boundaries. A tool that models only some of these will be wrong. Know which parts your tool models, and
say so on every finding. ([0004](../decisions/0004-iam-condition-handling.md) has the full rule and its limits.)
