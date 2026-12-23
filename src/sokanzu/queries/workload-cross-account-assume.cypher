// title: A pod or CI identity can assume a role in another account
// severity: High
// regression: the target role's trust narrowed to named roles, or the workload role loses sts:AssumeRole on it
//
// Workload identities are roles trusted by an EKS OIDC provider (IRSA): every pod, including every CI step that
// runs as a pod. A row is such a role that can assume a role in a different account, through a trust
// naming it, its whole account root or every principal (`*`), plus its own sts:AssumeRole grant (AP_CAN_ASSUME,
// facts.py). One row per source and target role: of several OIDC providers the source role trusts, the lowest id.
// Prefixed with the ServiceAccount when its cluster is mapped (of several, the lowest id). A row whose
// edge rests on a condition facts.py could not evaluate (of the trust, the grant or a Deny in the source role's own
// policy) is Medium, with the keys in details. Of the Deny statements in the target role's trust policy, only an
// unconditional one naming the same principal as the trust (the role, the account root or `*`), that principal's
// account or `*` is evaluated: a path any other one blocks, such as one naming the source role under an account-root
// or `*` trust, is still a row.
MATCH (oidc:AWSFederatedPrincipal)<-[:TRUSTS_AWS_PRINCIPAL]-(source:AWSRole)-[assume:AP_CAN_ASSUME]->(target:AWSRole)
WHERE oidc.arn CONTAINS ':oidc-provider/oidc.eks.'
  AND split(source.arn, ':')[4] <> split(target.arn, ':')[4]
OPTIONAL MATCH via_sa = (account:KubernetesServiceAccount)-[:ASSUMES_ROLE]->(source)
WITH oidc, source, assume, target, via_sa ORDER BY oidc.id, account.id
WITH source, assume, target, head(collect(oidc)) AS oidc, head(collect(via_sa)) AS via_sa
MATCH path = (oidc)<-[:TRUSTS_AWS_PRINCIPAL]-(source)-[assume]->(target)
RETURN [source.arn, target.arn] AS key,
       source.name + ' -> ' + target.arn AS title,
       CASE WHEN assume.has_condition THEN 'Medium' ELSE 'High' END AS severity,
       path,
       via_sa AS prefix,
       {via: assume.via, external_id: assume.external_id,
        condition: CASE WHEN assume.has_condition THEN 'unverified condition: '
          + reduce(keys = '', k IN assume.condition_keys | keys + CASE WHEN keys = '' THEN '' ELSE ', ' END + k) END} AS details
ORDER BY title
