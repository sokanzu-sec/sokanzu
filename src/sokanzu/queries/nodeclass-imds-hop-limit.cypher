// title: A Karpenter EC2NodeClass gives its pods the node's instance role
// severity: High
// regression: metadataOptions.httpPutResponseHopLimit 1 and httpTokens required on every EC2NodeClass
//
// The setting behind pod-node-role-imds, read from the EC2NodeClass (facts.py), so it holds while Karpenter
// replaces nodes and even when no node of the class runs. One row per cluster and class, with the role its
// nodes get and, when the role has one, an Allow statement on every resource for an action that reads data
// or moves identity: one without a condition when there is one, else its unevaluated keys (facts.py) are in details,
// as are those of the role's trust of EC2. Of equals, the lowest statement id, so a run picks the same one.
MATCH path = (cluster:KubernetesCluster)-[:RESOURCE]->(nodeclass:KarpenterEC2NodeClass)-[:AP_INSTANCE_ROLE]->(role:AWSRole)
WHERE nodeclass.http_endpoint = 'enabled'
  AND (nodeclass.hop_limit > 1 OR nodeclass.http_tokens = 'optional')
OPTIONAL MATCH grant = (role)-[:POLICY]->(:AWSPolicy)-[holds:STATEMENT]->(statement:AWSPolicyStatement)
WHERE statement.effect = 'Allow' AND '*' IN statement.resource
  AND any(action IN statement.action WHERE action IN [
    '*', 'ssm:*', 'ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath',
    'secretsmanager:*', 'secretsmanager:GetSecretValue', 's3:*', 's3:GetObject', 'kms:*', 'kms:Decrypt',
    'iam:*', 'iam:PassRole', 'sts:*', 'sts:AssumeRole'])
WITH cluster, nodeclass, role, path, grant, coalesce(holds.unverified_keys, []) AS keys, statement.id AS statement_id
ORDER BY size(keys), statement_id
WITH cluster, nodeclass, role, path, head(collect(grant)) AS grant, head(collect(keys)) AS grant_keys
RETURN [cluster.id, nodeclass.name, role.arn] AS key,
       last(split(cluster.name, '/')) + ' EC2NodeClass ' + nodeclass.name + ' (hop limit '
         + toString(nodeclass.hop_limit) + ') -> ' + role.name AS title,
       path,
       grant AS extension,
       {hop_limit: nodeclass.hop_limit, http_tokens: nodeclass.http_tokens,
        role_condition: CASE WHEN size(last(relationships(path)).unverified_keys) > 0 THEN 'unverified condition: '
          + reduce(keys = '', k IN last(relationships(path)).unverified_keys
              | keys + CASE WHEN keys = '' THEN '' ELSE ', ' END + k) END,
        grant_condition: CASE WHEN size(grant_keys) > 0 THEN 'unverified condition: '
          + reduce(keys = '', k IN grant_keys | keys + CASE WHEN keys = '' THEN '' ELSE ', ' END + k) END} AS details
ORDER BY title
