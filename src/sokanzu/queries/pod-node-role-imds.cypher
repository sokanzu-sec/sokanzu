// title: Pods reach their node's instance role through IMDS
// severity: High
// regression: IMDS hop limit 1 with IMDSv2 required on every node, or no metadata route from pods
//
// A pod reaches the instance metadata service of its node when the instance allows more than one network hop
// (IMDSv2 with hop limit above 1) or allows IMDSv1. It then holds the node's instance role. One row per cluster
// and node role, with one real pod -> node -> instance chain as the cited path and, when the role has one, an
// Allow statement on every resource for an action that reads data or moves identity: one without a condition when
// there is one, else its unevaluated keys (facts.py) are in details, as are those of the role's trust of EC2.
// Of equal statements, the lowest id, so every run picks the same one (path_picture.py draws it).
MATCH (cluster:KubernetesCluster)-[:RESOURCE]->(pod:KubernetesPod)-[:RUNS_ON]->(node:KubernetesNode)
      -[:IS_INSTANCE]->(instance:EC2Instance)-[:STS_ASSUMEROLE_ALLOW]->(role:AWSRole)
WHERE instance.metadatahttpendpoint = 'enabled'
  AND (instance.metadatahttpputresponsehoplimit > 1 OR instance.metadatahttptokens = 'optional')
WITH cluster, role,
     count(DISTINCT pod) AS pods,
     count(DISTINCT instance) AS instances,
     collect(DISTINCT instance.metadatahttpputresponsehoplimit) AS hop_limits,
     collect(DISTINCT instance.metadatahttptokens) AS http_tokens,
     head(collect([pod, node, instance])) AS sample
WITH cluster, role, pods, instances, hop_limits, http_tokens, sample[0] AS pod, sample[1] AS node, sample[2] AS instance
MATCH path = (cluster)-[:RESOURCE]->(pod)-[:RUNS_ON]->(node)-[:IS_INSTANCE]->(instance)-[:STS_ASSUMEROLE_ALLOW]->(role)
OPTIONAL MATCH grant = (role)-[:POLICY]->(:AWSPolicy)-[holds:STATEMENT]->(statement:AWSPolicyStatement)
WHERE statement.effect = 'Allow' AND '*' IN statement.resource
  AND any(action IN statement.action WHERE action IN [
    '*', 'ssm:*', 'ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath',
    'secretsmanager:*', 'secretsmanager:GetSecretValue', 's3:*', 's3:GetObject', 'kms:*', 'kms:Decrypt',
    'iam:*', 'iam:PassRole', 'sts:*', 'sts:AssumeRole'])
WITH cluster, role, pods, instances, hop_limits, http_tokens, path, grant, coalesce(holds.unverified_keys, []) AS keys,
     statement.id AS statement_id
ORDER BY size(keys), statement_id
WITH cluster, role, pods, instances, hop_limits, http_tokens, path,
     head(collect(grant)) AS grant, head(collect(keys)) AS grant_keys
RETURN [cluster.id, role.arn] AS key,
       last(split(cluster.name, '/')) + ' pods -> node IMDS (hop limit ' + toString(hop_limits[0]) + ') -> ' + role.name AS title,
       path,
       grant AS extension,
       {pods: pods, instances: instances, hop_limits: hop_limits, http_tokens: http_tokens,
        role_condition: CASE WHEN size(last(relationships(path)).unverified_keys) > 0 THEN 'unverified condition: '
          + reduce(keys = '', k IN last(relationships(path)).unverified_keys
              | keys + CASE WHEN keys = '' THEN '' ELSE ', ' END + k) END,
        grant_condition: CASE WHEN size(grant_keys) > 0 THEN 'unverified condition: '
          + reduce(keys = '', k IN grant_keys | keys + CASE WHEN keys = '' THEN '' ELSE ', ' END + k) END} AS details
ORDER BY pods DESC
