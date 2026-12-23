// A synthetic map in the shape Cartography writes, with no real data: two fake AWS accounts and one fake EKS
// cluster. It holds the two chains Sōkanzu was built to find, plus two near misses that must not become paths:
//
//   1. pods on a node whose instance metadata service allows 3 hops reach the node role, which can read every SSM
//      parameter (pod-node-role-imds; the Karpenter EC2NodeClass behind it: nodeclass-imds-hop-limit);
//   2. a pod's IRSA role can assume roles in another account that trust the pod's whole account (`:root`)
//      (workload-cross-account-assume): one trust without a condition (High), one with a condition Sōkanzu cannot
//      evaluate (Medium);
//   near miss a: a pod on a node with hop limit 1 (no IMDS path);
//   near miss b: a `:root` trust narrowed by aws:PrincipalArn to roles the pod's role does not match (no edge).
//
// The trust policies themselves come from iam:ListRoles (roles.json), as in the real sync; the EC2NodeClass from
// the Kubernetes API (nodeclasses.json). Loaded by `just demo` (demo/run_demo.py) and by tests/test_demo.py.
CREATE (:SokanzuDemo {note: 'synthetic data; run_demo.py wipes only a database holding this node or nothing'}),
       (workload:AWSAccount {id: '111111111111', name: 'demo-workload', inscope: true}),
       (shared:AWSAccount {id: '222222222222', name: 'demo-shared', inscope: true}),
       (cluster:KubernetesCluster {id: 'arn:aws:eks:us-east-1:111111111111:cluster/demo-production',
                                   name: 'arn:aws:eks:us-east-1:111111111111:cluster/demo-production'}),

       // Two nodes: one with hop limit 3 (pods reach IMDS), one with hop limit 1.
       (node1:KubernetesNode {id: 'node-1', name: 'ip-10-0-1-10.ec2.internal'}),
       (node2:KubernetesNode {id: 'node-2', name: 'ip-10-0-2-20.ec2.internal'}),
       (i1:EC2Instance {id: 'i-0000000000demo001', instanceid: 'i-0000000000demo001', metadatahttpendpoint: 'enabled',
                        metadatahttpputresponsehoplimit: 3, metadatahttptokens: 'required'}),
       (i2:EC2Instance {id: 'i-0000000000demo002', instanceid: 'i-0000000000demo002', metadatahttpendpoint: 'enabled',
                        metadatahttpputresponsehoplimit: 1, metadatahttptokens: 'required'}),
       (nodeRole:AWSPrincipal:AWSRole {id: 'arn:aws:iam::111111111111:role/demo-node-role',
                                       arn: 'arn:aws:iam::111111111111:role/demo-node-role', name: 'demo-node-role'}),
       (ec2:AWSPrincipal:AWSServicePrincipal {id: 'ec2.amazonaws.com', arn: 'ec2.amazonaws.com'}),
       (nodePolicy:AWSPolicy {id: 'arn:aws:iam::111111111111:policy/demo-node-ssm', name: 'demo-node-ssm'}),
       (nodeGrant:AWSPolicyStatement {id: 'arn:aws:iam::111111111111:policy/demo-node-ssm/statement/1',
                                      effect: 'Allow', action: ['ssm:GetParameter'], resource: ['*']}),

       // Pods: two of the storefront-api product on node 1, one of reports on node 2.
       (pod1:KubernetesPod {id: 'pod-storefront-1', name: 'storefront-api-6c9f7d-abcde', namespace: 'storefront-api'}),
       (pod2:KubernetesPod {id: 'pod-storefront-2', name: 'storefront-api-6c9f7d-fghij', namespace: 'storefront-api'}),
       (pod3:KubernetesPod {id: 'pod-reports-1', name: 'reports-5b8d4c-klmno', namespace: 'reports'}),

       // IRSA: the storefront-api ServiceAccount's role, trusted by the cluster's OIDC provider.
       (sa:KubernetesServiceAccount {id: 'sa-storefront-api', name: 'storefront-api', namespace: 'storefront-api'}),
       (oidc:AWSPrincipal:AWSFederatedPrincipal {
         id: 'arn:aws:iam::111111111111:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/DEMO0000000000000000',
         arn: 'arn:aws:iam::111111111111:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/DEMO0000000000000000'}),
       (irsa:AWSPrincipal:AWSRole {id: 'arn:aws:iam::111111111111:role/storefront-api',
                                   arn: 'arn:aws:iam::111111111111:role/storefront-api', name: 'storefront-api'}),
       (irsaPolicy:AWSPolicy {id: 'arn:aws:iam::111111111111:policy/storefront-assume', name: 'storefront-assume'}),
       (irsaGrant:AWSPolicyStatement {id: 'arn:aws:iam::111111111111:policy/storefront-assume/statement/1',
                                      effect: 'Allow', action: ['sts:AssumeRole'], resource: ['*']}),

       // Roles in the other account; their trusts are in roles.json.
       (deployAdmin:AWSPrincipal:AWSRole {id: 'arn:aws:iam::222222222222:role/demo-deploy-admin',
                                          arn: 'arn:aws:iam::222222222222:role/demo-deploy-admin',
                                          name: 'demo-deploy-admin'}),
       (auditReader:AWSPrincipal:AWSRole {id: 'arn:aws:iam::222222222222:role/demo-audit-reader',
                                          arn: 'arn:aws:iam::222222222222:role/demo-audit-reader',
                                          name: 'demo-audit-reader'}),
       (ciOnly:AWSPrincipal:AWSRole {id: 'arn:aws:iam::222222222222:role/demo-ci-only',
                                     arn: 'arn:aws:iam::222222222222:role/demo-ci-only', name: 'demo-ci-only'}),

       (workload)-[:RESOURCE]->(i1),
       (workload)-[:RESOURCE]->(i2),
       (workload)-[:RESOURCE]->(nodeRole),
       (workload)-[:RESOURCE]->(irsa),
       (shared)-[:RESOURCE]->(deployAdmin),
       (shared)-[:RESOURCE]->(auditReader),
       (shared)-[:RESOURCE]->(ciOnly),
       (cluster)-[:RESOURCE]->(node1),
       (cluster)-[:RESOURCE]->(node2),
       (cluster)-[:RESOURCE]->(pod1),
       (cluster)-[:RESOURCE]->(pod2),
       (cluster)-[:RESOURCE]->(pod3),
       (cluster)-[:RESOURCE]->(sa),
       (node1)-[:IS_INSTANCE]->(i1),
       (node2)-[:IS_INSTANCE]->(i2),
       (i1)-[:STS_ASSUMEROLE_ALLOW]->(nodeRole),
       (i2)-[:STS_ASSUMEROLE_ALLOW]->(nodeRole),
       (nodeRole)-[:TRUSTS_AWS_PRINCIPAL]->(ec2),
       (nodeRole)-[:POLICY]->(nodePolicy),
       (nodePolicy)-[:STATEMENT]->(nodeGrant),
       (pod1)-[:RUNS_ON]->(node1),
       (pod2)-[:RUNS_ON]->(node1),
       (pod3)-[:RUNS_ON]->(node2),
       (pod1)-[:USES_SERVICE_ACCOUNT]->(sa),
       (pod2)-[:USES_SERVICE_ACCOUNT]->(sa),
       (sa)-[:ASSUMES_ROLE]->(irsa),
       (irsa)-[:TRUSTS_AWS_PRINCIPAL]->(oidc),
       (irsa)-[:POLICY]->(irsaPolicy),
       (irsaPolicy)-[:STATEMENT]->(irsaGrant)
