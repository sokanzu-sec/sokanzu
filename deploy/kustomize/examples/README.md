# Example overlays

Every value here is fake: accounts `111111111111` (the hub, where Sōkanzu runs) and `222222222222` (a workload
account), bucket and cluster names with `example` in them. Copy a directory into your own deployment repository and
replace the values; do not deploy it as it is. docs/integration.md explains each value.

| Directory | Applied to | What it holds |
|---|---|---|
| `aws-eks/` | the cluster that runs Sōkanzu | the base plus its config, targets, ServiceAccounts with IRSA roles, secrets through External Secrets Operator, in-cluster egress, and the IAM policy documents its two roles need (`iam/`, applied with your IaC) |
| `mapped-cluster/` | every EKS cluster the map reads | the read-only ClusterRole and binding for the read role's EKS access entry |
