# Integration: what a deployment supplies

This repository holds the engine, the image and the Kubernetes base. Everything that names your accounts, clusters,
buckets, people or endpoints lives in your own deployment repository: the overlay values, the infrastructure code
that creates roles and buckets, and the setup of DefectDojo, the LLM endpoint and Strix. This page is the contract
between the two. `deploy/kustomize/examples/` shows every piece with fake values (`111111111111` is the hub account
Sōkanzu runs in, `222222222222` a workload account).

```
 your deployment repository                         this repository
 ──────────────────────────────────────────         ─────────────────────────────────────
 IaC: read role per account ──────┐                 image ghcr.io/sokanzu-sec/sokanzu:<version>
      sync role + reader role ────┤                 deploy/kustomize/base
      dump bucket, access entries ┤  ─────────────▶ (CronJobs, reader, RBAC, NetworkPolicies)
 overlay: config, targets, SAs,   │
          secrets, extra egress ──┘
 DefectDojo: product, importer user, dedup setting
 LLM endpoint: one model, own key and budget
 Strix runner: fetch and insert the hints (optional)
```

## AWS

### Read role (one per mapped account)

A role, by default named `sokanzu-read` (`READ_ROLE_NAME`), that the sync assumes in every account it maps.

- **Permissions:** the AWS managed policy `SecurityAudit`, plus any extra read actions the Cartography modules you
  enable need (see Cartography's AWS documentation), plus an explicit **deny on data reads**:
  `deploy/kustomize/examples/aws-eks/iam/read-role-deny-data-policy.json`. The map needs metadata, never data.
- **Trust:** the hub account's root, narrowed to exactly the sync's role by `aws:PrincipalArn`, with an
  `sts:ExternalId` (`EXTERNAL_ID`) as a confused-deputy guard:
  `deploy/kustomize/examples/aws-eks/iam/read-role-trust-policy.json`.
- Use a role for this job alone. Re-using a scanner's role widens that role's trust; one role per job keeps every
  trust reviewable and removable.
- The read role must exist before an EKS access entry can name it (below).

### Sync role and reader role (in the hub account)

Two web-identity roles (IRSA on EKS) for the two ServiceAccounts the overlay annotates:

| ServiceAccount | Role may | Example |
|---|---|---|
| `sokanzu` (the nightly sync) | `sts:AssumeRole` on each account's read role; `s3:PutObject` on `dumps/*`, `paths/*`, `counts/*`; `s3:ListBucket` on prefix `counts/*` and `s3:GetObject` on `counts/*`; `s3:PutObject` on the Strix results bucket's `hypotheses/*` (only with the hand-off) | `iam/sync-role-policy.json` |
| `neo4j-reader` | `s3:ListBucket` on prefix `dumps/*`, `s3:GetObject` on `dumps/*`; nothing else | `iam/reader-role-policy.json` |

The reader, which people and the LLM query, never holds the map's cross-account rights. Adding an account means
adding its read role to the sync role's `AssumeRole` list. The sync role needs the new grants before an upgrade that
uses them is deployed (for example the Strix `hypotheses/*` grant before turning the hand-off on).

### Dump bucket

Private, encrypted, no public access, reachable by the two roles (and your administrators) only. An expiry rule
(for example 30 days) keeps old maps from piling up: the newest dump is the state, older ones are history. The
bucket holds a complete map of how to break in: treat it like a secrets store.

## Kubernetes read access (every mapped EKS cluster)

- An **EKS access entry** for the account's read role, type STANDARD, Kubernetes group `sokanzu-read`, and **no
  access policy**: AmazonEKSViewPolicy lacks the RBAC objects the map follows, AmazonEKSAdminViewPolicy reads Secrets.
- The **ClusterRole** and bindings in `deploy/kustomize/examples/mapped-cluster/`: exactly what Cartography lists,
  plus Karpenter EC2NodeClasses, read-only verbs, no Secrets (Cartography skips them on the 403), and `get` on the
  one ConfigMap `kube-system/aws-auth`.
- The cluster's API endpoint must be reachable from the sync pod over HTTPS.

## The overlay

### Configuration (ConfigMap `sokanzu-config`)

| Key | Used by | Meaning |
|---|---|---|
| `AWS_REGION` | sync, reader init | the region for STS, EKS and S3 calls (default `us-east-1`) |
| `AWS_REGIONS` | sync | the regions Cartography maps in every account (comma-separated). Cartography deletes data for regions not listed, and each region adds most of a run's time |
| `EXTERNAL_ID` | sync | the `sts:ExternalId` of every read role's trust |
| `READ_ROLE_NAME` | sync | the read role's name in every account (default `sokanzu-read`) |
| `DUMP_BUCKET` | sync, reader init | the dump bucket |
| `DEFECTDOJO_URL` | sync, reasoner | DefectDojo's base URL, for example its in-cluster Service |
| `LLM_URL`, `LLM_MODEL` | reasoner | an OpenAI-compatible endpoint (`<LLM_URL>/v1/chat/completions`) and the one model its key may call |
| `STRIX_PRODUCTS_FILE`, `STRIX_RESULTS_BUCKET` | sync | the Strix hand-off: both, or neither to turn it off |
| `STRIX_CLUSTER_SUFFIX` | sync | which clusters count as production for the hints (default `-production`) |
| `QUERIES_DIR` | sync, reasoner | replaces the packaged query library with your own directory (a ConfigMap, for example) |

### Targets (ConfigMap `sokanzu-targets`)

```
# accounts.txt: <account id>  # <note>
111111111111  # hub
222222222222  # workload

# clusters.txt: <cluster name>  <account id>  # <note>   (the account must be in accounts.txt)
example-production  222222222222

# strix-products.txt (optional): the first field of each line is a product; this can be Strix's own target list
storefront-api https://storefront-api.staging.example.com/graphql
```

The hub account is mapped only when it is listed. A listed account that Cartography did not map fails the run.

### ServiceAccounts, Secrets, egress

- ServiceAccounts `sokanzu` and `neo4j-reader`, annotated with their roles.
- Secret `sokanzu`, key `NEO4J_READER_PASSWORD` (8+ characters; required by the reader and the reasoner). Secret
  `sokanzu-defectdojo`, key `DEFECTDOJO_API_TOKEN` (optional: without it the import, the pictures and the reasoner
  are skipped). Secret `sokanzu-reasoner`, key `LLM_API_KEY` (optional: without it the reasoner does nothing). Keep
  the optional two in separate objects if a secret operator manages them: one missing remote key fails a whole
  object, and the pods read these two as optional.
- The base NetworkPolicies allow DNS, HTTPS out (never `169.254.169.254`) and the reader on 7687 from its
  namespace. Add policies for DefectDojo and the LLM endpoint when they run in the cluster
  (`examples/aws-eks/networkpolicy-in-cluster.yaml`).

## DefectDojo

| What | Value |
|---|---|
| Product type / product | `Sokanzu` / `Sokanzu (attack paths)`, created beforehand (one product: a path crosses many apps and accounts) |
| Engagement / test | `Sokanzu daily` / `Sokanzu paths`, created by the first import (`auto_create_context`) |
| Importer user | **not staff**, an authorized user of product `Sokanzu (attack paths)` only; its API token is `DEFECTDOJO_API_TOKEN`. It reimports, adds finding files (an "add" permission of the product) and adds notes |
| Deduplication | the report type is `Sokanzu`, so DefectDojo names the test type `Sokanzu Scan (Generic Findings Import)`. Set it to deduplicate on `unique_id_from_tool`, for example `DD_DEDUPLICATION_ALGORITHM_PER_PARSER='{"Sokanzu Scan (Generic Findings Import)": "unique_id_from_tool"}'` (merged with your existing entries). Without it a path's finding would not survive text changes such as a new pod count |
| Files | PNG must be an allowed upload type (DefectDojo's default list includes `.png`) |
| Import settings (fixed) | Generic Findings Import reimport, `active=true`, `verified=false`, `close_old_findings=true`, `deduplication_on_engagement=true`, minimum severity Info |

Checked against DefectDojo 3.6: the API can add a finding file but not delete or replace one
([0007](decisions/0007-deterministic-path-pictures.md)).

## LLM endpoint (the reasoner)

Any OpenAI-compatible chat completions endpoint with tool calls, for example a LiteLLM proxy. Give the reasoner its
own key, limited to `LLM_MODEL`, with its own budget and no fallbacks to other models: that budget is the spend cap,
and nothing else can drain it. The model sees graph text only inside `<untrusted-data>` tags and gets read-only
Cypher as its one tool ([0006](decisions/0006-checked-steps-only.md)).

## Strix hand-off (optional)

The sync writes `hypotheses/<product>.md` to `STRIX_RESULTS_BUCKET` for every product in `STRIX_PRODUCTS_FILE`,
overwriting every file on every successful run; an empty file means no hint
([0010](decisions/0010-strix-hints-without-identifiers.md)). The runner side is yours:

1. Give the runner's identity `s3:ListBucket` on prefix `hypotheses/*` and `s3:GetObject` on `hypotheses/*` of that
   bucket, nothing more.
2. Before a run, fetch the files; no files or a failed fetch is not an error.
3. Insert a product's file into its instruction at a placeholder line, from the file and never through `sed` or
   the shell, and only when it is non-empty and small (4 KiB is plenty for the fixed text):

```bash
hints="$work/hypotheses/$product.md"
if [[ ! -s "$hints" || $(wc -c <"$hints") -gt 4096 ]]; then hints=""; fi
awk -v file="$hints" '$0 == "{{HYPOTHESES}}" {
  if (file != "") { while ((getline line < file) > 0) print line }
  next
} { print }' "$template" > "$dir/instruction.md"
```

The text ends with a blank line, so it can sit right above the next heading of the instruction.

## First deployment, in order

EKS rejects an access entry for a role that does not exist, and the sync fails until it can assume every read role:

1. The read role in every mapped account.
2. In the hub: the sync role, the reader role and the dump bucket.
3. In every mapped cluster: the access entry and `examples/mapped-cluster`.
4. The Secrets.
5. The overlay (Argo CD, Flux or `kubectl apply -k`).
6. Run the sync once (docs/runbooks/operating-the-nightly-job.md). Until the first dump exists, `neo4j-reader-0`
   stays not Ready; the sync restarts it on the new dump.

To add an account or a cluster later: steps 1 or 3 for it, its read role in the sync role's policy, then its line in
`accounts.txt` or `clusters.txt`.

## Consuming a release

Pin the image by digest in your overlay. Releases are signed keyless with cosign by this repository's release
workflow and carry an SBOM and provenance attestation:

```bash
cosign verify ghcr.io/sokanzu-sec/sokanzu@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/sokanzu-sec/sokanzu/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker buildx imagetools inspect ghcr.io/sokanzu-sec/sokanzu:<version> --format '{{ json .SBOM }}'
```

A release changes only this repository's files; read its notes for any new grant your roles need first.
