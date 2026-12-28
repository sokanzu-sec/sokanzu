# Kubernetes schemas for `just lint`

`just lint` and the `Lint` job of `ci.yml` render the manifests in `deploy/kustomize` and check them with
[kubeconform](https://github.com/yannh/kubeconform) against the JSON schemas in this directory. They are committed
so that lint downloads nothing: kubeconform otherwise fetches each schema from raw.githubusercontent.com on every
run, and one failed download fails the job.

- One file per kind the manifests hold, from
  [yannh/kubernetes-json-schema](https://github.com/yannh/kubernetes-json-schema) (Apache-2.0), generated there from
  the Kubernetes OpenAPI specification. Do not edit them.
- The Kubernetes version and the commit they come from are pinned in the `justfile` (`k8s_schemas_source`). The
  version is the oldest minor release Kubernetes still maintains, so that a manifest that passes is valid on every
  maintained release.
- A kind without a file here fails lint ("could not find schema"); it is not skipped. For a manifest of a new
  Kubernetes kind, add its file name to `k8s_kinds` in the `justfile`, run `just lint-schemas` and commit the file.
- `ExternalSecret` is a custom resource of the External Secrets Operator, with no schema here: lint skips it by
  name.

To move to another Kubernetes version, change `k8s_schemas_source` and run `just lint-schemas`.
