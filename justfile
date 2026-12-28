# Local tasks. Needs uv, Docker (any engine, for the Neo4j, image and appsec recipes) and, for `lint`, kustomize,
# kubeconform, yamllint and shellcheck. Every Neo4j these recipes start listens on 127.0.0.1 only and keeps its data
# in tmpfs (no volume). Every container carries the label io.sokanzu.local=<demo|test|image|appsec>, by which the
# recipes remove it again (a scanner removes itself); add labels of your own with SOKANZU_DOCKER_LABELS.

set shell := ["bash", "-euo", "pipefail", "-c"]

neo4j_image := "neo4j:5.26.35-community@sha256:1d8d184679210c332c1ce719bc6b4d17dbed03ee80c419d0c10296fe6ecf3fd5"
labels := env("SOKANZU_DOCKER_LABELS", "")
demo_http_port := env("SOKANZU_DEMO_HTTP_PORT", "17474")
demo_bolt_port := env("SOKANZU_DEMO_BOLT_PORT", "17687")
test_bolt_port := env("SOKANZU_TEST_BOLT_PORT", "17689")
# Throwaway credentials of local, disposable databases; they protect nothing.
demo_password := "sokanzu-demo"
test_password := "sokanzu-test"

# The Kubernetes schemas `lint` checks the rendered manifests against. They are committed, so that lint downloads
# nothing: one file per kind the manifests hold, of one Kubernetes version, from one commit of
# yannh/kubernetes-json-schema. `just lint-schemas` fetches them again (scripts/lint/kubernetes-schemas/README.md).
k8s_schemas := "scripts/lint/kubernetes-schemas"
k8s_schemas_source := "https://raw.githubusercontent.com/yannh/kubernetes-json-schema/d1c4696e4196b30341bd6831f1eaead0585ce936/v1.36.8-standalone-strict"
k8s_kinds := "clusterrole-rbac-v1 clusterrolebinding-rbac-v1 configmap-v1 cronjob-batch-v1 namespace-v1 networkpolicy-networking-v1 role-rbac-v1 rolebinding-rbac-v1 service-v1 serviceaccount-v1 statefulset-apps-v1"

# The AppSec scanners (docs/runbooks/appsec-scans.md), each pinned by version and by the digest of its multi-arch
# index, which holds linux/amd64 and linux/arm64: none needs emulation. Opengrep ships no image; its binary and
# its rules are pinned in scripts/appsec/opengrep.Dockerfile.
opengrep_image := "sokanzu-appsec-opengrep:v2.2.0"
osv_scanner_image := "ghcr.io/google/osv-scanner:v2.8.1@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612"
trivy_image := "ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
zizmor_image := "ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516"
scorecard_image := "ghcr.io/ossf/scorecard:v5.7.0@sha256:70b14bcf41b0a1dda48742257a95bf284f81a6dca866e5c96e3f533bb102666f"
check_jsonschema := "check-jsonschema==0.40.0"
sarif_schema := "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/a560296ca8c921f3bdb8d4a8db57ab83dae968a7/sarif-2.1/schema/sarif-schema-2.1.0.json"
# How a scanner runs: no capabilities, no new privileges, as the calling user, with the repository read-only at
# its own path (so the reports name paths that exist here) and only out/ writable.
scan := 'docker run --rm --label io.sokanzu.local=appsec ' + labels + ' --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -v "$PWD:$PWD:ro" -v "$PWD/out:$PWD/out" -w "$PWD"'
report := "uv run --no-project --python 3.13 python scripts/appsec/report.py"
trivy := scan + ' -e TRIVY_CACHE_DIR="$PWD/out/appsec/cache/trivy" -e TRIVY_SKIP_VERSION_CHECK=true -e TRIVY_DISABLE_TELEMETRY=true ' + trivy_image + ' --quiet'

default:
    @just --list

# Install the locked environment (.venv).
setup:
    uv sync --locked

# Unit tests; the real-Neo4j tests are skipped (see test-all).
test:
    uv run --locked pytest

# Every test, including the queries and the demo map on a disposable Neo4j.
test-all: _test-neo4j-up
    #!/usr/bin/env bash
    set -euo pipefail
    trap 'just _remove test' EXIT
    NEO4J_TEST_URI=bolt://127.0.0.1:{{ test_bolt_port }} NEO4J_TEST_USER=neo4j NEO4J_TEST_PASSWORD={{ test_password }} \
      uv run --locked pytest

# Lint the code, the YAML, the shell scripts and the rendered manifests.
lint:
    uv run --locked ruff check
    uv run --locked ruff format --check
    yamllint --strict .
    shellcheck deploy/kustomize/base/*.sh
    for dir in base examples/aws-eks examples/mapped-cluster; do \
      kustomize build "deploy/kustomize/$dir" | kubeconform -strict -summary -skip ExternalSecret \
        -schema-location '{{ k8s_schemas }}/{{{{.ResourceKind}}{{{{.KindSuffix}}.json'; \
    done

# Fetch the Kubernetes schemas of `lint` again: after moving their pin (above), or for a manifest of a new kind.
lint-schemas:
    #!/usr/bin/env bash
    set -euo pipefail
    rm -f {{ k8s_schemas }}/*.json
    for kind in {{ k8s_kinds }}; do
      curl --fail --silent --show-error --location --retry 3 --output "{{ k8s_schemas }}/$kind.json" \
        "{{ k8s_schemas_source }}/$kind.json"
    done

# Build the image for both architectures (no push).
image version="0.0.0-dev":
    just _image linux/amd64 {{ version }}
    just _image linux/arm64 {{ version }}

_image platform version:
    docker buildx build --platform {{ platform }} --build-arg VERSION={{ version }} --label io.sokanzu.local=image {{ labels }} \
      -t "sokanzu:{{ version }}-{{ trim_start_match(platform, "linux/") }}" --load .

# Check that the image holds the dependency versions pyproject.toml pins.
image-check version="0.0.0-dev":
    docker run --rm --label io.sokanzu.local=image {{ labels }} --entrypoint /var/cartography/.local/share/uv/tools/cartography/bin/python \
      "sokanzu:{{ version }}-$(docker info --format '{{{{.Architecture}}' | sed 's/x86_64/amd64/;s/aarch64/arm64/')" \
      -c "$(cat scripts/check_image_deps.py)" "$(cat pyproject.toml)"

# Run every AppSec scanner, write out/sarif/<tool>.sarif, print the counts and apply the policy gates (trivy-neo4j
# is report-only: it is counted, and fails nothing).
appsec:
    #!/usr/bin/env bash
    set -uo pipefail
    mkdir -p out/sarif out/appsec
    # Which commit the reports describe, for appsec-upload; a scan of uncommitted changes describes none.
    commit=$(git rev-parse --verify HEAD 2>/dev/null) && [ -z "$(git status --porcelain)" ] || commit=uncommitted
    echo "$commit" > out/appsec/commit
    tools=(opengrep osv-scanner trivy-fs trivy-image trivy-neo4j zizmor)
    failed=()
    for tool in "${tools[@]}"; do
      rm -f "out/sarif/$tool.sarif"
      echo "appsec: $tool" >&2
      just "appsec-$tool" || failed+=("$tool")
    done
    {{ report }} gate "${tools[@]}" --report-only trivy-neo4j --failed ${failed[@]+"${failed[@]}"}

# Opengrep (SAST): the community Python and GitHub Actions rules on the tree, with no network.
appsec-opengrep: _appsec-out
    docker buildx build --quiet --load --label io.sokanzu.local=appsec {{ labels }} -t {{ opengrep_image }} - \
      < scripts/appsec/opengrep.Dockerfile >/dev/null
    {{ scan }} --network none --read-only --tmpfs /tmp {{ opengrep_image }} scan --quiet \
      --config /python --config /yaml/github-actions --no-git-ignore --exclude out --exclude dist --exclude build \
      --sarif-output=out/sarif/opengrep.sarif . >/dev/null

# osv-scanner (SCA): the locked Python dependencies in uv.lock against OSV.dev.
appsec-osv-scanner: _appsec-out
    {{ scan }} {{ osv_scanner_image }} scan source --lockfile uv.lock --verbosity error \
      --format sarif --output-file out/sarif/osv-scanner.sarif || [ $? -eq 1 ]

# Trivy on the tree: vulnerable dependencies and misconfigured Dockerfiles and Kubernetes manifests.
appsec-trivy-fs: _appsec-out
    #!/usr/bin/env bash
    set -euo pipefail
    scan=(fs --scanners vuln,misconfig --skip-check-update --skip-dirs .venv --skip-dirs out --skip-dirs demo/out
      --ignorefile .trivyignore.yaml)
    {{ trivy }} "${scan[@]}" --format sarif --output out/sarif/trivy-fs.sarif .
    # Again, from the cache and the same database, as JSON: the report the gates read (scripts/appsec/report.py).
    {{ trivy }} "${scan[@]}" --skip-db-update --format json --output out/appsec/trivy-fs.json .

# Trivy on the image `just image` builds for this Docker's architecture: vulnerable packages and stored secrets.
appsec-trivy-image version="0.0.0-dev": _appsec-out
    #!/usr/bin/env bash
    set -euo pipefail
    arch=$(docker info --format '{{{{.Architecture}}' | sed 's/x86_64/amd64/;s/aarch64/arm64/')
    just _image "linux/$arch" {{ version }}
    # Saved to a file, so that the scanner needs no Docker socket.
    docker save --output out/appsec/sokanzu-image.tar "sokanzu:{{ version }}-$arch"
    scan=(image --scanners vuln,secret --ignorefile .trivyignore.yaml --input out/appsec/sokanzu-image.tar)
    {{ trivy }} "${scan[@]}" --format sarif --output out/sarif/trivy-image.sarif
    {{ trivy }} "${scan[@]}" --skip-db-update --format json --output out/appsec/trivy-image.json

# Trivy on the Neo4j image the deployment and the tests run, pulled by the scanner: vulnerable packages. Report only.
appsec-trivy-neo4j: _appsec-out
    #!/usr/bin/env bash
    set -euo pipefail
    arch=$(docker info --format '{{{{.Architecture}}' | sed 's/x86_64/amd64/;s/aarch64/arm64/')
    # No ignore file and no JSON for the gates: the image is Neo4j's, and nothing this scan finds fails the run.
    {{ trivy }} image --scanners vuln --image-src remote --platform "linux/$arch" \
      --format sarif --output out/sarif/trivy-neo4j.sarif {{ neo4j_image }}

# zizmor on .github: the workflows and the Dependabot configuration. Its online audits run only when GH_TOKEN is set.
appsec-zizmor: _appsec-out
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "${GH_TOKEN:-}" ]; then online=(-e GH_TOKEN); else online=(-e ZIZMOR_OFFLINE=true); fi
    {{ scan }} --read-only "${online[@]}" {{ zizmor_image }} --quiet --persona pedantic --no-exit-codes \
      --cache-dir out/appsec/cache/zizmor --format sarif .github > out/sarif/zizmor.sarif

# Check every out/sarif/*.sarif against the SARIF 2.1.0 schema.
appsec-validate:
    uvx {{ check_jsonschema }} --schemafile {{ sarif_schema }} out/sarif/*.sarif

# Upload out/sarif/*.sarif to GitHub code scanning for HEAD, which must be scanned, clean and pushed (needs gh).
appsec-upload:
    #!/usr/bin/env bash
    set -euo pipefail
    die() { echo "appsec-upload: $*" >&2; exit 1; }
    [ -z "$(git status --porcelain)" ] || die "the working tree has uncommitted changes; commit, push, then run 'just appsec'"
    sha=$(git rev-parse HEAD)
    [ "$(cat out/appsec/commit 2>/dev/null)" = "$sha" ] || die "out/sarif does not describe HEAD ($sha); run 'just appsec' on the clean tree"
    ref=$(git symbolic-ref --quiet HEAD) || die "HEAD is detached; check out the branch you pushed"
    [ "$(git ls-remote origin "$ref" | cut -f1)" = "$sha" ] || die "$sha is not the tip of $ref on origin; push it first"
    repo=$(git remote get-url origin | sed -E 's#^(https://github\.com/|git@github\.com:)##; s#\.git$##')
    for sarif in out/sarif/*.sarif; do
      tool=$(basename "$sarif" .sarif)
      id=$({{ report }} categorise "$sarif" "$tool" | gzip -c | base64 | tr -d '\n' \
        | gh api --method POST "repos/$repo/code-scanning/sarifs" -f commit_sha="$sha" -f ref="$ref" \
            -f checkout_uri="file://$PWD" -F sarif=@- --jq .id)
      for _ in $(seq 30); do
        status=$(gh api "repos/$repo/code-scanning/sarifs/$id" --jq .processing_status)
        [ "$status" = pending ] || break
        sleep 4
      done
      echo "$tool: $status (repos/$repo/code-scanning/sarifs/$id)"
      [ "$status" = complete ] || die "GitHub did not accept $sarif: $(gh api "repos/$repo/code-scanning/sarifs/$id" --jq '.errors // [] | join("; ")')"
    done

# Score the repository as it is on GitHub (not this checkout) with OpenSSF Scorecard; uses your gh login's token.
scorecard repo="github.com/sokanzu-sec/sokanzu":
    GITHUB_AUTH_TOKEN="$(gh auth token)" docker run --rm --label io.sokanzu.local=appsec {{ labels }} --cap-drop ALL \
      --security-opt no-new-privileges --read-only --tmpfs /tmp -e GITHUB_AUTH_TOKEN {{ scorecard_image }} --repo={{ repo }}

_appsec-out:
    @mkdir -p out/sarif out/appsec/cache/trivy out/appsec/cache/zizmor

# Load the synthetic map into a local Neo4j and run the engine on it; Neo4j Browser stays up for you.
demo: demo-down
    docker run -d --rm --name sokanzu-demo --label io.sokanzu.local=demo {{ labels }} \
      -p 127.0.0.1:{{ demo_http_port }}:7474 -p 127.0.0.1:{{ demo_bolt_port }}:7687 \
      --mount type=tmpfs,destination=/data --mount type=tmpfs,destination=/logs \
      -e NEO4J_AUTH=neo4j/{{ demo_password }} -e NEO4J_server_memory_heap_max__size=384m -e NEO4J_server_memory_pagecache_size=64m {{ neo4j_image }} >/dev/null
    @just _wait bolt://127.0.0.1:{{ demo_bolt_port }} {{ demo_password }}
    NEO4J_URI=bolt://127.0.0.1:{{ demo_bolt_port }} NEO4J_USER=neo4j NEO4J_PASSWORD={{ demo_password }} \
      uv run --locked python demo/run_demo.py
    @echo
    @echo "Neo4j Browser: http://127.0.0.1:{{ demo_http_port }} (bolt://127.0.0.1:{{ demo_bolt_port }}, user neo4j, password {{ demo_password }})"
    @echo "Try: MATCH path = (:KubernetesPod)-[*1..4]->(:AWSRole) RETURN path"
    @echo "Stop it with: just demo-down"

# Stop the demo's Neo4j (its data was in memory only).
demo-down:
    @just _remove demo

_test-neo4j-up:
    @just _remove test
    docker run -d --rm --name sokanzu-test-neo4j --label io.sokanzu.local=test {{ labels }} -p 127.0.0.1:{{ test_bolt_port }}:7687 \
      --mount type=tmpfs,destination=/data --mount type=tmpfs,destination=/logs \
      -e NEO4J_AUTH=neo4j/{{ test_password }} -e NEO4J_server_memory_heap_max__size=384m -e NEO4J_server_memory_pagecache_size=64m {{ neo4j_image }} >/dev/null
    @just _wait bolt://127.0.0.1:{{ test_bolt_port }} {{ test_password }}

# Remove this justfile's own containers of one kind, found by label, never by name alone.
_remove kind:
    @ids=$(docker ps -aq --filter label=io.sokanzu.local={{ kind }}); [ -z "$ids" ] || docker rm -f $ids >/dev/null

_wait uri password:
    @NEO4J_WAIT_URI={{ uri }} NEO4J_WAIT_PASSWORD={{ password }} uv run --locked python scripts/wait_for_neo4j.py
