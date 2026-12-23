# Local tasks. Needs uv, Docker (any engine, for the Neo4j recipes) and, for `lint`, kustomize, kubeconform,
# yamllint and shellcheck. Every container these recipes start listens on 127.0.0.1 only, keeps its data in tmpfs
# (no volume) and carries the label io.sokanzu.local=<demo|test|image>, by which the recipes remove it again; add
# labels of your own with SOKANZU_DOCKER_LABELS.

set shell := ["bash", "-euo", "pipefail", "-c"]

neo4j_image := "neo4j:5.26.35-community@sha256:1d8d184679210c332c1ce719bc6b4d17dbed03ee80c419d0c10296fe6ecf3fd5"
labels := env("SOKANZU_DOCKER_LABELS", "")
demo_http_port := env("SOKANZU_DEMO_HTTP_PORT", "17474")
demo_bolt_port := env("SOKANZU_DEMO_BOLT_PORT", "17687")
test_bolt_port := env("SOKANZU_TEST_BOLT_PORT", "17689")
# Throwaway credentials of local, disposable databases; they protect nothing.
demo_password := "sokanzu-demo"
test_password := "sokanzu-test"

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
      kustomize build "deploy/kustomize/$dir" | kubeconform -strict -summary -ignore-missing-schemas; \
    done

# Build the image for both architectures (no push).
image version="0.0.0-dev":
    for platform in linux/amd64 linux/arm64; do \
      docker buildx build --platform "$platform" --build-arg VERSION={{ version }} --label io.sokanzu.local=image {{ labels }} \
        -t "sokanzu:{{ version }}-${platform#linux/}" --load .; \
    done

# Check that the image holds the dependency versions pyproject.toml pins.
image-check version="0.0.0-dev":
    docker run --rm --label io.sokanzu.local=image {{ labels }} --entrypoint /var/cartography/.local/share/uv/tools/cartography/bin/python \
      "sokanzu:{{ version }}-$(docker info --format '{{{{.Architecture}}' | sed 's/x86_64/amd64/;s/aarch64/arm64/')" \
      -c "$(cat scripts/check_image_deps.py)" "$(cat pyproject.toml)"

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
