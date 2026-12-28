# The Sōkanzu image: the pinned Cartography image plus the sokanzu package, nothing else.
#
# Cartography is installed in the base image as a `uv tool`, with boto3, the kubernetes client and the neo4j driver
# that sokanzu uses. The package is pure Python and adds no dependency, so it is copied into that environment's
# site-packages: no network and no package index at build time. pyproject.toml pins the same dependency versions,
# so the tests run against the code the image runs; CI checks the two agree (`just image-check`).
#
# Multi-arch: the base is published for linux/amd64 and linux/arm64, and nothing here is architecture specific.

# Cartography 0.145.0, by digest (the multi-arch index). Override to use a mirror of the same digest.
ARG CARTOGRAPHY_IMAGE=ghcr.io/cartography-cncf/cartography:0.145.0@sha256:6b1e9e90a316542a15dce24ee2ade451b53f65a96941e78ceafc7de736313e63

FROM ${CARTOGRAPHY_IMAGE}

ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG CARTOGRAPHY_IMAGE

LABEL org.opencontainers.image.title="sokanzu" \
      org.opencontainers.image.description="Sōkanzu (相関図): attack paths across AWS and Kubernetes from a Cartography graph" \
      org.opencontainers.image.source="https://github.com/sokanzu-sec/sokanzu" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.base.name="${CARTOGRAPHY_IMAGE}"

ENV SOKANZU_PYTHON=/var/cartography/.local/share/uv/tools/cartography/bin/python \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --chown=10001:10001 src/sokanzu /var/cartography/.local/share/uv/tools/cartography/lib/python3.13/site-packages/sokanzu
COPY LICENSE NOTICE /usr/share/licenses/sokanzu/

USER 10001:10001

# Fails the build when the base image moves the environment, lacks a module sokanzu imports or lacks Cartography's
# permission mapping.
RUN "$SOKANZU_PYTHON" -c "import cartography.cli, sokanzu.sync, sokanzu.reasoner, sokanzu.fetch_dump; sokanzu.sync.permission_relationships_file()" \
 && "$SOKANZU_PYTHON" -m sokanzu version

ENTRYPOINT ["/var/cartography/.local/share/uv/tools/cartography/bin/python", "-m", "sokanzu"]
CMD ["version"]
