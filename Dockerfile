# The Sōkanzu image: a current python:3.13-slim, Cartography and its dependencies from the hash-locked uv.lock, and
# the sokanzu package. Nothing is fetched that a lock or a digest does not pin: the two base images by digest, every
# wheel by the hash in uv.lock. The tests install from the same lock, so they run against the code the image runs.
#
# Multi-arch: both bases are pinned by the digest of their multi-arch index (linux/amd64 and linux/arm64), and
# every compiled wheel in the lock exists for both.
#
# The bases are ARGs before the first FROM, where Dependabot's docker updater reads and rewrites them. Override one
# to use a mirror of the same digest.
ARG PYTHON_IMAGE=python:3.13.18-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f

# A stage of its own, because Dependabot reads FROM lines only (not COPY --from=<image>).
FROM ${UV_IMAGE} AS uv

# The Python environment, built with the interpreter of the runtime stage so the paths agree.
FROM ${PYTHON_IMAGE} AS python-build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/sokanzu UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1
WORKDIR /src
COPY pyproject.toml uv.lock ./
# --locked fails when uv.lock does not match pyproject.toml; every wheel is checked against its hash in the lock.
# uv's own lock file in the environment goes, so that two builds give the same bytes.
RUN uv sync --locked --no-dev --no-install-project \
 && rm -f /opt/sokanzu/.lock
# The package is pure Python: copied, not built, so no build backend is downloaded.
COPY src/sokanzu /opt/sokanzu/lib/python3.13/site-packages/sokanzu

# The image the manifests run.
FROM ${PYTHON_IMAGE} AS sokanzu

ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG PYTHON_IMAGE

LABEL org.opencontainers.image.title="sokanzu" \
      org.opencontainers.image.description="Sōkanzu (相関図): attack paths across AWS and Kubernetes from a Cartography graph" \
      org.opencontainers.image.source="https://github.com/sokanzu-sec/sokanzu" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.base.name="${PYTHON_IMAGE}"

# A HOME the process can write to: the uid has no passwd entry, and /tmp is what the manifests mount writable.
ENV PATH=/opt/sokanzu/bin:$PATH \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The runtime needs neither pip, nor the copy of it that ensurepip can install without a network, nor a setuid or
# setgid binary.
RUN rm -rf /usr/local/lib/python3.13/site-packages/pip /usr/local/lib/python3.13/site-packages/pip-*.dist-info \
      /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.13 \
      /usr/local/lib/python3.13/ensurepip \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} +

# Owned by root: the process (uid 10001) cannot change the code it runs.
COPY --from=python-build /opt/sokanzu /opt/sokanzu
COPY LICENSE NOTICE /usr/share/licenses/sokanzu/

USER 10001:10001

# Fails the build when a module sokanzu imports is missing.
RUN python -c "import cartography.cli, sokanzu.sync, sokanzu.reasoner, sokanzu.fetch_dump" \
 && python -m sokanzu version

ENTRYPOINT ["/opt/sokanzu/bin/python", "-m", "sokanzu"]
CMD ["version"]
