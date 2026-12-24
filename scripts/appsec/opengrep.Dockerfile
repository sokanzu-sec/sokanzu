# Opengrep and its rules for `just appsec`: Opengrep publishes release binaries, not an image, so this builds one.
#
# Everything is pinned by content: each binary by the SHA-256 of its release asset, the rules by a commit of
# opengrep/opengrep-rules. The binary is static, so the image is `scratch` plus the binary and the two rule sets
# the scan uses; there is no base image to patch. Build it with no context (`docker build - < this file`).
#
# To move to a new release: change the version in both URLs and both checksums (the `digest` of the assets in
# `gh api repos/opengrep/opengrep/releases/tags/<version>`), or the rules commit, and run `just appsec`.

FROM scratch AS opengrep-amd64
ADD --checksum=sha256:c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 --chmod=0555 \
    https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86 /opengrep

FROM scratch AS opengrep-arm64
ADD --checksum=sha256:135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca --chmod=0555 \
    https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_aarch64 /opengrep

FROM opengrep-${TARGETARCH} AS opengrep

FROM scratch AS rules
ADD https://github.com/opengrep/opengrep-rules.git#f1d2b562b414783763fd02a6ed2736eaed622efa /

FROM scratch

LABEL org.opencontainers.image.title="sokanzu-appsec-opengrep" \
      org.opencontainers.image.description="Opengrep v2.2.0 with the Python and GitHub Actions rules of opengrep-rules f1d2b56" \
      org.opencontainers.image.source="https://github.com/sokanzu-sec/sokanzu"

COPY --from=opengrep /opengrep /usr/local/bin/opengrep
# At the root, so that a rule keeps its usual id (python.lang.security.…), the one a `nosemgrep` comment names.
COPY --from=rules /python /python
COPY --from=rules /yaml/github-actions /yaml/github-actions
COPY --from=rules /LICENSE /usr/share/licenses/opengrep-rules/LICENSE

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/opengrep"]
