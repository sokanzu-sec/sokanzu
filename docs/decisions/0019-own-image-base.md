# 0019. The image is built on `python:3.13-slim`, with Cartography from the project's own lock

Status: Accepted (2026-12-28). Built, except point 6 and the later steps that point 5 names. Changes
[0002](0002-cartography-as-the-map.md): Cartography stays, pinned by version, but no longer runs in its own image.

## Context

Up to 0.1.0 the image was the Cartography 0.145.0 image plus `src/sokanzu`. Sōkanzu owned neither the operating
system layer nor the Python packages in it: both were whatever upstream built.

Measured on 2026-12-29 on linux/arm64 with the repository's own Trivy recipe (`just appsec-trivy-image`), both
images against the same advisory database, without `.trivyignore.yaml`:

| | Cartography image as the base | This decision |
|---|---:|---:|
| Findings | 491 | 233 |
| Critical | 3 | 0 |
| High | 111 | 53 |
| With a fix available | 258 | 0 |
| Secret findings | 0 | 5, all false (below) |
| Debian, Python, OpenSSL | 13.6, 3.13.14, 3.5.6 | 13.8, 3.13.18, 3.5.10 |
| Files the runtime user may change | 64,633 | 0 |
| Setuid or setgid files | 11 | 0 |
| Python distributions | 183 | the same 183, same versions |
| Compressed size | 168.9 MB | 168.3 MB |

The three Criticals were set aside in `.trivyignore.yaml` until 2027-01-31, waiting for an upstream image on a
newer Debian. Read in upstream's repository on 2026-12-27: its base digest last moved on 2026-07-25, and its image
installs Cartography without a lockfile, so the versions inside were those that resolved on its build day.
`pyproject.toml` pinned three of them by hand; the other 180 were in no file here.

## Decision

1. **Own the operating-system layer.** The base is `python:3.13-slim`, pinned by the digest of its multi-arch
   index. A fix in Debian or in Python arrives as a new digest, in a pull request.
2. **Two stages, from our lock.** A build stage installs Cartography and its dependencies with `uv sync --locked`
   from `uv.lock`, every wheel checked against its hash. The runtime stage gets the finished environment. The tests
   install from the same lock.
3. **Hardened runtime.** No pip, nor the copy of it in `ensurepip`, no setuid or setgid bit, code owned by root,
   process as uid 10001.
4. **The five false secret findings are set aside by rule and path.** Trivy skips the layers of a base image when
   it looks for secrets. With the packages in a layer of our own it reads them, and reports five lines of Oracle's
   SDK: an operation name in a URL and an example value in a docstring. `.trivyignore.yaml` names each rule with
   the files it is ignored in, never the rule alone.
5. **All 183 packages stay in this step.** The first lock equals the Cartography 0.145.0 image. Cartography, boto3,
   kubernetes and neo4j are held there by the exact pins in `dependencies`, the others by
   `[tool.uv] constraint-dependencies`, each package in one of the two places, so that the base is the only thing
   that changes in the release that carries the deadline. Dropping the constraints, a newer Cartography and leaving
   out provider SDKs that Sōkanzu never selects are later steps, each on its own.
6. **The Go step of [0017](0017-engine-neo4j-plus-in-memory-step.md) will be a binary copied into this image**,
   with a second build target kept ready for the day it runs as its own workload. Not built.
7. **Dependabot stays the update bot**, with one rule: no minor or major update of `python`, because
   `pyproject.toml` allows 3.13 only.

## Why not the others

Measured on 2026-12-27 while the design was chosen, on the same 183 packages; not repeated for this record.

| Alternative | Why not |
|---|---|
| Wait for upstream | Its base had not moved in five months, and its newest release had the same findings |
| One `apt-get upgrade` layer on the Cartography image | Clears the Criticals and changes nothing else: the old interpreter, unlocked packages, operating-system packages that are "newest on build day", 21 MB more |
| Distroless Python | No shell, but Debian's Python 3.13.5 and 61 more findings than slim; its working directory broke Cartography's AWS stage until overridden |
| Wolfi packages | No finding and no shell, but a rolling base: the packages are the newest of the build day, no bot proposes their updates, and Python already links OpenSSL 4 |
| Alpine | Two locked packages have no musl wheel, so the two architectures would differ, and a build backend would be fetched unpinned |
| Copy upstream's environment onto a new base | No network at build time, and no lock, no hashes, and upstream's versions |
| Build the package as a wheel | Would download the build backend, which `uv.lock` does not pin; the package is pure Python and is copied |

## Consequences

- The gate needs no vulnerability exception today. What is left are 233 findings Debian has not fixed.
- Two builds from nothing give the same image digest (measured, linux/arm64, with `SOURCE_DATE_EPOCH` and
  `rewrite-timestamp`).
- A shell and a package manager stay in the image. The pod's settings (non-root, read-only root, no capabilities)
  are what limits them.
- The build needs the package index. Before, it needed no network.
- The development environment holds Cartography too, about 1.1 GB, and `uv.lock` grows from 41 to 190 packages.
- While the constraints are in place Dependabot can move the development tools (pytest, ruff) and the pins of
  kubernetes and Cartography, as far as the constraints allow. It cannot move any other Python package in the image,
  also not for a security fix: such a bump is made by hand, in the constraint's line. neo4j moves by hand too,
  together with the `neo4j-rust-ext` line. boto3 cannot go up at all until aioboto3 allows a newer botocore.
- The working directory is `/` and `HOME` is `/tmp`. Cartography's permission-relationship sync is skipped as
  before, because it looks for its mapping file in the working directory; turning it on is a separate change.

## Not verified

- linux/amd64 was built and its imports checked under emulation. It was not scanned here; CI scans it.
- How Dependabot treats the new `Dockerfile` and the constraints: the `ARG` it must rewrite, the ignore rule, a
  digest that changes under an unchanged tag. Read in its source and documentation, not seen running.
- The release workflow on the new `Dockerfile` (SBOM, provenance, signature). It is unchanged and has not run.
- A run against real AWS and a real cluster.
