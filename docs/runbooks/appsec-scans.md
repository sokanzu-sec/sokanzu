# AppSec scans

Six scans look at this repository, and at the Neo4j image it runs, for the weaknesses a scanner can see. They are defined once, in the `justfile`,
and run the same way on a laptop and in GitHub Actions: `.github/workflows/appsec.yml` only calls `just appsec` and
hands the reports to GitHub code scanning. A seventh, OpenSSF Scorecard, scores the repository as it is on GitHub.

| Scan | Tool | Looks at | Finds | Network |
|---|---|---|---|---|
| `opengrep` | [Opengrep](https://github.com/opengrep/opengrep) v2.2.0, rules of [opengrep-rules](https://github.com/opengrep/opengrep-rules) `f1d2b56` | the Python sources and `.github/workflows` | insecure code patterns (SAST) and plain bugs: the `python` and `yaml/github-actions` rule sets | none |
| `osv-scanner` | [osv-scanner](https://github.com/google/osv-scanner) v2.8.1 | `uv.lock` | locked Python dependencies with a known vulnerability (SCA) | OSV.dev |
| `trivy-fs` | [Trivy](https://github.com/aquasecurity/trivy) 0.77.0 | the tree | vulnerable dependencies, and misconfigured Dockerfiles and Kubernetes manifests | its vulnerability database |
| `trivy-image` | Trivy 0.77.0 | the image `just image` builds | vulnerable OS and Python packages in the image, and secrets stored in it | its vulnerability database |
| `trivy-neo4j` | Trivy 0.77.0 | the Neo4j image pinned in the `justfile`, the one the deployment and the tests run | vulnerable OS and Java packages in it; report-only | its vulnerability databases, Docker Hub |
| `zizmor` | [zizmor](https://github.com/zizmorcore/zizmor) 1.33.1, pedantic | `.github`: the workflows and `dependabot.yml` | workflows that can be made to run someone else's code or leak a token, and loose habits | none, or GitHub with a token |
| `scorecard` | [OpenSSF Scorecard](https://github.com/ossf/scorecard) v5.7.0 | the repository on GitHub | how it is kept: branch rules, pinned dependencies, token permissions, signed releases | GitHub |

Secrets in the tree and in the history are the `gitleaks` job of `ci.yml`, as before; no scan here repeats it.

## Run them

Needs [uv](https://docs.astral.sh/uv/), [just](https://just.systems) and a Docker engine (colima, for one). No
cluster: nothing here deploys anything.

```bash
just appsec             # all six, then the table and the policy gates
just appsec-zizmor      # one of them: appsec-opengrep, appsec-osv-scanner, appsec-trivy-fs, appsec-trivy-image,
                        # appsec-trivy-neo4j
just appsec-validate    # every report against the SARIF 2.1.0 schema
```

Each scan writes `out/sarif/<scan>.sarif` (`out/` is not committed). `just appsec` then prints one line per scan,
the results counted the way code scanning files them (by security severity when the rule has one, else by level):

```
tool         results critical     high   medium      low    error  warning     note
opengrep           8        0        0        0        0        4        4        0
osv-scanner        0        0        0        0        0        0        0        0
trivy-fs           7        0        0        2        5        0        0        0
trivy-image      488        0      111      211      166        0        0        0
trivy-neo4j     1119        4      172      549      394        0        0        0
zizmor             0        0        0        0        0        0        0        0

appsec: passed the policy gates; the results above are reported, not enforced
```

To read one report without GitHub:

```bash
jq -r '.runs[].results[] | [.ruleId, (.locations[0].physicalLocation | "\(.artifactLocation.uri):\(.region.startLine)"), .message.text[:100]] | @tsv' out/sarif/opengrep.sarif
```

How the scanners run:

- Each runs in a container pinned by version and digest (`justfile`), without capabilities, as your user, with the
  repository mounted read-only at its own path and only `out/` writable. Opengrep also runs without a network.
- Opengrep publishes binaries, not an image: `scripts/appsec/opengrep.Dockerfile` builds one from the release
  binary (pinned by SHA-256) and the two rule sets (pinned by commit).
- Every image is published for linux/amd64 and linux/arm64, so nothing is emulated and no recipe passes
  `--platform linux/amd64`, on Apple Silicon or elsewhere.
- `trivy-image` builds and scans the image for your Docker's architecture: arm64 on Apple Silicon, amd64 in GitHub
  Actions. The package versions are the same; a finding in a package built for one architecture only can differ.
- `trivy-neo4j` scans the Neo4j image for the same architecture. Trivy pulls it from Docker Hub itself, by the
  digest in the `justfile`, so the scan needs no Docker socket and leaves no image behind.
- The tools and their rules are pinned. The vulnerability data is not, on purpose: the same commit can have a new
  finding tomorrow, which is why the workflow also runs weekly.
- zizmor runs offline unless `GH_TOKEN` is set. With a token it also asks GitHub whether a pinned action commit is
  known to be vulnerable or belongs to a fork: `GH_TOKEN=$(gh auth token) just appsec-zizmor`. The workflow gives
  it its read-only token.
- The containers carry the label `io.sokanzu.local=appsec`, and any labels in `SOKANZU_DOCKER_LABELS`.

## What fails the run

`just appsec` exits non-zero in three cases only, and the workflow fails with it:

| Exit | When | Why this one |
|---|---|---|
| 1 | Trivy reports a **Critical vulnerability that has a fix**, in the locked dependencies or in the image | it can be fixed today, by a version bump |
| 1 | Trivy finds a **secret in the image** | an image is published; a secret in it is out |
| 2 | a scanner did not run to the end | no report is not a clean report |

Everything else is reported and enforced by nobody yet: the Opengrep and zizmor findings, vulnerabilities below
Critical or without a fix, the misconfigurations. The gates are in `scripts/appsec/report.py` (`trivy_violations`)
and tested in `tests/test_appsec_report.py`. Tighten them there once the open results are triaged; a gate that is
red on the day it is added teaches people to ignore it.

`trivy-neo4j` is report-only, and fails the run in no case: not for a Critical with a fix, and not when the scan
itself did not run (its row then shows `-`, with a line under the table). The image is Neo4j's, not ours: a
vulnerability in it is fixed by a newer Neo4j, which is a decision about the database (the version Cartography
tests against), not something the change under review can do. The scan is there so that the decision is made
knowing what the pinned image holds. `just appsec` passes it to the gates as `--report-only`.

## In GitHub

`appsec.yml` runs on every pull request, on every push to `main`, and on Mondays at 03:17 UTC (08:47 IST).

- The `Scan` job runs `just appsec` with a token that can only read. Its summary page shows the table above.
- The `Upload` jobs, one per scan, are the only ones that may write, and only security events. They run when a gate
  failed too, so the finding that failed the run is in code scanning. A pull request from a fork gets a read-only
  token from GitHub and is scanned but not uploaded.
- Results are under **Security → Code scanning**. Each scan is its own analysis there, with the tool's name
  (`opengrep`, `osv-scanner`, `Trivy`, `zizmor`, `Scorecard`) and the category `opengrep`, `osv-scanner`,
  `trivy-fs`, `trivy-image`, `trivy-neo4j`, `zizmor` or `scorecard`: filter with `tool:Trivy`, and by branch.
- On a pull request, code scanning compares the branch with `main` and comments on the lines of a new result.
- A result of `trivy-image` has no file in the repository: it is filed under `out/appsec/sokanzu-image.tar`, and
  its message names the package and the fixed version. A result of `trivy-neo4j` is filed the same way, under
  the path of the package inside the Neo4j image.
- A scan that wrote no report has nothing to upload: its `Upload` job skips the upload step. Unless the scan is
  report-only, the `Scan` job has failed for it.

`scorecard.yml` runs on every push to `main` and on Mondays at 03:41 UTC (09:11 IST). It publishes the score to
api.scorecard.dev, which serves the badge in the README, and uploads the failed checks to code scanning. Scorecard
accepts published results only from a job that runs its own action and little else (no `run` step), so this one
scan is not behind `just appsec`. For the same score before a push:

```bash
just scorecard          # scores github.com/sokanzu-sec/sokanzu as it is on GitHub, not your checkout
```

It hands your `gh` login's token to the Scorecard container, which reads the repository's settings with it.

The repository allows GitHub's own actions and a short list of others (Settings → Actions → General).
`scorecard.yml` needs `ossf/scorecard-action@*` on that list; without it the run ends as a startup failure, before
any job. `appsec.yml` uses only allowed actions, which is why it installs `just` from its release, checked against
the file's SHA-256, and not with an action.

## A result: fix it, or set it aside in the repository

Fix it when it is real. When it is not, say so where the next reader will find it: in the repository, next to the
code, with the reason, through the tool's own mechanism. Do not dismiss an alert in the GitHub UI only: the next
scan of another branch brings it back, and the reason is in nobody's diff.

| Tool | Set aside with | Rule |
|---|---|---|
| Trivy | an entry in `.trivyignore.yaml`: `id`, `paths` or `purls`, `statement` | a vulnerability also gets `expired_at`, at most three months out; on that day it is reported, and decided, again |
| osv-scanner | `[[IgnoredVulns]]` in an `osv-scanner.toml` next to `uv.lock`: `id`, `reason`, `ignoreUntil` | same: a reason and a date |
| Opengrep | `# nosemgrep: <rule id>` on the line, the reason in the comment above | name the rule; never a bare `nosemgrep` |
| zizmor | `# zizmor: ignore[<audit>]` on the line, the reason in the comment above | name the audit |
| Scorecard | nothing | a low check is a fact about the repository: change the setting, or accept the score |

Before setting a vulnerability aside, look for the fix: a dependency in `uv.lock` is a bump in `pyproject.toml`
(the pins follow the Cartography image, see the `Dockerfile`); a package in the image is a newer Cartography base
image. `.trivyignore.yaml` holds what is set aside today and why, including three Critical `perl-base`
vulnerabilities of the base image, until 2027-01-31.

A result of `trivy-neo4j` is not set aside: the scan reads no ignore file, because it enforces nothing. It goes
when the Neo4j pin moves to a version without it (`neo4j_image` in the `justfile`, and the same reference in
`ci.yml` and `deploy/kustomize/base/kustomization.yaml`).

When a gate fails:

1. Read the line under the table: it names the vulnerability, the package and the fixed version, or the secret.
2. A secret in the image: remove it from what the `Dockerfile` copies, rotate it, and treat the published image as
   leaked.
3. A Critical with a fix: bump to the fixed version. If the fix is not ours to make (a package of the base image),
   add a dated entry to `.trivyignore.yaml` with the reason and what will remove it.

## Upload a local scan

The workflow uploads every scan it runs. To put a local scan of a pushed commit into code scanning, say to check
how a change of the rules looks there:

```bash
just appsec && just appsec-upload
```

`appsec-upload` refuses unless the tree is clean, `out/sarif` was produced from `HEAD`, and `HEAD` is the tip of
your branch on `origin`: a report must describe a commit GitHub has. It needs `gh` with write access. It uploads
with the workflow's categories, so it replaces the workflow's analysis of that branch. A local upload does not
carry the line fingerprints the workflow's upload computes; if the same result shows twice, re-run the workflow.

## Rehearse the workflow with act

[act](https://github.com/nektos/act) runs a workflow's jobs in local containers. It is optional: `just appsec` is
the scan, with or without it. It is useful for the YAML around the scan (the checkout, the tool installs, the
steps' conditions). On colima, with act 0.2.99:

```bash
DOCKER_HOST="unix://$HOME/.colima/default/docker.sock" act pull_request \
  -W .github/workflows/appsec.yml -j scan \
  -P ubuntu-24.04=catthehacker/ubuntu:act-24.04 \
  --container-daemon-socket unix:///var/run/docker.sock --bind
```

- `DOCKER_HOST` points act at colima; act does not read the Docker context.
- `--container-daemon-socket` is the socket as colima's VM sees it, and `--bind` mounts the checkout at its own
  path: the job's `docker run` goes to the same engine, which must find the path it is asked to mount. The reports
  land in your checkout's `out/`.
- The job runs up to and including the schema check (about a minute and a half once the images are pulled). act
  keeps the actions it clones in `~/.cache/act` and leaves the job's container and two `act-…` volumes behind.

What act cannot rehearse:

- the step that keeps the reports for the upload job: `actions/upload-artifact` needs GitHub's artifact service, and
  act's own (`--artifact-server-path`) was not reachable from a container in colima's VM. The job ends red there,
  after the scan;
- the `upload` job: there is no code scanning to upload to, and no token that may write security events;
- `scorecard.yml`: publishing needs GitHub's OIDC token, which act does not issue;
- zizmor's online audits, unless you pass a token (`-s GITHUB_TOKEN="$(gh auth token)"`);
- the runner itself: act's image is not GitHub's, and on Apple Silicon it is arm64, so the image scan is arm64.

## Move a pin

- A scanner image: the new version and its index digest in the `justfile`
  (`docker buildx imagetools inspect ghcr.io/aquasecurity/trivy:<version>`, the `Digest:` line).
- Opengrep or its rules: `scripts/appsec/opengrep.Dockerfile` says how.
- An action in a workflow: Dependabot offers it, by commit.

Then `just appsec` and `just appsec-validate`. A new version can report more: triage what it adds in the same pull
request.
