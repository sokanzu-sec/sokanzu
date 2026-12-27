# 0014. Observations from other tools: source plugins, exact typed keys and an event store

Status: Accepted, not built (2026-12-27). Rests on 0009.

## Context

The map says how things connect. Other tools say which link is weak (a scanner), which link someone proved (a
tester) and which link someone is using now (a runtime sensor). The roadmap item "Findings on the graph" asked for
the first of these. 0013 makes all three necessary: its `AP_EXECUTES` edge carries a weakness as a `requires`
precondition, and an observation changes the edge's `support`, not its existence.

A design investigation on 2026-12-25 read the output formats of 16 tools in each tool's own source, read DefectDojo
at tag 3.6.201, and ran one join experiment on Cartography's real node shapes. The tool records in that experiment
were synthetic, written from the field lists. No real tool was run and no real estate was joined.

- **A join is safe only on a globally unique key** (measured): of 8 synthetic records, 5 joined exactly, by host
  name, image digest, ARN, pod UID, and namespace and name with a known cluster. The other 3 could not be joined
  safely. A Falco record with namespace and pod name but no cluster matched 2 pods. A Falco record that came through
  DefectDojo carried only a container name and matched 2. A Prowler record imported as DefectDojo's "Prowler Scan"
  carried no resource id at all.
- **DefectDojo Community keeps only URL locations** (read in its importer). Its parsers build image and
  cloud-resource locations, and the Community importer drops them. So DefectDojo alone is enough for host and URL
  joins (ZAP, nuclei, httpx, ffuf) and for ARN joins from one of its two Prowler parsers ("AWS Prowler V3" keeps the
  ARN in `component_name`). It is not enough for Falco, for GuardDuty's pod detail or for image-digest joins.
- **DefectDojo holds what the tools lack: triage state** (read): active, verified, false positive, risk accepted,
  mitigated. A weakness a person marked false positive must not open a path (reasoned).
- **GuardDuty is mostly in the graph already** (read): Cartography writes `AWSGuardDutyFinding` nodes with `AFFECTS`
  edges to instances, buckets, roles, users, access keys and clusters each night. It drops the EKS workload detail
  and skips archived findings. GuardDuty keeps a finding for 90 days and updates it in place, so a reader must
  upsert by finding id (read in the AWS documentation). Which identifiers a real EKS runtime finding fills was not
  verified: the schema was read, not a sample.
- **Falco joins exactly only when its rules print two fields** (read in the Falco 0.45 documentation): an alert
  holds only the fields its rule prints. `k8s.pod.uid` and `container.image.digest` are available; a cluster name is
  not. Through DefectDojo an alert loses the pod, the namespace and the time as fields, and repeats are folded.
- **A stale event can attach to the wrong pod** (measured): after a pod was replaced by one with the same name, an
  event keyed by cluster, namespace and name attached to the new pod. With a guard that refuses an event older than
  its entity, it was refused.
- **Tool output carries secrets** (read): DefectDojo's gitleaks parser writes the secret itself into the finding's
  description when the report was not redacted.

## Options

When new persistent state arrives:

| Option | For | Against |
|---|---|---|
| A. Never: every night pulls everything fresh | No new store of weak points | No runtime events; nothing faster than a day |
| B. Nightly pull now; an observation store when Falco is added | DefectDojo and GuardDuty already keep their findings, so the costly part waits for its user. This was the investigation's recommendation | Falco cannot be tested until the store exists |
| **C. The observation store now** | The Falco integration can be built and tested against it from the start | A new store that lists where the holes are, before its first real user |

Where findings come from:

| Option | For | Against |
|---|---|---|
| DefectDojo for everything | One seam; many organisations already run it | Community drops image and cloud locations; its Falco and GuardDuty parsers keep too little |
| Native tool output for everything | Full identifiers | The triage state lives in DefectDojo |
| **DefectDojo for state and for the joins it can carry; native output where it cannot** | Both | An adapter per DefectDojo test type; two sources for some tools |

## Decision

**1. Source plugins.** A plugin reads one tool and emits observation records. It never sees the graph, a credential
of the map or another plugin. The first three are **DefectDojo**, **AWS GuardDuty** and **Falco**.

**2. Exact typed keys only.** A plugin never names a graph node. It emits typed references (an ARN, an account id, a
cluster, a Kubernetes object with its UID, an image digest, a host name), and a resolver owned by Sōkanzu maps a
reference to a node. Only an exact match attaches an observation to the graph. A heuristic match is listed as a
hint. An ambiguous match attaches nowhere and is counted.

**3. An observation (event) store, now.** It is not deferred, so that the Falco integration can be tested. The graph
itself stays rebuilt from nothing each night (0003, 0017): observations live outside it and are projected onto each
night's graph.

**4. Import conventions.** A deployment is asked for a short, documented list of conventions about how its tools are
run and imported. Sōkanzu reports the share of findings that does not join.

**5. An account of every input**, borrowed from the comparison with the Visa Vulnerability Agentic Harness:

- *A ledger.* Every incoming finding ends in exactly one named bucket, for example attached, hint, ambiguous, not
  attachable (with the reason) or stale. A count that does not balance is an error. Nothing is lost silently.
- *A health signal* that separates "clean" from "did not look". A source that did not run, ran in part or returned
  far less than last time is reported as such, on the run and on the findings computed without it. An absent signal
  means unknown, not healthy.
- *A run manifest.* One audit record per run: Sōkanzu version, a hash of the query library, the Cartography version,
  the model id, the ledger's counts, the guard's result and why the run ended.

**6. No GitHub module credential for the sync yet.** Cartography's `github` module would add repository nodes and
make code findings joinable. It would also put a source-control token next to the cross-account read roles.

### The working design

From the investigation. Reasoned unless marked; details may change when it is built.

*The record.* Source, instance, the tool's own stable id, kind (`weakness`, `proof`, `event` or `fact`), a class
from a closed vocabulary, severity, the tool's own state, first and last seen, a ladder of references with the most
specific first, and a link back to the tool. The first classes are `code-exec`, `ssrf`, `auth-bypass`,
`secret-exposed`, `vuln:<CVE>`, `misconfig:<check-id>` and `runtime:<technique>`. No title, description, payload,
command line, request or response: tool text never enters the graph.

*The contract.* `describe()` names the plugin, its kinds and its reference types. `pull(cursor)` returns
observations, the next cursor and a coverage statement (scope, complete or not, count). A plugin holds only its own
tool's credential.

*The resolver.* The reference types are `aws_arn`, `aws_account`, `k8s_cluster`, `k8s_object`, `k8s_container`,
`image_digest`, `host`, `url`, `ip` and `repo_path`. `ip` and the path part of `url` are heuristic by nature. An
event attaches only if it is not older than the entity (the time guard, measured). An event whose pod is gone falls
to its workload reference, and attaches there only while the workload runs the same image digest. Events expire.

*The store.* Append-only objects in the bucket: one record per observation, plus a cursor and a coverage record per
source.

| Cost of the store | Mitigation |
|---|---|
| It lists where the holes are. Together with the map it is worth more to an attacker than either alone | The same bucket controls as the dumps (0003). Records hold keys, a class, times and a link, no text |
| It is the first input that something other than the sync writes. A forged observation could invent support for a path; a forged "resolved" could hide one | One writer identity per plugin; versioned, append-only objects; "resolved" is accepted only from the plugin that wrote the original |
| Tool output can carry secrets | No free-text field. A test feeds each plugin a record with a marker secret and asserts the marker is not in its output |
| A listener for a stream is a new way in | Pull from a queue or a bucket the tool writes to. No inbound port on Sōkanzu |
| State can rot | Expiry on every event. Every run resolves everything again; nothing is trusted from the last run |

*The per-source guard.* The idea of 0005, per source: a run that is missing, partial or far below its last count
keeps the previous observations, marked stale, and removes nothing. A weakness closes on a positive signal only: the
source says mitigated, or a complete run over the same scope no longer reports it.

*The first three plugins.*

| Plugin | Reads | Emits | Notes |
|---|---|---|---|
| DefectDojo | API v2 findings by product and test type, changed since the cursor; one small adapter per test type that knows which field holds the identifier | `weakness`, `proof`; state from the triage flags | An unknown test type yields observations with no reference: counted, not attached |
| GuardDuty | first the nodes Cartography already writes each night; then the event stream, for speed and for the workload detail Cartography drops | `event` | The read role needs GuardDuty read actions; whether `SecurityAudit` grants them was not checked |
| Falco | native JSON alerts from a queue or a bucket | `event` | Needs `k8s.pod.uid` and `container.image.digest` printed on every alert, or a cluster binding per Falco instance |

*The first list of import conventions.* "AWS Prowler V3", not "Prowler Scan", as the DefectDojo scan type for
Prowler; one DefectDojo test per cluster for Trivy Operator; the repository URL on the engagement for code scanners;
redacted gitleaks reports; Falco printing `k8s.pod.uid` and `container.image.digest` on every alert.

*Environment agnostic.* A plugin knows nothing about environments and never reads one from a name. An instance
binding in configuration says what one configured source covers ("this Falco stream is this cluster"). The
environment of an observation is the environment of the entity its reference resolves to (0009).

## Consequences

- The observation store is new persistent state and a new thing to protect. The graph stays stateless.
- Code findings (SonarQube, Opengrep, gitleaks) do not join today: the graph has no repository node and the reports
  have no deployment. Without the GitHub module they join only where an image carries its source repository and
  revision. How many images do was not measured.
- Each convention a deployment does not follow shows up as a larger share that does not join. The number is reported
  and nothing is guessed.
- A heuristic join never gates a path. A wrong join would produce a wrong High that the verifier cannot catch,
  because the verifier checks the graph (0004's lesson).
- Not decided here: a projection more often than nightly, and a stream consumer that looks an event up against the
  published paths. The investigation designed both and measured neither.
- Not verified: join rates on a real estate; any real tool's output; GuardDuty's runtime identifiers; the time one
  projection takes.

## Sources

- The attack-vector data model investigation, written 2026-12-25 and not kept in this repository. It read DefectDojo
  at tag `3.6.201` (https://github.com/DefectDojo/django-DefectDojo), the GuardDuty API reference and user guide
  (https://docs.aws.amazon.com/guardduty/), and the Falco 0.45 documentation
  (https://falco.org/docs/reference/rules/supported-fields/).
- The comparison with the Visa Vulnerability Agentic Harness
  (https://github.com/visa/visa-vulnerability-agentic-harness, tag `v1.7.0`), for the ledger, the health signal and
  the run manifest. Read in its documentation, not run.
