"""Per-product hints for Strix, from the map (docs/decisions/0010-strix-hints-without-identifiers.md).

For every Strix product (STRIX_PRODUCTS_FILE: the first field of each line is a product name, so Strix's own target
list can be the file), the sync looks at that product's pods in the mapped production clusters and writes
hypotheses/<product>.md, which sync.py uploads to the Strix results bucket. The Strix runner downloads them before
its run and adds the product's file to its instruction (docs/integration.md, "Strix hand-off").

The text is fixed and generic: which kind of path exists, never where. No ARN, account id, role, node, pod or
cluster name leaves the map, because Strix sends its instruction to its model provider. Every listed product gets a
file on every successful sync; an empty file means no hint, so a hint disappears once its path is gone. The sync
log tells a product without a path ("none") from one with no production pod in the map ("not in the map").

A product's pods are those in a namespace named like the product, or whose name starts with "<product>-", in a
cluster whose name ends with STRIX_CLUSTER_SUFFIX ("-production" unless set). The two checks are the conditions of
queries/pod-node-role-imds.cypher and queries/workload-cross-account-assume.cypher, narrowed to those pods.
"""

import pathlib

CLUSTER_SUFFIX = "-production"

HEADER = """## Hypotheses from Sōkanzu (attack-path layer)

These come from the production configuration of this service and are unverified. Test them only within the scope
and the rules above; they never widen them.
"""

HINTS = {
    "imds": (
        "- The service's pods can reach their node's instance metadata service, and through it the node's IAM role. "
        "Look in the schema for arguments that would make the server fetch something: a URL to fetch, a webhook, a "
        "file or PDF import, a redirect to follow. Report such an argument from the schema, unused: send no URL or "
        "host for the server to fetch. Never request 169.254.169.254, fd00:ec2::254 or any other metadata or "
        "credential endpoint."
    ),
    "cross-account": (
        "- The service's identity can assume a role in another AWS account. Look for ways to make the server act on "
        "your input: template or deserialisation injection, command injection. Report the vulnerable request and its "
        "response only, and send no URL or host for the server to fetch: report an argument it would fetch from the "
        "schema, unused. Never try to obtain or use a cloud credential."
    ),
}

PODS = """
MATCH (cluster:KubernetesCluster)-[:RESOURCE]->(pod:KubernetesPod)
WHERE cluster.name ENDS WITH $suffix
  AND (pod.namespace = $product OR pod.name STARTS WITH $product + '-')
RETURN pod.id AS id
"""

IMDS = """
MATCH (pod:KubernetesPod)-[:RUNS_ON]->(:KubernetesNode)-[:IS_INSTANCE]->(instance:EC2Instance)
      -[:STS_ASSUMEROLE_ALLOW]->(:AWSRole)
WHERE pod.id IN $pods
  AND instance.metadatahttpendpoint = 'enabled'
  AND (instance.metadatahttpputresponsehoplimit > 1 OR instance.metadatahttptokens = 'optional')
RETURN count(pod) > 0 AS present
"""

CROSS_ACCOUNT = """
MATCH (pod:KubernetesPod)-[:USES_SERVICE_ACCOUNT]->(:KubernetesServiceAccount)-[:ASSUMES_ROLE]->(source:AWSRole)
      -[:AP_CAN_ASSUME]->(target:AWSRole)
WHERE pod.id IN $pods AND split(source.arn, ':')[4] <> split(target.arn, ':')[4]
RETURN count(pod) > 0 AS present
"""


def read_products(path: str) -> list[str]:
    """The first field of every line; `#` starts a comment."""
    products = []
    for line in pathlib.Path(path).read_text().splitlines():
        fields = line.split("#", 1)[0].split()
        if fields:
            products.append(fields[0])
    return products


def render(kinds: set[str] | None) -> str:
    """The hint text for one product (pure, for tests); "" when there is no hint."""
    if not kinds:
        return ""
    # Ends with a blank line: a runner can put the text right above the next heading of its instruction.
    return HEADER + "\n" + "\n".join(HINTS[kind] for kind in sorted(kinds)) + "\n\n"


def product_kinds(session, product: str, cluster_suffix: str = CLUSTER_SUFFIX) -> set[str] | None:
    """The kinds of path the product's production pods have; None when the map holds no such pod."""
    pods = [record["id"] for record in session.run(PODS, product=product, suffix=cluster_suffix)]
    if not pods:
        return None
    kinds = set()
    if session.run(IMDS, pods=pods).single()["present"]:
        kinds.add("imds")
    if session.run(CROSS_ACCOUNT, pods=pods).single()["present"]:
        kinds.add("cross-account")
    return kinds


def write_hypotheses(
    session,
    products: list[str],
    directory: pathlib.Path,
    cluster_suffix: str = CLUSTER_SUFFIX,
) -> dict[str, set[str] | None]:
    """One <product>.md per product in directory, empty when there is no hint; returns product_kinds per product."""
    directory.mkdir(parents=True, exist_ok=True)
    found = {}
    for product in products:
        found[product] = product_kinds(session, product, cluster_suffix)
        (directory / f"{product}.md").write_text(render(found[product]))
    return found
