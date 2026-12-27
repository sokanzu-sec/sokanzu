"""Facts Cartography does not draw, added to the writer after each sync (docs/architecture.md, "Facts").

1. Who can assume which role. A role's trust names a principal directly, its whole account
(`arn:aws:iam::<account>:root`) or every principal (`*`), and the principal's own policy allows sts:AssumeRole on the
role. The trusts come from the trust policies sync.py lists (role_trusts), not from Cartography's TRUSTS_AWS_PRINCIPAL:
that has no `*` trust, and misses a trust naming a role of an account synced later. Its STS_ASSUMEROLE_ALLOW edge
ignores the conditions of the trust and the grant and takes a conditional Deny as a full one. This adds

    (principal)-[:AP_CAN_ASSUME {via: "direct-trust" | "account-root-trust" | "any-principal-trust",
                                 external_id: <bool>, statement: <id>,
                                 has_condition: <bool>, condition_keys: [<key>]}]->(role)

for every principal a trust and an Allow statement of its own let in. Action, NotAction, Resource and NotResource are
matched as IAM does. One rule holds for the conditions of the trust, the grant and any Deny in the principal's own
policy covering the role (of the Denies in the role's trust policy, see role_trusts for the few that are read):
aws:PrincipalArn under ArnLike, ArnEquals, StringLike or StringEquals is matched against the principal; any other key
is not evaluated, and the edge is kept with has_condition and the key in condition_keys. So a Deny removes the edge
only when no unevaluated key is left in it. An ExternalId that the trust or the grant requires is recorded as
external_id, not checked, since a committed ExternalId is no barrier. Of several ways in, the edge describes the one
with the fewest unevaluated keys and, among those, one that needs no ExternalId.

2. Karpenter EC2NodeClasses. Cartography holds the IMDS hop limit of each running instance, but Karpenter replaces
nodes all day, so the setting that decides it lives in the EC2NodeClass. This adds, per mapped cluster,

    (:KubernetesCluster)-[:RESOURCE]->(:KarpenterEC2NodeClass {name, hop_limit, http_tokens, http_endpoint, role})
    (:KarpenterEC2NodeClass)-[:AP_INSTANCE_ROLE]->(:AWSRole)    the role its nodes get

so a query sees the hop limit even while no node of that class runs.

3. The conditions other edges rest on. AP_CAN_ASSUME and Cartography's permission edges (CAN_READ, ...) carry
has_condition and condition_keys. These edges do not, or mean something else by them, so each gets
`unverified_keys`, the condition keys nobody evaluated (empty when there are none), which the queries and the reasoner
read first:

    (:AWSPolicy)-[:STATEMENT]->()           the keys of the statement's own Condition
    (:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->()  the keys of the trust, without aws:PrincipalArn where facts 1 matches it;
                                            none for a federated principal, whose condition picks the workload
    (service)-[]->(:AWSRole)                any edge that gives a role to a resource in SERVICES (STS_ASSUMEROLE_ALLOW,
                                            ASSUMES, HAS_TASK_ROLE, HAS_EXECUTION_ROLE, AP_INSTANCE_ROLE, ...): the
                                            keys of the role's trust of that resource's own service and of no other

An sts:ExternalId is never one of them, as in facts 1.
"""

import json
import re

FACT_SOURCE = "sokanzu-facts"

# Rows per write transaction. One transaction for every edge of a large map exceeds the writer's heap.
BATCH_SIZE = 10_000

STATEMENTS = """
MATCH (principal:AWSPrincipal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(s:AWSPolicyStatement)
WHERE principal.arn IS NOT NULL
RETURN principal.arn AS principal, s.id AS statement, s.effect AS effect, s.condition AS conditions,
       s.action AS actions, s.notaction AS not_actions, s.resource AS resources, s.notresource AS not_resources
"""

WRITE = f"""
UNWIND $edges AS edge
MATCH (principal:AWSPrincipal {{arn: edge.principal}})
MATCH (role:AWSRole {{arn: edge.role}})
MERGE (principal)-[e:AP_CAN_ASSUME {{source: '{FACT_SOURCE}'}}]->(role)
SET e.via = edge.via, e.external_id = edge.external_id, e.statement = edge.statement,
    e.has_condition = edge.has_condition, e.condition_keys = edge.condition_keys
"""

CONDITIONS = """
MATCH (:AWSPolicy)-[r:STATEMENT]->(s:AWSPolicyStatement)
WHERE s.condition IS NOT NULL
RETURN elementId(r) AS edge, type(r) AS type, false AS federated, s.condition AS conditions,
       [] AS source_labels, [] AS trusts
UNION ALL
MATCH (:AWSRole)-[r:TRUSTS_AWS_PRINCIPAL]->(principal)
RETURN elementId(r) AS edge, type(r) AS type, principal:AWSFederatedPrincipal AS federated, r.conditions AS conditions,
       [] AS source_labels, [] AS trusts
UNION ALL
MATCH (source)-[r]->(role:AWSRole)
WHERE any(label IN labels(source) WHERE label IN $services)
OPTIONAL MATCH (role)-[trust:TRUSTS_AWS_PRINCIPAL]->(service:AWSServicePrincipal)
RETURN elementId(r) AS edge, type(r) AS type, false AS federated, null AS conditions,
       labels(source) AS source_labels, collect({service: service.arn, conditions: trust.conditions}) AS trusts
"""

WRITE_KEYS = """
UNWIND $edges AS edge
MATCH ()-[r]->() WHERE elementId(r) = edge.edge
SET r.unverified_keys = edge.keys
"""

SERVICES = {
    "AWSBedrockAgent": "bedrock.amazonaws.com",
    "AWSCloudFormationStack": "cloudformation.amazonaws.com",
    "AWSEC2Instance": "ec2.amazonaws.com",
    "AWSECRPullThroughCacheRule": "pullthroughcache.ecr.amazonaws.com",
    "AWSECSTaskDefinition": "ecs-tasks.amazonaws.com",
    "AWSEventBridgeRule": "events.amazonaws.com",
    "AWSInstanceProfile": "ec2.amazonaws.com",
    "AWSLambda": "lambda.amazonaws.com",
    "AWSRedshiftCluster": "redshift.amazonaws.com",
    "AWSSageMakerModel": "sagemaker.amazonaws.com",
    "AWSSageMakerNotebookInstance": "sagemaker.amazonaws.com",
    "AWSSageMakerTrainingJob": "sagemaker.amazonaws.com",
    "AWSSageMakerUserProfile": "sagemaker.amazonaws.com",
    "KarpenterEC2NodeClass": "ec2.amazonaws.com",
}

ANY_PRINCIPAL = "*"
NOT_PRINCIPAL = "NotPrincipal"
PRINCIPAL_ARN = "aws:principalarn"
EXTERNAL_ID = "sts:ExternalId"
PRINCIPAL_ARN_OPERATORS = {"ArnLike", "ArnEquals", "StringLike", "StringEquals"}


def wildcard_matches(pattern: str, value: str) -> bool:
    """IAM matching: `*` is any run of characters, `?` one character; case-sensitive."""
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, value) is not None


def covers(patterns: list[str] | None, excluded: list[str] | None, value: str) -> bool:
    """Whether a statement's Action/NotAction or Resource/NotResource pair (one of them is null) covers the value."""
    if patterns is not None:
        return any(wildcard_matches(pattern, value) for pattern in patterns)
    return excluded is not None and not any(wildcard_matches(pattern, value) for pattern in excluded)


def unverified_keys(edge: dict) -> list[str]:
    """The condition keys nobody evaluated of one CONDITIONS row (pure, for tests).

    Any one Condition block of `conditions` is enough, so the least demanding one counts. An edge from a service takes
    the conditions of the role's trust of that service.
    """
    if edge["federated"]:
        return []
    conditions = edge["conditions"]
    services = {SERVICES.get(label) for label in edge["source_labels"]} - {None}
    for trust in edge["trusts"]:
        if trust["service"] in services:
            conditions = trust["conditions"]
    blocks = [
        {
            key
            for operator, context in block.items()
            for key in context
            if key.lower() != EXTERNAL_ID.lower()
            and not (
                edge["type"] == "TRUSTS_AWS_PRINCIPAL"
                and key.lower() == PRINCIPAL_ARN
                and operator in PRINCIPAL_ARN_OPERATORS
            )
        }
        for block in json.loads(conditions or "[{}]")
    ]
    return sorted(min(blocks, key=len, default=set()))


def write_in_batches(session, query: str, edges: list[dict]) -> None:
    """Run query with $edges set to one slice of BATCH_SIZE edges at a time, each slice in a transaction of its own.

    A failed slice raises, so the run fails before `synced` (sync.py); the slices already written are never dumped.
    """
    for start in range(0, len(edges), BATCH_SIZE):
        batch = edges[start : start + BATCH_SIZE]
        session.execute_write(lambda tx, batch=batch: tx.run(query, edges=batch).consume())


def add_condition_facts(session) -> int:
    """Write unverified_keys on the edges CONDITIONS lists; returns how many rest on an unevaluated key."""
    edges = [
        {"edge": record["edge"], "keys": unverified_keys(record.data())}
        for record in session.run(CONDITIONS, services=list(SERVICES))
    ]
    write_in_batches(session, WRITE_KEYS, edges)
    return sum(bool(edge["keys"]) for edge in edges)


def covers_assume(statement: dict) -> bool:
    actions, not_actions = (
        None if names is None else [name.lower() for name in names]
        for names in (statement["actions"], statement["not_actions"])
    )
    return covers(actions, not_actions, "sts:assumerole")


def covers_role(statement: dict, role: str) -> bool:
    return covers(statement["resources"], statement["not_resources"], role)


def as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def account_root(arn: str) -> str:
    return ":".join([*arn.split(":")[:5], "root"])


def trusted_principals(statement: dict) -> set[str]:
    """The AWS principals a trust policy statement names for sts:AssumeRole; an account ID becomes its root ARN."""
    actions = {
        field: as_list(statement[name]) if name in statement else None
        for field, name in (("actions", "Action"), ("not_actions", "NotAction"))
    }
    if not covers_assume(actions):
        return set()
    principal = statement.get("Principal", {})
    if isinstance(principal, dict):
        principal = principal.get("AWS", [])
    return {f"arn:aws:iam::{name}:root" if name.isdigit() else name for name in as_list(principal)}


def role_trusts(roles: list[dict]) -> list[dict]:
    """Who the trust policies of these iam:ListRoles roles let in: one row per role and named principal (pure).

    `conditions` is a JSON list of the Condition blocks of the statements naming the principal, null when one of them
    has none. An unconditional Deny naming the same principal, its account or `*` cancels the trust. An Allow with
    NotPrincipal trusts `*` under the unevaluated key NotPrincipal; a Deny with NotPrincipal is not evaluated.
    """
    trusts = []
    for role in roles:
        blocks: dict[str, list[dict | None]] = {}
        denied = set()
        for statement in as_list(role["AssumeRolePolicyDocument"]["Statement"]):
            condition = statement.get("Condition")
            if statement["Effect"] == "Allow":
                if NOT_PRINCIPAL in statement:
                    excluded = {NOT_PRINCIPAL: statement[NOT_PRINCIPAL]}
                    condition = {**(condition or {}), NOT_PRINCIPAL: excluded}
                    statement = {**statement, "Principal": ANY_PRINCIPAL}
                for trusted in trusted_principals(statement):
                    blocks.setdefault(trusted, []).append(condition)
            elif not condition:
                denied |= trusted_principals(statement)
        trusts += [
            {
                "role": role["Arn"],
                "trusted": trusted,
                "conditions": json.dumps(conditions) if all(conditions) else None,
            }
            for trusted, conditions in blocks.items()
            if denied.isdisjoint({trusted, account_root(trusted), ANY_PRINCIPAL})
        ]
    return trusts


def principal_arn_matches(operator: str, values, principal: str) -> bool:
    values = as_list(values)
    if operator == "StringEquals":
        return principal in values
    return any(wildcard_matches(value, principal) for value in values)


def requires_external_id(operator: str, values) -> bool:
    """Whether this operator on sts:ExternalId fails for a request that carries none."""
    if operator == "Null":
        return all(str(value).lower() == "false" for value in as_list(values))
    if operator.startswith("ForAllValues:") or operator.endswith("IfExists"):
        return False
    return "Not" not in operator or operator.startswith("ForAnyValue:")


def passing_blocks(conditions: str | None, principal: str) -> list[tuple[set[str], bool]]:
    """The Condition blocks that can hold for this principal: the keys left unevaluated, and if it needs an ExternalId.

    `conditions` is a JSON list of Condition blocks as Cartography stores them, null when there is none: one block
    for a policy statement, one per trusting statement for a trust. Any one block that holds is enough. A block whose
    aws:PrincipalArn does not match the principal cannot hold and is left out.
    """
    if conditions is None:
        return [(set(), False)]
    passing = []
    for block in json.loads(conditions):
        unevaluated = set()
        external_id = False
        failed = False
        for operator, context in block.items():
            for key, values in context.items():
                if key.lower() == PRINCIPAL_ARN and operator in PRINCIPAL_ARN_OPERATORS:
                    failed |= not principal_arn_matches(operator, values, principal)
                elif key.lower() == EXTERNAL_ID.lower():
                    unevaluated.add(EXTERNAL_ID)
                    external_id |= requires_external_id(operator, values)
                else:
                    unevaluated.add(key)
        if not failed:
            passing.append((unevaluated, external_id))
    return passing


def deny_keys(denies: list[dict], principal: str, role: str) -> set[str] | None:
    """The unevaluated keys of the Deny statements that may cover the role, or None when one surely does."""
    keys = set()
    for deny in denies:
        if not covers_role(deny, role):
            continue
        for unevaluated, _ in passing_blocks(deny["conditions"], principal):
            if not unevaluated:
                return None
            keys |= unevaluated
    return keys


def needs(edge: dict) -> tuple[int, bool]:
    """How much a way in still asks for: its unevaluated keys first, then an ExternalId."""
    return len(edge["condition_keys"]), edge["external_id"]


def assume_edges(statements: list[dict], trusts: list[dict]) -> list[dict]:
    """The AP_CAN_ASSUME edges these statements and trusts imply (pure, for tests)."""
    allows: dict[str, list[dict]] = {}
    denies: dict[str, list[dict]] = {}
    for statement in statements:
        if covers_assume(statement):
            by_principal = denies if statement["effect"] == "Deny" else allows
            by_principal.setdefault(statement["principal"], []).append(statement)
    trusts_by_trusted: dict[str, list[dict]] = {}
    for trust in trusts:
        trusts_by_trusted.setdefault(trust["trusted"], []).append(trust)

    edges = {}
    for principal, grants in allows.items():
        for via, trusted in (
            ("direct-trust", principal),
            ("account-root-trust", account_root(principal)),
            ("any-principal-trust", ANY_PRINCIPAL),
        ):
            for trust in trusts_by_trusted.get(trusted, []):
                role = trust["role"]
                if role == principal:
                    continue
                denied_keys = deny_keys(denies.get(principal, []), principal, role)
                if denied_keys is None:
                    continue
                ways_in = (
                    (grant["statement"], *trust_way, *grant_way)
                    for grant in grants
                    if covers_role(grant, role)
                    for trust_way in passing_blocks(trust["conditions"], principal)
                    for grant_way in passing_blocks(grant["conditions"], principal)
                )
                for statement_id, trust_keys, trust_id, grant_keys, grant_id in ways_in:
                    keys = ((trust_keys | grant_keys) - {EXTERNAL_ID}) | denied_keys
                    edge = {
                        "principal": principal,
                        "role": role,
                        "via": via,
                        "external_id": trust_id or grant_id,
                        "statement": statement_id,
                        "has_condition": bool(keys),
                        "condition_keys": sorted(keys),
                    }
                    best = edges.setdefault((principal, role), edge)
                    if needs(edge) < needs(best):
                        edges[(principal, role)] = edge
    return list(edges.values())


def add_assume_facts(session, trusts: list[dict]) -> int:
    """Write every assume edge these trusts (role_trusts) allow; returns how many were written."""
    statements = [record.data() for record in session.run(STATEMENTS)]
    edges = assume_edges(statements, trusts)
    write_in_batches(session, WRITE, edges)
    return len(edges)


WRITE_NODECLASSES = f"""
MATCH (cluster:KubernetesCluster {{name: $cluster}})
UNWIND $nodeclasses AS nc
CREATE (c:KarpenterEC2NodeClass {{id: $cluster + '/' + nc.name, cluster: $cluster, source: '{FACT_SOURCE}'}})
SET c.name = nc.name, c.hop_limit = nc.hop_limit, c.http_tokens = nc.http_tokens,
    c.http_endpoint = nc.http_endpoint, c.role = nc.role
CREATE (cluster)-[:RESOURCE]->(c)
WITH c, nc
OPTIONAL MATCH (role:AWSRole {{arn: nc.role_arn}})
FOREACH (r IN CASE WHEN role IS NULL THEN [] ELSE [role] END | CREATE (c)-[:AP_INSTANCE_ROLE {{source: '{FACT_SOURCE}'}}]->(r))
"""


def nodeclass_facts(cluster_arn: str, objects: list[dict]) -> list[dict]:
    """The properties of each EC2NodeClass object (karpenter.k8s.aws/v1) that decide IMDS reach (pure, for tests).

    Karpenter's defaults apply where the spec leaves a field out: hop limit 1, tokens required, endpoint enabled.
    `role` is a role name in the cluster's own account.
    """
    account = cluster_arn.split(":")[4]
    facts = []
    for obj in objects:
        spec = obj.get("spec", {})
        metadata_options = spec.get("metadataOptions") or {}
        role = spec.get("role")
        facts.append(
            {
                "name": obj["metadata"]["name"],
                "hop_limit": metadata_options.get("httpPutResponseHopLimit", 1),
                "http_tokens": metadata_options.get("httpTokens", "required"),
                "http_endpoint": metadata_options.get("httpEndpoint", "enabled"),
                "role": role,
                "role_arn": f"arn:aws:iam::{account}:role/{role}" if role else None,
            }
        )
    return facts


def add_nodeclass_facts(session, cluster_arn: str, objects: list[dict]) -> int:
    """Write one cluster's EC2NodeClass facts; returns how many classes were written."""
    nodeclasses = nodeclass_facts(cluster_arn, objects)
    session.execute_write(lambda tx: tx.run(WRITE_NODECLASSES, cluster=cluster_arn, nodeclasses=nodeclasses).consume())
    return len(nodeclasses)
