"""paths: the query library loads, and rows cite edges by stable node ids."""

import os
import pathlib

import neo4j
import pytest

from sokanzu import path_picture, paths


class Node(dict):
    def __init__(self, labels, **props):
        super().__init__(props)
        self.labels = frozenset(labels)


class Rel:
    def __init__(self, start, rel_type, end):
        self.start_node, self.type, self.end_node = start, rel_type, end


class Path:
    def __init__(self, *items):
        self.nodes = list(items[0::2])
        self.relationships = [Rel(items[i], items[i + 1], items[i + 2]) for i in range(0, len(items) - 2, 2)]


def test_every_query_in_git_has_a_title_and_a_severity():
    queries = paths.load_queries()
    assert {q["name"] for q in queries} == {
        "nodeclass-imds-hop-limit",
        "pod-node-role-imds",
        "workload-cross-account-assume",
    }
    for query in queries:
        assert query["title"] and query["severity"] in {
            "Critical",
            "High",
            "Medium",
            "Low",
            "Info",
        }


def test_a_query_without_a_header_is_refused(tmp_path: pathlib.Path):
    (tmp_path / "bad.cypher").write_text("MATCH (n) RETURN n\n")
    with pytest.raises(ValueError, match="bad.cypher"):
        paths.load_queries(tmp_path)


def test_paths_join_in_order_and_cite_edges_by_id():
    sa = Node(["KubernetesServiceAccount"], id="sa-uid", name="ci")
    role = Node(["AWSRole", "AWSPrincipal"], id="arn:role/ci", arn="arn:role/ci")
    target = Node(["AWSRole"], id="arn:role/admin", name="admin")
    result = paths.serialize_paths(Path(sa, "ASSUMES_ROLE", role), Path(role, "AP_CAN_ASSUME", target), None)
    assert [n["id"] for n in result["nodes"]] == [
        "sa-uid",
        "arn:role/ci",
        "arn:role/admin",
    ]
    assert result["nodes"][1]["name"] == "arn:role/ci"
    assert result["edges"] == [
        {"from": "sa-uid", "type": "ASSUMES_ROLE", "to": "arn:role/ci"},
        {"from": "arn:role/ci", "type": "AP_CAN_ASSUME", "to": "arn:role/admin"},
    ]


def test_finding_key_is_stable_and_query_scoped():
    key = paths.finding_key("q", "High", ["a", "b"])
    assert key == paths.finding_key("q", "High", ["a", "b"])
    assert key != paths.finding_key("other", "High", ["a", "b"])


class Record(dict):
    pass


class Session:
    def __init__(self, records):
        self.records = records

    def run(self, _cypher):
        return self.records


def test_a_row_severity_overrides_the_query_header():
    role = Node(["AWSRole"], id="arn:role/ci")
    target = Node(["AWSRole"], id="arn:role/admin")
    row = {
        "key": ["a"],
        "title": "t",
        "path": Path(role, "AP_CAN_ASSUME", target),
        "details": {},
    }
    query = {"name": "q", "cypher": "", "title": "T", "severity": "High"}
    rows = paths.run_queries(
        Session([Record(row, severity="Medium"), Record(row, severity=None), Record(row)]),
        [query],
    )
    assert [r["severity"] for r in rows] == ["Medium", "High", "High"]


def test_a_path_whose_severity_changes_gets_a_new_finding_key():
    role = Node(["AWSRole"], id="arn:role/ci")
    target = Node(["AWSRole"], id="arn:role/admin")
    row = {
        "key": ["arn:role/ci", "AP_CAN_ASSUME", "arn:role/admin"],
        "title": "t",
        "path": Path(role, "AP_CAN_ASSUME", target),
        "details": {},
    }
    query = {"name": "q", "cypher": "", "title": "T", "severity": "High"}
    conditional, unconditional, again = paths.run_queries(
        Session([Record(row, severity="Medium"), Record(row), Record(row)]), [query]
    )
    assert conditional["key"] != unconditional["key"]
    assert unconditional["key"] == again["key"]


@pytest.fixture
def graph():
    """A transaction on a disposable Neo4j, rolled back after the test."""
    uri = os.environ.get("NEO4J_TEST_URI")
    if not uri:
        pytest.skip("NEO4J_TEST_URI is not set")
    auth = (os.environ["NEO4J_TEST_USER"], os.environ["NEO4J_TEST_PASSWORD"])
    with (
        neo4j.GraphDatabase.driver(uri, auth=auth) as driver,
        driver.session() as session,
        session.begin_transaction() as tx,
    ):
        yield tx
        tx.rollback()


def rows_in_both_orders(graph, query_name: str, create: str, ids: list[str]) -> list:
    """The one row the query returns when `create` gets $ids in this order, then in the reverse order."""
    [query] = [q for q in paths.load_queries() if q["name"] == query_name]
    rows = []
    for order in (ids, ids[::-1]):
        graph.run("MATCH (n) DETACH DELETE n").consume()
        graph.run(create, ids=order).consume()
        [row] = paths.run_queries(graph, [query])
        rows.append(row)
    return rows


def test_a_role_trusting_two_oidc_providers_gives_one_row_and_one_picture(graph):
    provider = "arn:aws:iam::111111111111:oidc-provider/oidc.eks.us-east-1/id/"
    first, second = rows_in_both_orders(
        graph,
        "workload-cross-account-assume",
        """
        CREATE (source:AWSRole {id: 'arn:aws:iam::111111111111:role/ci',
                                arn: 'arn:aws:iam::111111111111:role/ci', name: 'ci'})
               -[:AP_CAN_ASSUME {via: 'direct-trust', has_condition: false, condition_keys: []}]->
               (:AWSRole {id: 'arn:aws:iam::222222222222:role/admin',
                          arn: 'arn:aws:iam::222222222222:role/admin', name: 'admin'})
        WITH source
        UNWIND $ids AS id
        CREATE (source)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSFederatedPrincipal {id: id, arn: id})
        """,
        [provider + "A", provider + "B"],
    )
    assert first == second
    assert first["nodes"][0]["id"] == provider + "A"
    titles = {path_picture.render(row).file_title() for row in (first, second)}
    assert len(titles) == 1


GRANTS = """
WITH role
CREATE (role)-[:POLICY]->(policy:AWSPolicy {id: 'policy', name: 'policy'})
WITH policy
UNWIND $ids AS id
CREATE (policy)-[:STATEMENT {unverified_keys: []}]->
       (:AWSPolicyStatement {id: id, effect: 'Allow', action: ['s3:GetObject'], resource: ['*']})
"""


@pytest.mark.parametrize(
    ("query_name", "create"),
    [
        (
            "pod-node-role-imds",
            """
            CREATE (:KubernetesCluster {id: 'cluster', name: 'cluster'})
                   -[:RESOURCE]->(:KubernetesPod {id: 'pod', name: 'pod'})
                   -[:RUNS_ON]->(:KubernetesNode {id: 'node', name: 'node'})
                   -[:IS_INSTANCE]->(:EC2Instance {id: 'i-1', metadatahttpendpoint: 'enabled',
                                                   metadatahttpputresponsehoplimit: 2,
                                                   metadatahttptokens: 'required'})
                   -[:STS_ASSUMEROLE_ALLOW {unverified_keys: []}]->
                   (role:AWSRole {id: 'role', arn: 'role', name: 'role'})
            """,
        ),
        (
            "nodeclass-imds-hop-limit",
            """
            CREATE (:KubernetesCluster {id: 'cluster', name: 'cluster'})
                   -[:RESOURCE]->(:KarpenterEC2NodeClass {id: 'nodeclass', name: 'default', hop_limit: 2,
                                                          http_tokens: 'required', http_endpoint: 'enabled'})
                   -[:AP_INSTANCE_ROLE {unverified_keys: []}]->
                   (role:AWSRole {id: 'role', arn: 'role', name: 'role'})
            """,
        ),
    ],
)
def test_of_two_equal_grants_the_row_cites_the_lowest_statement_id(graph, query_name, create):
    first, second = rows_in_both_orders(graph, query_name, create + GRANTS, ["statement-a", "statement-b"])
    assert first == second
    assert first["edges"][-1] == {
        "from": "policy",
        "type": "STATEMENT",
        "to": "statement-a",
    }
