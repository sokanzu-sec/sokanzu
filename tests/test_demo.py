"""The demo map (demo/graph.cypher) through the whole engine on a real Neo4j: the rows, conditions and hints the
README promises. Skipped unless NEO4J_TEST_URI names a disposable Neo4j; the test empties that database."""

import importlib.util
import json
import os
import pathlib

import neo4j
import pytest

from sokanzu import facts, path_picture

DEMO = pathlib.Path(__file__).resolve().parents[1] / "demo"
spec = importlib.util.spec_from_file_location("run_demo", DEMO / "run_demo.py")
run_demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_demo)


@pytest.fixture
def session():
    uri = os.environ.get("NEO4J_TEST_URI")
    if not uri:
        pytest.skip("NEO4J_TEST_URI is not set")
    auth = (os.environ["NEO4J_TEST_USER"], os.environ["NEO4J_TEST_PASSWORD"])
    with neo4j.GraphDatabase.driver(uri, auth=auth) as driver, driver.session() as session:
        yield session
        session.run("MATCH (n) DETACH DELETE n").consume()


@pytest.fixture
def demo(session, tmp_path):
    rows, found = run_demo.run(session, tmp_path)
    return {(row["query"], row["title"]): row for row in rows}, found, tmp_path


def test_the_demo_finds_both_chains_and_neither_near_miss(demo):
    rows, _, _ = demo
    assert {(query, row["severity"]) for (query, _), row in rows.items()} == {
        ("nodeclass-imds-hop-limit", "High"),
        ("pod-node-role-imds", "High"),
        ("workload-cross-account-assume", "High"),
        ("workload-cross-account-assume", "Medium"),
    }
    titles = {title for _, title in rows}
    assert not any("demo-ci-only" in title for title in titles)  # aws:PrincipalArn did not match


def test_the_imds_row_counts_only_the_pods_on_the_hop_limit_3_node(demo):
    rows, _, _ = demo
    [row] = [row for (query, _), row in rows.items() if query == "pod-node-role-imds"]
    assert row["details"]["pods"] == 2
    assert row["details"]["hop_limits"] == [3]
    assert row["edges"][-1]["type"] == "STATEMENT"  # the ssm:GetParameter grant is cited


def test_the_conditional_trust_is_medium_with_its_key(demo):
    rows, _, _ = demo
    [row] = [row for (_, title), row in rows.items() if "demo-audit-reader" in title]
    assert row["details"]["condition"] == "unverified condition: aws:SourceVpc"
    assert row["nodes"][0]["labels"] == ["KubernetesServiceAccount"]  # the ServiceAccount prefix


def test_the_strix_hints_name_no_identifier(demo):
    _, found, out = demo
    assert found == {"storefront-api": {"cross-account", "imds"}, "reports": set(), "billing": None}
    text = (out / "hypotheses" / "storefront-api.md").read_text()
    for identifier in ("111111111111", "222222222222", "arn:", "demo-", "ip-10-", "i-0"):
        assert identifier not in text
    assert (out / "hypotheses" / "reports.md").read_text() == ""


def test_the_outputs_are_written(demo):
    rows, _, out = demo
    findings = json.loads((out / "findings.json").read_text())["findings"]
    assert {f["unique_id_from_tool"] for f in findings} == {row["key"] for row in rows.values()}
    assert all(not f["verified"] for f in findings)
    pictures = sorted((out / "pictures").glob("*.png"))
    assert len(pictures) == len(rows)
    assert {path_picture.render(row).file_title() for row in rows.values()}  # renders without error


FACTS = """
MATCH (a)-[r]->(b) WHERE r:AP_CAN_ASSUME OR r.unverified_keys IS NOT NULL
RETURN type(r) AS type, coalesce(a.arn, a.id, a.name) AS start, coalesce(b.arn, b.id, b.name) AS end,
       properties(r) AS properties
"""


def written_facts(session) -> list[str]:
    return sorted(json.dumps(record.data(), sort_keys=True) for record in session.run(FACTS))


def test_the_facts_written_in_batches_equal_those_written_at_once(session, tmp_path, monkeypatch):
    run_demo.run(session, tmp_path / "at-once")
    at_once = written_facts(session)
    assert len(at_once) < facts.BATCH_SIZE  # one transaction per write

    transactions = []
    execute_write = session.execute_write
    monkeypatch.setattr(facts, "BATCH_SIZE", 2)
    monkeypatch.setattr(session, "execute_write", lambda work: transactions.append(work) or execute_write(work))
    run_demo.run(session, tmp_path / "batched")
    assert written_facts(session) == at_once
    assume = sum(json.loads(row)["type"] == "AP_CAN_ASSUME" for row in at_once)
    clusters = len(json.loads((DEMO / "nodeclasses.json").read_text()))  # one EC2NodeClass write each, not batched
    assert len(transactions) == -(-assume // 2) + -(-(len(at_once) - assume) // 2) + clusters


def test_a_database_that_is_not_the_demos_is_refused(session):
    session.run("CREATE (:AWSAccount {id: 'real'})").consume()
    with pytest.raises(SystemExit, match="not the demo's"):
        run_demo.load(session)
    assert session.run("MATCH (n:AWSAccount {id: 'real'}) RETURN count(n) AS n").single()["n"] == 1
