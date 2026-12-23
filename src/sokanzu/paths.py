"""The path library: named Cypher queries in queries/*.cypher, run as written (docs/architecture.md, "Paths").

A query file starts with `// key: value` header lines (title, severity, regression) and returns one row per path:

    key        list of stable strings (ARNs, cluster IDs) that identify the path across runs
    title      one line naming the hops
    severity   optional, overrides the header's for this row (e.g. lower for a path that rests on an unverified
               condition), or null
    path       the cited path: every node and edge of it exists in the graph
    prefix     optional path that ends where `path` starts (e.g. the ServiceAccount of a role), or null
    extension  optional path that starts where `path` ends (e.g. the grant of a role), or null
    details    map of counts and properties

Rows are serialized with each node's Cartography `id` property, so an edge is cited as (from id, type, to id): the
verifier (reasoner.py) re-checks exactly those edges, and DefectDojo dedups a path on its key and severity
(defectdojo_output.py).
"""

import hashlib
import json
import os
import pathlib

# The queries ship in the package; QUERIES_DIR replaces them with your own library (a ConfigMap, for example).
QUERIES_DIR = pathlib.Path(os.environ.get("QUERIES_DIR", pathlib.Path(__file__).parent / "queries"))


def load_queries(directory: pathlib.Path = QUERIES_DIR) -> list[dict]:
    queries = []
    for file in sorted(directory.glob("*.cypher")):
        text = file.read_text()
        header = {}
        for line in text.splitlines():
            if not line.startswith("//"):
                break
            name, sep, value = line[2:].strip().partition(":")
            if sep and name.strip() in ("title", "severity", "regression"):
                header[name.strip()] = value.strip()
        if "title" not in header or "severity" not in header:
            raise ValueError(f"{file.name}: header needs // title: and // severity:")
        queries.append({"name": file.stem, "cypher": text, **header})
    return queries


def _node(node) -> dict:
    return {
        "id": node.get("id"),
        "labels": sorted(node.labels),
        "name": node.get("name") or node.get("arn") or node.get("id"),
    }


def serialize_paths(*paths) -> dict:
    """Nodes and edges of the given paths, in order, each node once."""
    nodes, edges, seen = [], [], set()
    for path in paths:
        if path is None:
            continue
        for node in path.nodes:
            if node.get("id") not in seen:
                seen.add(node.get("id"))
                nodes.append(_node(node))
        for rel in path.relationships:
            edges.append(
                {
                    "from": rel.start_node.get("id"),
                    "type": rel.type,
                    "to": rel.end_node.get("id"),
                }
            )
    return {"nodes": nodes, "edges": edges}


def finding_key(query_name: str, severity: str, key: list[str]) -> str:
    """Stable across runs while the same entities are involved at the same severity: the DefectDojo
    unique_id_from_tool. DefectDojo keeps a matched finding's severity as first imported, so a path whose
    severity changes must become a new finding (and the old one closes)."""
    return hashlib.sha256(json.dumps([query_name, severity, *key]).encode()).hexdigest()


def run_queries(session, queries: list[dict]) -> list[dict]:
    rows = []
    for query in queries:
        for record in session.run(query["cypher"]):
            severity = record.get("severity") or query["severity"]
            rows.append(
                {
                    "query": query["name"],
                    "severity": severity,
                    "query_title": query["title"],
                    "regression": query.get("regression", ""),
                    "key": finding_key(query["name"], severity, record["key"]),
                    "title": record["title"],
                    "details": dict(record["details"] or {}),
                    **serialize_paths(record.get("prefix"), record["path"], record.get("extension")),
                }
            )
    return rows
