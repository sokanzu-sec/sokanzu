"""The Sōkanzu engine on a synthetic map, on your laptop: no AWS, Kubernetes, DefectDojo or LLM.

Loads graph.cypher into a local Neo4j, then runs what the daily sync runs after Cartography (sync.analyze): the
facts (with the trust policies of roles.json and the EC2NodeClass of nodeclasses.json), every named query and the
Strix hints. It writes what the sync would send on, into demo/out/:

  paths.json        the path rows
  findings.json     the DefectDojo Generic Findings Import report the sync would reimport
  pictures/*.png    each path's picture, as attached to its finding
  hypotheses/*.md   the Strix hint file per product of strix-products.txt

Run it with `just demo`, which starts a throwaway Neo4j on 127.0.0.1 and sets NEO4J_URI, NEO4J_USER and
NEO4J_PASSWORD. It wipes the database first, and refuses to unless the database is empty or holds the demo's own
:SokanzuDemo node, so it cannot erase a real map.
"""

import datetime
import json
import logging
import os
import pathlib
import sys

import neo4j

from sokanzu import defectdojo_output, facts, path_picture, strix_handoff, sync

DEMO = pathlib.Path(__file__).resolve().parent


def load(session) -> None:
    """Replace the database's contents with graph.cypher; refuse on a database that is not the demo's."""
    record = session.run(
        "MATCH (n) RETURN count(n) AS nodes, count(CASE WHEN n:SokanzuDemo THEN 1 END) AS markers"
    ).single()
    if record["nodes"] and not record["markers"]:
        raise SystemExit("demo: the database holds data that is not the demo's; point NEO4J_URI at an empty Neo4j")
    session.run("MATCH (n) DETACH DELETE n").consume()
    session.run((DEMO / "graph.cypher").read_text()).consume()


def run(session, out: pathlib.Path) -> tuple[list[dict], dict]:
    """Load the demo map, run the engine on it and write its outputs to `out`; returns the rows and the hints."""
    load(session)
    trusts = facts.role_trusts(json.loads((DEMO / "roles.json").read_text()))
    nodeclasses = json.loads((DEMO / "nodeclasses.json").read_text())
    products = strix_handoff.read_products(DEMO / "strix-products.txt")
    rows, found = sync.analyze(session, nodeclasses, trusts, products, out / "hypotheses")
    scan_date = datetime.date.today().isoformat()
    (out / "paths.json").write_text(json.dumps(rows, indent=1))
    report = {
        "type": defectdojo_output.REPORT_TYPE,
        "findings": [defectdojo_output.to_finding(row, scan_date) for row in rows],
    }
    (out / "findings.json").write_text(json.dumps(report, indent=1))
    (out / "pictures").mkdir(parents=True, exist_ok=True)
    for row in rows:
        canvas = path_picture.render(row)
        (out / "pictures" / f"{row['query']}-{row['key'][:8]}.png").write_bytes(canvas.png())
    return rows, found


def main() -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    # The synthetic map lacks properties a real Cartography graph has; Neo4j's notices about them are noise here.
    logging.getLogger("neo4j.notifications").setLevel(logging.ERROR)
    out = DEMO / "out"
    out.mkdir(exist_ok=True)
    auth = (os.environ["NEO4J_USER"], os.environ["NEO4J_PASSWORD"])
    with (
        neo4j.GraphDatabase.driver(os.environ["NEO4J_URI"], auth=auth) as driver,
        driver.session() as session,
    ):
        rows, found = run(session, out)
    print(f"{len(rows)} attack path(s) in the demo map:\n")
    for row in rows:
        print(f"  {row['severity']:<6} {row['query']:<30} {row['title']}")
        for step in defectdojo_output.path_chain(row):
            print(f"           {step}")
        condition = [value for value in row["details"].values() if isinstance(value, str) and "unverified" in value]
        for text in condition:
            print(f"           ({text})")
        print()
    print("Strix hints:")
    for product, kinds in sorted(found.items()):
        shown = "not in the map" if kinds is None else ", ".join(sorted(kinds)) or "none"
        print(f"  {product}: {shown}")
    print(f"\nWritten to {out}: paths.json, findings.json, pictures/, hypotheses/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
