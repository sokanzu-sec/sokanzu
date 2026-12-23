"""The path rows (paths.py) to DefectDojo product "Sokanzu (attack paths)" (docs/integration.md, "DefectDojo").

One finding per path, through a Generic Findings Import reimport by an importer user that is not staff and is a
member of product "Sokanzu (attack paths)" only. Every finding is active and NOT verified: a path is a hypothesis
built from configuration until a person or a test proves it.

unique_id_from_tool is the row's key (paths.finding_key: the query, the severity, and the stable ARNs and cluster
IDs of the path), so the same path keeps one finding across runs, a path whose severity changes opens a new finding
at the new severity, and close_old_findings closes a path that is gone, which is how a merged fix
shows up. Only a run in which every query ran, on a map that passed the completeness guard (sync.py
incomplete_reads: no count zero or below half of the last successful run's), reaches this module.

Each finding's description opens with the path as a step-by-step chain (path_chain), and the finding carries a
PNG picture of the path (path_picture.py, attach_pictures). Both are rendered by code from the row: graph facts
only, no model text.

Standard library only: the Cartography image brings nothing else this module needs.
"""

import json
import os
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from sokanzu import path_picture

PRODUCT_TYPE = "Sokanzu"
PRODUCT = "Sokanzu (attack paths)"
ENGAGEMENT = "Sokanzu daily"
TEST_TITLE = "Sokanzu paths"
# Report "type": DefectDojo names the test type "<type> Scan (Generic Findings Import)"
# (dojo/importers/test_type_names.py), the key DD_DEDUPLICATION_ALGORITHM_PER_PARSER sets to
# unique_id_from_tool (docs/integration.md, "DefectDojo"). Changing it changes that name: keep the two in step.
REPORT_TYPE = "Sokanzu"
TITLE_MAX = 500
DISCLAIMER = (
    "A hypothesis from configuration (Cartography graph + sokanzu facts). For assume-role edges, "
    "aws:PrincipalArn conditions are evaluated, an sts:ExternalId that the trust or the grant requires is "
    "recorded as external_id but does not mark the path conditional, and any other condition key does. Of the "
    "Deny statements in the target role's trust policy, only an unconditional one naming the same principal as "
    "the trust (the role, the account root or `*`), that principal's account or `*` is evaluated; one naming a "
    "single role under an account-root or `*` trust is not. SCPs and permission boundaries are not evaluated. "
    "Verify before acting."
)


PICTURE = (
    "The attached picture (sokanzu-path-<hash>.png) draws this path; pods, nodes and EC2 instances appear by "
    "kind only, as the row cites one sample of many."
)


def hop_line(node: dict) -> str:
    return f"- `{node['name']}` ({', '.join(node['labels'])}), id `{node['id']}`"


def edge_line(edge: dict) -> str:
    return f"- `{edge['from']}` -[{edge['type']}]-> `{edge['to']}`"


def node_text(node: dict) -> str:
    return f"`{path_picture.label(node)}` {node['name']}"


def path_chain(row: dict) -> list[str]:
    """The path as numbered steps, one edge each, in row order: `Label` name -[TYPE]-> `Label` name."""
    nodes = {node["id"]: node for node in row["nodes"]}
    return [
        f"{i}. {node_text(nodes[edge['from']])} -[{edge['type']}]-> {node_text(nodes[edge['to']])}"
        for i, edge in enumerate(row["edges"], 1)
    ]


def to_finding(row: dict, scan_date: str) -> dict:
    """One Generic Findings Import finding for one path row (pure, for tests)."""
    details = "\n".join(f"- {key}: {value}" for key, value in sorted(row["details"].items()))
    description = "\n".join(
        [
            f"**{row['query_title']}** (query `{row['query']}`)",
            "",
            "**Path**",
            *path_chain(row),
            "",
            PICTURE,
            "",
            DISCLAIMER,
            "",
            "**Hops**",
            *(hop_line(node) for node in row["nodes"]),
            "",
            "**Cited edges** (each exists in the graph of this run)",
            *(edge_line(edge) for edge in row["edges"]),
            "",
            "**Details**",
            details or "- none",
        ]
    )
    if row.get("regression"):
        description += f"\n\nClosed by: {row['regression']}"
    return {
        "title": row["title"][:TITLE_MAX],
        "severity": row["severity"],
        "description": description,
        "date": scan_date,
        "unique_id_from_tool": row["key"],
        "vuln_id_from_tool": row["query"],
        "component_name": row["nodes"][0]["name"][:TITLE_MAX] if row["nodes"] else "",
        "static_finding": True,
        "dynamic_finding": False,
        "active": True,
        "verified": False,
        "tags": ["sokanzu", row["query"]],
    }


def multipart(fields: dict, file_path: Path, file_type: str = "application/json") -> tuple[bytes, str]:
    boundary = f"sokanzu-{os.urandom(12).hex()}"
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields.items()
    ]
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{file_path.name}"\r\n'
        f"Content-Type: {file_type}\r\n\r\n".encode()
    )
    parts += [file_path.read_bytes(), f"\r\n--{boundary}--\r\n".encode()]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def reimport(rows: list[dict], scan_date: str, url: str, token: str) -> dict:
    """Reimport every row as the test "Sokanzu paths"; only HTTP 201 is a success."""
    fields = {
        "scan_type": "Generic Findings Import",
        # The product exists (importers.py); a product member may create the engagement and the test.
        "auto_create_context": "true",
        "product_type_name": PRODUCT_TYPE,
        "product_name": PRODUCT,
        "engagement_name": ENGAGEMENT,
        "test_title": TEST_TITLE,
        "scan_date": scan_date,
        "minimum_severity": "Info",
        "active": "true",
        "verified": "false",
        "close_old_findings": "true",
        "deduplication_on_engagement": "true",
    }
    with tempfile.TemporaryDirectory() as out:
        report = Path(out) / "sokanzu.json"
        report.write_text(
            json.dumps(
                {
                    "type": REPORT_TYPE,
                    "findings": [to_finding(row, scan_date) for row in rows],
                }
            )
        )
        body, content_type = multipart(fields, report)
        request = urllib.request.Request(
            f"{url}/api/v2/reimport-scan/",
            data=body,
            method="POST",
            headers={"Authorization": f"Token {token}", "Content-Type": content_type},
        )
        with urllib.request.urlopen(request, timeout=300) as response:
            if response.status != 201:
                raise RuntimeError(f"DefectDojo reimport: HTTP {response.status}")
            return json.loads(response.read() or b"{}")


def call(method: str, url: str, token: str, body: bytes | None = None, content_type: str = "") -> dict:
    """One DefectDojo API call; any answer but 2xx raises (urllib's HTTPError)."""
    headers = {"Authorization": f"Token {token}", "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read() or b"{}")


def active_findings(test_id: int, url: str, token: str) -> dict[str, int]:
    """unique_id_from_tool -> finding id of every active finding of the test."""
    query = urllib.parse.urlencode({"test": test_id, "active": "true", "limit": 200})
    page, found = f"{url}/api/v2/findings/?{query}", {}
    while page:
        answer = call("GET", page, token)
        for finding in answer["results"]:
            found[finding["unique_id_from_tool"]] = finding["id"]
        page = answer.get("next")
    return found


def attach_pictures(rows: list[dict], test_id: int, url: str, token: str) -> int:
    """Attach each active finding's path picture unless the finding has it already; returns the uploads.

    DefectDojo 3.6 has no API to delete or replace a finding file, so a picture is added only when its title, a
    hash of its pixels (path_picture.Canvas.file_title), is new to the finding. The picture depends on the path's
    identity only, so the same path never uploads twice; a superseded picture stays until deleted in the UI
    (docs/decisions/0007-deterministic-path-pictures.md).
    Adding a file needs only what the importer user has: membership of the product.
    """
    by_key = {row["key"]: row for row in rows}
    uploads = 0
    for key, finding_id in sorted(active_findings(test_id, url, token).items()):
        if key not in by_key:
            continue
        canvas = path_picture.render(by_key[key])
        title = canvas.file_title()
        files = f"{url}/api/v2/findings/{finding_id}/files/"
        if title in {file["title"] for file in call("GET", files, token)["files"]}:
            continue
        with tempfile.TemporaryDirectory() as out:
            picture = Path(out) / title
            picture.write_bytes(canvas.png())
            body, content_type = multipart({"title": title}, picture, "image/png")
        call("POST", files, token, body, content_type)
        uploads += 1
    return uploads
