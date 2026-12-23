"""defectdojo_output: one unverified finding per path, posted as a Generic Findings Import reimport."""

import email.parser
import email.policy
import http.server
import json
import threading
import typing

import pytest

from sokanzu import defectdojo_output, path_picture

ROW = {
    "query": "workload-cross-account-assume",
    "severity": "Medium",
    "query_title": "A pod or CI identity can assume a role in another account",
    "regression": "the target role's trust narrowed to named roles",
    "key": "a" * 64,
    "title": "role-ci -> arn:aws:iam::222222222222:role/admin",
    "details": {
        "edge": "AP_CAN_ASSUME",
        "condition": "unverified condition: aws:SourceIp",
    },
    "nodes": [
        {
            "id": "arn:aws:iam::111111111111:role/role-ci",
            "labels": ["AWSRole"],
            "name": "role-ci",
        },
        {
            "id": "arn:aws:iam::222222222222:role/admin",
            "labels": ["AWSRole"],
            "name": "admin",
        },
    ],
    "edges": [
        {
            "from": "arn:aws:iam::111111111111:role/role-ci",
            "type": "AP_CAN_ASSUME",
            "to": "arn:aws:iam::222222222222:role/admin",
        }
    ],
}


def test_a_path_becomes_one_active_unverified_finding_keyed_by_the_path():
    finding = defectdojo_output.to_finding(ROW, "2026-12-21")
    assert finding["unique_id_from_tool"] == ROW["key"]
    assert (finding["active"], finding["verified"]) == (True, False)
    assert finding["severity"] == "Medium"
    assert finding["vuln_id_from_tool"] == "workload-cross-account-assume"
    assert (
        "`arn:aws:iam::111111111111:role/role-ci` -[AP_CAN_ASSUME]-> `arn:aws:iam::222222222222:role/admin`"
        in (finding["description"])
    )
    assert "unverified condition: aws:SourceIp" in finding["description"]
    assert "Closed by: the target role's trust narrowed to named roles" in finding["description"]


def test_a_long_title_is_cut_to_what_defectdojo_stores():
    finding = defectdojo_output.to_finding({**ROW, "title": "x" * 900}, "2026-12-21")
    assert len(finding["title"]) == defectdojo_output.TITLE_MAX


class Recorder(http.server.BaseHTTPRequestHandler):
    status = 201
    received: typing.ClassVar[dict] = {}

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(
            f"Content-Type: {self.headers['Content-Type']}\r\n\r\n".encode() + body
        )
        parts = {
            part.get_param("name", header="content-disposition"): part.get_content() for part in message.iter_parts()
        }
        Recorder.received = {
            "path": self.path,
            "auth": self.headers["Authorization"],
            "parts": parts,
        }
        self.send_response(Recorder.status)
        self.end_headers()
        self.wfile.write(b'{"test": 42}')

    def log_message(self, *_):
        pass


@pytest.fixture
def server():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), Recorder)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def test_reimport_posts_the_rows_unverified_into_the_attack_paths_product(server):
    Recorder.status = 201
    result = defectdojo_output.reimport([ROW], "2026-12-21", server, "t0ken")
    sent = Recorder.received
    assert result == {"test": 42}
    assert sent["path"] == "/api/v2/reimport-scan/" and sent["auth"] == "Token t0ken"
    fields = sent["parts"]
    assert fields["product_name"] == "Sokanzu (attack paths)" and fields["product_type_name"] == "Sokanzu"
    assert (fields["verified"], fields["active"], fields["close_old_findings"]) == (
        "false",
        "true",
        "true",
    )
    report = json.loads(fields["file"])
    assert [f["unique_id_from_tool"] for f in report["findings"]] == [ROW["key"]]


def test_reimport_names_the_test_type_that_dedupes_on_the_path_key(server):
    Recorder.status = 201
    defectdojo_output.reimport([ROW], "2026-12-21", server, "t0ken")
    report = json.loads(Recorder.received["parts"]["file"])
    assert report["type"] == "Sokanzu"


def test_reimport_refuses_any_answer_but_201(server):
    Recorder.status = 200
    with pytest.raises(RuntimeError, match="HTTP 200"):
        defectdojo_output.reimport([ROW], "2026-12-21", server, "t0ken")


def test_the_description_opens_with_the_path_as_numbered_steps():
    description = defectdojo_output.to_finding(ROW, "2026-12-21")["description"]
    assert "**Path**\n1. `AWSRole` role-ci -[AP_CAN_ASSUME]-> `AWSRole` admin\n" in description
    assert description.index("**Path**") < description.index(defectdojo_output.DISCLAIMER)


CROSS = {
    **ROW,
    "key": "b" * 64,
    "nodes": [
        {"id": "sa-1", "labels": ["KubernetesServiceAccount"], "name": "ci/agent"},
        ROW["nodes"][0],
        {
            "id": "arn:aws:iam::111111111111:oidc-provider/oidc.eks.x",
            "labels": ["AWSFederatedPrincipal", "AWSPrincipal"],
            "name": "arn:aws:iam::111111111111:oidc-provider/oidc.eks.x",
        },
        ROW["nodes"][1],
    ],
    "edges": [
        {"from": "sa-1", "type": "ASSUMES_ROLE", "to": ROW["nodes"][0]["id"]},
        {
            "from": ROW["nodes"][0]["id"],
            "type": "TRUSTS_AWS_PRINCIPAL",
            "to": "arn:aws:iam::111111111111:oidc-provider/oidc.eks.x",
        },
        ROW["edges"][0],
    ],
}


class Dojo(http.server.BaseHTTPRequestHandler):
    """DefectDojo's findings list and finding files API, as attach_pictures uses them."""

    findings: typing.ClassVar[dict] = {}  # unique_id_from_tool -> finding id
    files: typing.ClassVar[dict] = {}  # finding id -> titles
    uploads: typing.ClassVar[list] = []  # (finding id, title, content type, bytes)

    def answer(self, body: dict) -> None:
        self.send_response(201 if self.command == "POST" else 200)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        if self.path.startswith("/api/v2/findings/?"):
            assert "test=42" in self.path and "active=true" in self.path
            results = [{"id": i, "unique_id_from_tool": k} for k, i in Dojo.findings.items()]
            return self.answer({"results": results, "next": None})
        finding = int(self.path.split("/")[4])
        titles = Dojo.files.get(finding, [])
        self.answer(
            {
                "finding_id": finding,
                "files": [{"id": n, "title": t} for n, t in enumerate(titles)],
            }
        )

    def do_POST(self):
        finding = int(self.path.split("/")[4])
        body = self.rfile.read(int(self.headers["Content-Length"]))
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(
            f"Content-Type: {self.headers['Content-Type']}\r\n\r\n".encode() + body
        )
        parts = {p.get_param("name", header="content-disposition"): p for p in message.iter_parts()}
        title = parts["title"].get_content()
        upload = parts["file"]
        Dojo.uploads.append((finding, title, upload.get_content_type(), upload.get_content()))
        Dojo.files.setdefault(finding, []).append(title)
        self.answer({"id": len(Dojo.uploads), "title": title})

    def log_message(self, *_):
        pass


@pytest.fixture
def dojo():
    Dojo.findings, Dojo.files, Dojo.uploads = {}, {}, []
    httpd = http.server.HTTPServer(("127.0.0.1", 0), Dojo)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def test_each_finding_gets_its_picture_once_however_often_the_path_is_imported(dojo):
    Dojo.findings = {CROSS["key"]: 7}
    assert defectdojo_output.attach_pictures([CROSS], 42, dojo, "t0ken") == 1
    assert defectdojo_output.attach_pictures([CROSS], 42, dojo, "t0ken") == 0
    [(finding, title, content_type, png)] = Dojo.uploads
    assert (finding, content_type) == (7, "image/png")
    canvas = path_picture.render(CROSS)
    assert (title, png) == (canvas.file_title(), canvas.png())


def test_new_sample_pods_upload_nothing(dojo):
    pods = {
        **CROSS,
        "nodes": [
            {"id": "pod-2", "labels": ["KubernetesPod"], "name": "agent-2"},
            *CROSS["nodes"][1:],
        ],
        "edges": [
            {"from": "pod-2", "type": "ASSUMES_ROLE", "to": ROW["nodes"][0]["id"]},
            *CROSS["edges"][1:],
        ],
    }
    Dojo.findings = {pods["key"]: 7}
    defectdojo_output.attach_pictures([pods], 42, dojo, "t0ken")
    pods["nodes"][0] = {"id": "pod-3", "labels": ["KubernetesPod"], "name": "agent-3"}
    pods["edges"][0] = {
        "from": "pod-3",
        "type": "ASSUMES_ROLE",
        "to": ROW["nodes"][0]["id"],
    }
    assert defectdojo_output.attach_pictures([pods], 42, dojo, "t0ken") == 0


def test_a_changed_path_is_a_new_finding_with_its_own_picture(dojo):
    Dojo.findings = {CROSS["key"]: 7}
    defectdojo_output.attach_pictures([CROSS], 42, dojo, "t0ken")
    changed = {
        **CROSS,
        "key": "c" * 64,
        "nodes": [*CROSS["nodes"][:3], {**ROW["nodes"][1], "name": "root"}],
    }
    Dojo.findings = {changed["key"]: 8}
    assert defectdojo_output.attach_pictures([changed], 42, dojo, "t0ken") == 1
    assert [(finding, len(Dojo.files[finding])) for finding, *_ in Dojo.uploads] == [
        (7, 1),
        (8, 1),
    ]
    assert Dojo.uploads[0][1] != Dojo.uploads[1][1]


def test_a_finding_this_run_did_not_send_gets_no_picture(dojo):
    Dojo.findings = {"z" * 64: 9}
    assert defectdojo_output.attach_pictures([CROSS], 42, dojo, "t0ken") == 0
