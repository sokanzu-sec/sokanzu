"""path_picture: a PNG of one path row that changes only when the path does."""

import copy
import struct
import zlib

from sokanzu import path_picture

ROLE = "arn:aws:iam::111111111111:role/KarpenterNodeRole"
IMDS = {
    "severity": "High",
    "query_title": "Pods reach their node's instance role through IMDS",
    "nodes": [
        {
            "id": "c1",
            "labels": ["KubernetesCluster"],
            "name": "cluster-example-production",
        },
        {"id": "pod-1", "labels": ["KubernetesPod"], "name": "storefront-api-7d9f8c-x2k"},
        {"id": "node-1", "labels": ["KubernetesNode"], "name": "ip-10-0-1-2"},
        {"id": "i-1", "labels": ["EC2Instance"], "name": "i-0abc"},
        {
            "id": ROLE,
            "labels": ["AWSPrincipal", "AWSRole"],
            "name": "KarpenterNodeRole",
        },
    ],
    "edges": [
        {"from": "c1", "type": "RESOURCE", "to": "pod-1"},
        {"from": "pod-1", "type": "RUNS_ON", "to": "node-1"},
        {"from": "node-1", "type": "IS_INSTANCE", "to": "i-1"},
        {"from": "i-1", "type": "STS_ASSUMEROLE_ALLOW", "to": ROLE},
    ],
}


def decode(png: bytes) -> tuple[int, int, bytes]:
    """Width, height and raw scanlines of an 8-bit RGB PNG with one IDAT chunk."""
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    chunks, at = {}, 8
    while at < len(png):
        (length,) = struct.unpack(">I", png[at : at + 4])
        kind, data = png[at + 4 : at + 8], png[at + 8 : at + 8 + length]
        assert struct.unpack(">I", png[at + 8 + length : at + 12 + length])[0] == zlib.crc32(kind + data)
        chunks[kind] = data
        at += 12 + length
    width, height, depth, colour = struct.unpack(">IIBB", chunks[b"IHDR"][:10])
    assert (depth, colour) == (8, 2) and b"IEND" in chunks
    return width, height, zlib.decompress(chunks[b"IDAT"])


def churned(row: dict) -> dict:
    """The same path on another day: other sample pod, node and instance (ids and names)."""
    row = copy.deepcopy(row)
    renames = {"pod-1": "pod-9", "node-1": "node-9", "i-1": "i-9"}
    for node in row["nodes"]:
        if node["id"] in renames:
            node["id"], node["name"] = (
                renames[node["id"]],
                renames[node["id"]] + "-other",
            )
    for edge in row["edges"]:
        edge["from"], edge["to"] = (
            renames.get(edge["from"], edge["from"]),
            renames.get(edge["to"], edge["to"]),
        )
    return row


def test_the_picture_is_a_valid_png_with_one_scanline_per_row():
    width, height, raw = decode(path_picture.render(IMDS).png())
    assert len(raw) == height * (1 + 3 * width)
    assert width > 300 and height > 5 * 40


def test_the_same_path_gives_the_same_bytes_and_title():
    first, second = (path_picture.render(row) for row in (IMDS, copy.deepcopy(IMDS)))
    assert first.png() == second.png()
    assert first.file_title() == second.file_title()


def test_the_title_ignores_compression(monkeypatch):
    canvas = path_picture.render(IMDS)
    png, title = canvas.png(), canvas.file_title()
    compress = zlib.compress
    monkeypatch.setattr(path_picture.zlib, "compress", lambda raw, _: compress(raw, 0))
    other = path_picture.render(IMDS)
    assert other.png() != png and decode(other.png()) == decode(png)
    assert other.file_title() == title


def test_the_title_depends_on_the_dimensions():
    assert path_picture.Canvas(2, 3).file_title() != path_picture.Canvas(3, 2).file_title()


def test_a_new_sample_pod_node_or_instance_does_not_change_the_picture():
    other, same = path_picture.render(churned(IMDS)), path_picture.render(IMDS)
    assert other.png() == same.png() and other.file_title() == same.file_title()


def test_a_changed_path_changes_the_picture():
    changed = copy.deepcopy(IMDS)
    changed["nodes"][-1]["name"] = "OtherNodeRole"
    other, same = path_picture.render(changed), path_picture.render(IMDS)
    assert other.png() != same.png() and other.file_title() != same.file_title()


def test_sampled_nodes_are_shown_by_kind_and_aws_nodes_with_their_account():
    lines = [path_picture.box_lines(node) for node in IMDS["nodes"]]
    assert lines[1] == ["KubernetesPod", "pods (any workload)"]
    assert lines[4] == ["AWSRole", "KarpenterNodeRole", "account 111111111111"]


def test_long_names_keep_both_ends_and_non_ascii_is_replaced():
    text = path_picture.fit("arn:aws:iam::111111111111:" + "x" * 80 + ":role/tail-ü")
    assert len(text) == path_picture.MAX_CHARS
    assert text.startswith("arn:aws:iam::") and text.endswith("role/tail-?")
