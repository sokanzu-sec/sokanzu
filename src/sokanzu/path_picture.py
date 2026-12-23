"""The picture of one path row (paths.py), a PNG attached to its DefectDojo finding (defectdojo_output.py).

Standard library only: the Cartography image has no Graphviz, Pillow or fonts. DefectDojo 3.6 accepts PNG (not
SVG) as a finding file and shows it as a thumbnail; its description markdown has no diagrams.

Only graph facts are drawn: each node's label and name and each edge's type, from the row. Never model text.

The picture is a pure function of the path's identity, so it changes only when the path does (a changed path is a
new finding key anyway, paths.finding_key):
- a node whose identity churns while the path stays the same (a query cites one sample pod, node and instance of
  many) is drawn by its label only, as COLLAPSED says, never by its name or id;
- no counts, dates or other details; a fixed layout in row order; fixed colours.
DefectDojo cannot delete or replace a finding file through its API (no route), so the uploader adds a picture only
when its title is new to the finding (defectdojo_output.attach_pictures). The title hashes the uncompressed picture
(width, height and raw RGB pixels), not the PNG bytes, which may differ between zlib builds.

Layout: one box per node, top to bottom in row order (prefix, path, extension). An edge between neighbouring boxes
is an arrow between them with its type beside it; an edge that skips boxes runs in a lane on the left with its
type above its start.

Font: misc-fixed 6x13 (X.Org font-misc-misc, "Public domain font. Share and enjoy."), printable ASCII.
"""

import hashlib
import struct
import zlib

MAX_CHARS = 56
SCALE = 2
CHAR_W, CHAR_H = 6 * SCALE, 13 * SCALE
PAD, GAP, LANE, MARGIN = 10, 52, 18, 16

# Drawn without a name: one row cites a sample of many, which changes while the path does not.
COLLAPSED = {
    "KubernetesPod": "pods (any workload)",
    "KubernetesNode": "nodes",
    "EC2Instance": "EC2 instances",
}
# The label a node is shown by (label()), most specific first.
LABELS = (
    "KubernetesCluster",
    "KubernetesServiceAccount",
    "KubernetesPod",
    "KubernetesNode",
    "KarpenterEC2NodeClass",
    "EC2Instance",
    "AWSFederatedPrincipal",
    "AWSRole",
    "AWSPolicy",
    "AWSPolicyStatement",
    "AWSAccount",
)

WHITE, INK, LINE = (255, 255, 255), (20, 20, 20), (90, 90, 90)
AWS, KUBERNETES = (253, 235, 208), (214, 234, 248)
FILL = {"AWS": AWS, "EC2": AWS, "Kubernetes": KUBERNETES, "Karpenter": KUBERNETES}
OTHER = (235, 235, 235)

# 13 rows of 6 bits (bit 5 leftmost) per glyph, two hex digits a row, for chr(32) to chr(126).
GLYPHS = (
    "000000000000000000000000000000080808080808080008000000001414140000000000000000"
    "00000014143e143e14140000000000081e28281c0a0a3c0800000000122a14040810142a240000"
    "000000102828102826241a00000000080808000000000000000000040808101010101008080400"
    "001008080404040404080810000000082a1c2a080000000000000000000008083e080800000000"
    "0000000000000000000c0810000000000000003e000000000000000000000000000000081c0800"
    "0000020204040810102020000000000814222222222214080000000008182808080808083e0000"
    "00001c222202040810203e000000003e0204081c0202221c0000000004040c1414243e04040000"
    "00003e20202c320202221c000000001c2220203c2222221c000000003e02040408081010100000"
    "00001c2222221c2222221c000000001c2222221e0202221c000000000000081c080000081c0800"
    "00000000081c0800000c0810000000020408102010080402000000000000003e00003e00000000"
    "0000201008040204081020000000001c2222020408080008000000001c2222262a2a2c201e0000"
    "000008142222223e222222000000003c1212121c1212123c000000001c222020202020221c0000"
    "00003c121212121212123c000000003e2020203c2020203e000000003e2020203c202020200000"
    "00001c222020202622221c00000000222222223e22222222000000001c080808080808081c0000"
    "00000e0404040404042418000000002222242830282422220000000020202020202020203e0000"
    "00002222362a2a22222222000000002232322a2a26262222000000001c222222222222221c0000"
    "00003c2222223c20202020000000001c2222222222222a1c020000003c2222223c282422220000"
    "00001c2220201c0202221c000000003e08080808080808080000000022222222222222221c0000"
    "000022222222141414080800000000222222222a2a2a2a14000000002222141408141422220000"
    "0000222214140808080808000000003e020404081010203e0000001c1010101010101010101c00"
    "00002020101008040402020000001c0404040404040404041c0000000814220000000000000000"
    "00000000000000000000003e000008040000000000000000000000000000001c021e22261a0000"
    "00002020203c222222223c000000000000001c222020221c000000000202021e222222221e0000"
    "00000000001c223e20221c000000000c1210103c10101010000000000000001c2222221e02221c"
    "00002020202c32222222220000000000080018080808081c000000000004000c04040404242418"
    "00002020202428302824220000000018080808080808081c00000000000000342a2a2a2a220000"
    "00000000002c3222222222000000000000001c222222221c000000000000003c2222223c202020"
    "00000000001e2222221e02020200000000002c3220202020000000000000001c221804221c0000"
    "00000010103c101010120c0000000000000022222222261a000000000000002222221414080000"
    "000000000022222a2a2a140000000000000022140808142200000000000000222222261a02221c"
    "00000000003e040810203e00000006080808083008080808060000000808080808080808080000"
    "003008080808060808080830000000122a240000000000000000"
)


def fit(text: str, limit: int = MAX_CHARS) -> str:
    """Printable ASCII, at most `limit`: the middle of a longer text gives way (an ARN keeps both ends)."""
    text = "".join(c if " " <= c <= "~" else "?" for c in text)
    if len(text) <= limit:
        return text
    keep = (limit - 3) // 2
    return text[:keep] + "..." + text[-(limit - 3 - keep) :]


def label(node: dict) -> str:
    """The label a node is shown by: the first of LABELS it has, else its first label."""
    found = next((name for name in LABELS if name in node["labels"]), None)
    return found or (node["labels"][0] if node["labels"] else "node")


def box_lines(node: dict) -> list[str]:
    """What a box says: the label, then the name (or COLLAPSED's text), then the account of an AWS ARN."""
    shown = label(node)
    if shown in COLLAPSED:
        return [shown, COLLAPSED[shown]]
    lines = [shown, fit(str(node["name"]))]
    parts = str(node["id"]).split(":")
    if len(parts) > 4 and parts[0] == "arn" and parts[4].isdigit():
        lines.append(f"account {parts[4]}")
    return lines


def fill(node: dict) -> tuple:
    shown = label(node)
    return next((rgb for prefix, rgb in FILL.items() if shown.startswith(prefix)), OTHER)


class Canvas:
    def __init__(self, width: int, height: int):
        self.width, self.height = width, height
        self.pixels = bytearray(bytes(WHITE) * (width * height))

    def rect(self, x: int, y: int, w: int, h: int, rgb: tuple) -> None:
        row = bytes(rgb) * w
        for yy in range(y, y + h):
            start = (yy * self.width + x) * 3
            self.pixels[start : start + 3 * w] = row

    def frame(self, x: int, y: int, w: int, h: int, rgb: tuple) -> None:
        self.rect(x, y, w, 2, rgb)
        self.rect(x, y + h - 2, w, 2, rgb)
        self.rect(x, y, 2, h, rgb)
        self.rect(x + w - 2, y, 2, h, rgb)

    def text(self, x: int, y: int, text: str, rgb: tuple = INK) -> None:
        for i, char in enumerate(text):
            glyph = GLYPHS[(ord(char) - 32) * 26 : (ord(char) - 31) * 26]
            for row in range(13):
                bits = int(glyph[2 * row : 2 * row + 2], 16)
                for col in range(6):
                    if bits & (0x20 >> col):
                        self.rect(
                            x + i * CHAR_W + col * SCALE,
                            y + row * SCALE,
                            SCALE,
                            SCALE,
                            rgb,
                        )

    def arrowhead(self, x: int, y: int, direction: str) -> None:
        """A filled triangle whose tip is at (x, y), pointing down, up or right."""
        for step in range(8):
            if direction == "down":
                self.rect(x - step, y - step, 2 * step + 1, 1, LINE)
            elif direction == "up":
                self.rect(x - step, y + step, 2 * step + 1, 1, LINE)
            else:
                self.rect(x - step, y - step, 1, 2 * step + 1, LINE)

    def file_title(self) -> str:
        """The DefectDojo file title: a hash of the size and raw pixels, by which the uploader knows a picture."""
        size = struct.pack(">II", self.width, self.height)
        digest = hashlib.sha256(size + self.pixels).hexdigest()
        return f"sokanzu-path-{digest[:16]}.png"

    def png(self) -> bytes:
        raw = b"".join(
            b"\x00" + bytes(self.pixels[y * self.width * 3 : (y + 1) * self.width * 3]) for y in range(self.height)
        )

        def chunk(kind: bytes, data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

        header = struct.pack(">IIBBBBB", self.width, self.height, 8, 2, 0, 0, 0)
        return (
            b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
        )


def render(row: dict) -> Canvas:
    """The picture of one path row (pure: the same path gives the same pixels)."""
    nodes, edges = row["nodes"], row["edges"]
    index = {node["id"]: i for i, node in enumerate(nodes)}
    near = [e for e in edges if abs(index[e["from"]] - index[e["to"]]) == 1]
    far = sorted(
        (e for e in edges if abs(index[e["from"]] - index[e["to"]]) > 1),
        key=lambda e: abs(index[e["from"]] - index[e["to"]]),
    )
    title = fit(f"{row['severity']}: {row['query_title']}", 2 * MAX_CHARS)
    lines = [box_lines(node) for node in nodes]

    box_w = max(len(line) for box in lines for line in box) * CHAR_W + 2 * PAD
    far_label = max((len(e["type"]) for e in far), default=0) * CHAR_W
    box_x = MARGIN + len(far) * LANE + (far_label + 2 * PAD if far else 0)
    near_label = max((len(e["type"]) for e in near), default=0) * CHAR_W
    width = max(
        box_x + box_w + MARGIN,
        box_x + box_w // 2 + 14 + near_label + MARGIN,
        MARGIN + len(title) * CHAR_W + MARGIN,
    )
    tops, y = [], MARGIN + CHAR_H + GAP // 2
    for box in lines:
        tops.append(y)
        y += len(box) * CHAR_H + 2 * PAD + GAP
    height = y - GAP + MARGIN

    canvas = Canvas(width, height)
    canvas.text(MARGIN, MARGIN, title)
    for node, box, top in zip(nodes, lines, tops, strict=True):
        box_h = len(box) * CHAR_H + 2 * PAD
        canvas.rect(box_x, top, box_w, box_h, fill(node))
        canvas.frame(box_x, top, box_w, box_h, LINE)
        for i, line in enumerate(box):
            canvas.text(box_x + PAD, top + PAD + i * CHAR_H, line)

    def bottom(i: int) -> int:
        return tops[i] + len(lines[i]) * CHAR_H + 2 * PAD

    def middle(i: int) -> int:
        return tops[i] + (len(lines[i]) * CHAR_H + 2 * PAD) // 2

    center = box_x + box_w // 2
    for edge in near:
        a, b = index[edge["from"]], index[edge["to"]]
        upper = min(a, b)
        y0, y1 = bottom(upper), tops[upper + 1]
        canvas.rect(center - 1, y0, 2, y1 - y0, LINE)
        if b > a:
            canvas.arrowhead(center, y1 - 1, "down")
        else:
            canvas.arrowhead(center, y0, "up")
        canvas.text(center + 14, (y0 + y1 - CHAR_H) // 2, edge["type"])
    for lane, edge in enumerate(far):
        a, b = index[edge["from"]], index[edge["to"]]
        x = MARGIN + (len(far) - 1 - lane) * LANE
        ya, yb = middle(a), middle(b)
        canvas.rect(x, min(ya, yb), 2, abs(yb - ya) + 2, LINE)
        canvas.rect(x, ya, box_x - x, 2, LINE)
        canvas.rect(x, yb, box_x - x, 2, LINE)
        canvas.arrowhead(box_x - 1, yb + 1, "right")
        canvas.text(box_x - PAD - len(edge["type"]) * CHAR_W, ya - CHAR_H - 2, edge["type"])
    return canvas
