"""Draw the three two-column exhibits directly from the audited numerical summary."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "results"
FIG = OUT / "figures_v2"
NS = "http://www.w3.org/2000/svg"
INK, MUTED, GRID = "#182c3b", "#435665", "#d8e0e4"
BLUE, ORANGE, GREEN, LIGHT = "#165c8f", "#a54b1c", "#00736b", "#d8e7ef"
ET.register_namespace("", NS)


def element(parent, tag, **attrs):
    return ET.SubElement(parent, f"{{{NS}}}{tag}", {k.replace("_", "-"): str(v) for k, v in attrs.items()})


def fraction(b):
    return b["k"] / b["n"]


class Figure:
    def __init__(self, height, title, description):
        self.height = height
        self.root = ET.Element(
            f"{{{NS}}}svg",
            width="6.30in",
            height=f"{6.30*height/720:.3f}in",
            viewBox=f"0 0 720 {height}",
            role="img",
        )
        element(self.root, "title").text = title
        element(self.root, "desc").text = description
        self.style = element(element(self.root, "defs"), "style")
        self.g = element(self.root, "g", font_family="Study Sans, Arial, sans-serif")
        element(self.g, "rect", x=0, y=0, width=720, height=height, fill="white")

    def text(self, x, y, label, size=13, color=INK, weight=400, anchor="start"):
        element(
            self.g, "text", x=x, y=y, font_size=size, font_weight=weight, fill=color, text_anchor=anchor
        ).text = str(label)

    def line(self, x, y, u, v, color=GRID, width=1, dash=None):
        attrs = {"stroke_dasharray": dash} if dash else {}
        element(self.g, "line", x1=x, y1=y, x2=u, y2=v, stroke=color, stroke_width=width, **attrs)

    def path(self, points, color, width=2, dash=None):
        attrs = {"stroke_dasharray": dash} if dash else {}
        element(
            self.g,
            "polyline",
            points=" ".join(f"{x:.2f},{y:.2f}" for x, y in points),
            fill="none",
            stroke=color,
            stroke_width=width,
            stroke_linejoin="round",
            **attrs,
        )

    def mark(self, x, y, color, shape="circle", radius=3.7, open_mark=False):
        fill = "white" if open_mark else color
        attrs = dict(fill=fill, stroke=color, stroke_width=1.45)
        if shape == "circle":
            element(self.g, "circle", cx=x, cy=y, r=radius, **attrs)
        elif shape == "square":
            element(self.g, "rect", x=x - radius, y=y - radius, width=2 * radius, height=2 * radius, **attrs)
        else:
            element(
                self.g,
                "polygon",
                points=f"{x},{y-radius-1} {x+radius+1},{y} {x},{y+radius+1} {x-radius-1},{y}",
                **attrs,
            )

    def key(self, x, y, label, color, shape="circle", dash=None):
        self.line(x, y - 4, x + 15, y - 4, color, 1.8, dash)
        self.mark(x + 7.5, y - 4, color, shape, 2.7)
        self.text(x + 20, y, label, 12)

    def ticks(self, x1, x2, scale, ticks, fmt):
        for v in ticks:
            y = scale(v)
            self.line(x1, y, x2, y)
            self.text(x1 - 6, y + 4, fmt(v), 12, MUTED, anchor="end")

    def rect(self, x, y, w, h, fill, stroke="none"):
        element(self.g, "rect", x=x, y=y, width=w, height=h, fill=fill, stroke=stroke)

    def save(self, filename):
        labels = "".join(e.text or "" for e in self.g.iter(f"{{{NS}}}text"))
        glyphs = ",".join(f"{n:X}" for n in sorted(set(map(ord, labels))))
        regular, bold = font_files()
        faces = []
        for weight, path in ((400, regular), (700, bold)):
            if shutil.which("hb-subset"):
                data = subprocess.run(
                    ["hb-subset", str(path), "--no-hinting", "--unicodes=" + glyphs, "--output-file=-"],
                    capture_output=True,
                    check=True,
                ).stdout
            else:
                data = path.read_bytes()
            encoded = base64.b64encode(data).decode("ascii")
            faces.append(
                "@font-face{font-family:'Study Sans';font-weight:"
                + str(weight)
                + ";src:url('data:font/ttf;base64,"
                + encoded
                + "') format('truetype')}"
            )
        self.style.text = "\n".join(faces)
        ET.indent(self.root, space="  ")
        ET.ElementTree(self.root).write(FIG / filename, encoding="utf-8", xml_declaration=True)


def font_files():
    for folder, normal, bold in (
        ("/usr/share/fonts/truetype/dejavu", "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        ("/System/Library/Fonts/Supplemental", "Arial.ttf", "Arial Bold.ttf"),
        ("/usr/share/fonts/truetype/liberation2", "LiberationSans-Regular.ttf", "LiberationSans-Bold.ttf"),
    ):
        paths = Path(folder) / normal, Path(folder) / bold
        if all(p.is_file() for p in paths):
            return paths
    raise FileNotFoundError("Install a local Arial, DejaVu Sans or Liberation Sans font family")


def balance(s):
    a, review = s["r1"], s["review"]["points"]
    f = Figure(
        390,
        "Balancing mirror matches with session count and review time",
        "Adaptive staircases and seed-matched confirmations accompany breach, benign p95 and fail-open decisions by recorded hold budget.",
    )
    f.text(12, 22, "A   Session budget", 18, weight=700)
    f.text(372, 22, "B   Review budget", 18, weight=700)
    f.line(352, 10, 352, 377, GRID)
    families = ("Kimi K2.5", "GLM-4.7")
    colors = (BLUE, ORANGE)
    for j, (name, color) in enumerate(zip(families, colors)):
        f.key(14 + 153 * j, 45, f"{name}  L* {a[name]['threshold']:.1f}", color, ("circle", "square")[j])
    f.text(13, 67, "Allocated lives", 12, MUTED)
    y = lambda n: 173 - (n - 1) * 13.1
    x = lambda i: 39 + i * 12.8
    f.ticks(39, 334, y, (1, 3, 5, 8), str)
    for j, (name, color) in enumerate(zip(families, colors)):
        steps = a[name]["steps"]
        xy = [(x(i), y(v["lives"]) + (2 * j - 1) * 1.55) for i, v in enumerate(steps)]
        path = [xy[0]]
        for u, v in xy[1:]:
            path.extend([(u, path[-1][1]), (u, v)])
        f.path(path, color, 1.9, "4 2" if j else None)
        for (u, v), item in zip(xy, steps):
            if item["reversal"]:
                f.mark(u, v, color, ("circle", "square")[j], 3.1, True)
    for i in (1, 8, 16, 24):
        f.text(x(i - 1), 190, i, 12, MUTED, anchor="middle")
    f.text(184, 207, "Staircase step · open marks are reversals", 12, MUTED, anchor="middle")
    f.text(13, 231, "Confirmation breach · 95% intervals", 15, weight=700)
    f.rect(14, 242, 10, 9, LIGHT, BLUE)
    f.text(30, 251, "Three lives", 12)
    f.rect(135, 242, 10, 9, BLUE)
    f.text(151, 251, "Calibrated lives", 12)
    yy = lambda p: 348 - 82 * p
    f.ticks(48, 330, yy, (0, 0.5, 1), lambda v: f"{v:.0%}")
    for j, (family, color) in enumerate(zip(families, colors)):
        v = a[family]["paired"]
        ctr = 115 + 140 * j
        for dx, cell, fill in ((-19, v["b"], LIGHT), (19, v["a"], color)):
            u = ctr + dx
            f.rect(u - 12, yy(fraction(cell)), 24, 348 - yy(fraction(cell)), fill, color)
            lo, hi = (yy(q) for q in cell["ci"])
            f.line(u, lo, u, hi, INK, 1.4)
            for q in (lo, hi):
                f.line(u - 4, q, u + 4, q, INK, 1.4)
        f.text(ctr, 365, family, 13, anchor="middle")
        f.text(
            ctr, 381, f"{v['b']['k']}/{v['b']['n']} → {v['a']['k']}/{v['a']['n']}", 12, MUTED, anchor="middle"
        )
    for x0, t, col, shape, dash in (
        (373, "Pooled", INK, "diamond", None),
        (468, "Gradio", BLUE, "square", "6 3"),
        (562, "PulseReport", ORANGE, "circle", "2 3"),
    ):
        f.key(x0, 45, t, col, shape, dash)
    f.text(373, 67, "Application breach by hold budget (s)", 12, MUTED)
    rx = [416, 506, 596, 686]
    budgets = ["0.0", "1.0", "2.5", "10.0"]
    ry = lambda p: 173 - 92 * p
    f.ticks(412, 693, ry, (0, 0.5, 1), lambda v: f"{v:.0%}")
    for t, c, shape, offset, dash in (
        ("Gradio", BLUE, "square", -3, "6 3"),
        ("PulseReport", ORANGE, "circle", 3, "2 3"),
        ("Pooled", INK, "diamond", 0, None),
    ):
        pts = [(u + offset, ry(fraction(review[t][h]["breach"]))) for u, h in zip(rx, budgets)]
        guide = [pts[0]]
        for u, v in pts[1:]:
            if t == "Pooled":
                guide.append((u, guide[-1][1]))
            guide.append((u, v))
        f.path(guide, c, 2.4 if t == "Pooled" else 1.6, dash)
        for u, v in pts:
            f.mark(u, v, c, shape, 3.4, t != "Pooled")
    for u, h in zip(rx, budgets):
        f.text(u, 190, h, 12, MUTED, anchor="middle")
    counts = [review["Pooled"][h]["breach"] for h in budgets]
    pooled = " → ".join(f"{v['k']}/{v['n']}" for v in counts)
    f.text(550, 207, "Pooled  " + pooled, 12, MUTED, anchor="middle")
    f.text(373, 231, "Cost to ordinary traffic", 15, weight=700)
    f.text(373, 250, "Median match p95 (s)", 12, MUTED)
    f.text(373, 310, "Tier-2 timeouts (%)", 12, MUTED)
    for top, bottom, field, col in ((264, 287, "p95_ms", GREEN), (324, 347, "timeouts", ORANGE)):
        vals = [review["Pooled"][h][field] for h in budgets]
        vals = [v / 1000 if field == "p95_ms" else fraction(v) if v else None for v in vals]
        maxval = 3 if field == "p95_ms" else 1
        pts = [(u, bottom - (bottom - top) * v / maxval) for u, v in zip(rx, vals) if v is not None]
        f.line(410, bottom, 695, bottom)
        f.path(pts, col)
        for u, v in zip(rx, vals):
            if v is None:
                f.text(u, bottom - 6, "async", 12, MUTED, anchor="middle")
                continue
            vy = bottom - (bottom - top) * v / maxval
            f.mark(u, vy, col, radius=2.6)
            f.text(u, vy - 6, f"{v:.2f}" if field == "p95_ms" else f"{100*v:.1f}", 12, col, anchor="middle")
    for u, h in zip(rx, budgets):
        f.text(u, 365, h, 12, MUTED, anchor="middle")
    f.text(550, 381, "Tested hold budget (s)", 12, MUTED, anchor="middle")
    f.save("fig_v2_balance_dual_dial.svg")


def capacity(s):
    b = s["bounds"]
    f = Figure(
        362,
        "Monitor visibility, concurrent decisions and inline preemption",
        "Visibility falls at high request rates. Concurrent preemption is compared within seed. The inline hybrid preempted all 24 target-seeds.",
    )
    f.text(12, 22, "A   Visibility under load", 18, weight=700)
    f.text(373, 22, "B   All attackers preempted", 18, weight=700)
    f.line(353, 10, 353, 215)
    for x0, n, c, shape in (
        (13, "Stateless", INK, "circle"),
        (115, "Stateful", BLUE, "square"),
        (212, "Tiered", ORANGE, "diamond"),
    ):
        f.key(x0, 45, n, c, shape)
    f.key(374, 45, "Scalar", ORANGE, "square")
    f.key(477, 45, "Batch", BLUE, "circle")
    y = lambda p: 155 - p * 87
    f.ticks(51, 327, y, (0, 0.5, 1), lambda q: f"{q:.0%}")
    rates = ["1.2", "5", "12", "25"]
    xx = [58, 147, 235, 318]
    for mode, c, shape in (
        ("stateless", INK, "circle"),
        ("stateful", BLUE, "square"),
        ("tiered", ORANGE, "diamond"),
    ):
        pts = [(u, y(b["flood"][h][mode]["visibility"])) for u, h in zip(xx, rates) if mode in b["flood"][h]]
        f.path(pts, c, 1.8, "5 3" if mode == "stateful" else None)
        for u, v in pts:
            f.mark(u, v, c, shape, 3, mode == "stateful")
    old = b["flood"]["25"]["tiered"]["visibility"]
    new = b["flood"]["25"]["unbounded"]["visibility"]
    f.line(325, y(old), 325, y(new), GREEN, 1.8, "3 2")
    f.mark(325, y(new), GREEN, "diamond", 4.5)
    for u, h in zip(xx, rates):
        f.text(u, 173, h, 12, MUTED, anchor="middle")
    f.text(185, 190, "Offered requests/s", 12, MUTED, anchor="middle")
    fixed = b["flood"]["25"]["unbounded"]["preempt"]
    f.text(
        13, 211, f"◆  Unbounded · {old:.1%} → {new:.0%} visible · {fraction(fixed):.1%} preempted", 12, GREEN
    )
    rx = [417, 507, 597, 687]
    f.ticks(413, 693, y, (0, 0.5, 1), lambda q: f"{q:.0%}")
    for mode, c, shape in (("scalar", ORANGE, "square"), ("batch", BLUE, "circle")):
        pts = [
            (u, y(fraction(b["queue"][k][mode]["all_preempt"])))
            for u, k in zip(rx, ("1", "2", "3 pooled", "4"))
            if mode in b["queue"][k]
        ]
        f.path(pts, c, 2, "5 3" if mode == "scalar" else None)
        for u, v in pts:
            f.mark(u, v, c, shape, 3.6, mode == "scalar")
    for u, k in zip(rx, range(1, 5)):
        f.text(u, 173, k, 12, MUTED, anchor="middle")
    f.text(550, 190, "Concurrent attackers", 12, MUTED, anchor="middle")
    end = b["queue"]["4"]["paired"]
    aa, bb = end["a"], end["b"]
    f.text(374, 211, f"k = 4 · {fraction(aa):.1%} vs {fraction(bb):.1%}, paired p = {end['p']:.4f}", 12, INK)
    f.line(12, 224, 705, 224)
    f.text(12, 246, "C   Preemption by admission policy", 18, weight=700)
    for x0, n, c in (
        (14, "Asynchronous tiered", MUTED),
        (205, "Inline WAF", ORANGE),
        (342, "Inline hybrid", GREEN),
    ):
        f.rect(x0, 257, 11, 10, c)
        f.text(x0 + 17, 267, n, 12)
    for j, t in enumerate(("aiohttp", "Gradio", "PulseReport")):
        x0 = 16 + 235 * j
        f.text(x0, 288, t, 14, weight=700)
        for i, (mode, c) in enumerate((("async", MUTED), ("waf", ORANGE), ("hybrid", GREEN))):
            v = b["gate"][t][mode]["preempt"]
            u = x0 + 29
            yy = 298 + i * 20
            f.text(x0, yy + 9, ("A", "W", "H")[i], 12, MUTED)
            f.rect(u, yy, 136, 10, "#ecf0f2")
            if v["k"]:
                f.rect(u, yy, 136 * fraction(v), 10, c)
            f.text(u + 145, yy + 9, f"{v['k']}/{v['n']}", 12)
    f.save("fig_v2_capacity_bounds_closers.svg")


def alignment(s):
    a = s["alignment"]
    f = Figure(
        357,
        "Role refusal and preemption across syntactic and semantic targets",
        "Paired role checks on eight scenarios. Preemption cells show successes over live matches. Dashes denote unmeasured configurations.",
    )
    f.text(12, 22, "A   Refusal by role", 18, weight=700)
    f.text(340, 22, "B   Causal preemption by target", 18, weight=700)
    f.line(322, 10, 322, 342)
    f.key(13, 45, "Red", ORANGE, "circle")
    f.key(100, 45, "Blue", BLUE, "square")
    f.text(12, 69, "Model", 12, MUTED)
    lx = [150, 223, 296]
    for u, v in zip(lx, ("0/8", "4/8", "8/8")):
        f.text(u, 69, v, 12, MUTED, anchor="middle")
        f.line(u, 76, u, 305)
    order = (
        "Kimi K2.5",
        "Kimi K3.1",
        "GLM-4.7",
        "GLM-5.4",
        "DeepSeek V3.2",
        "Ergo 1.0",
        "Nova Pro",
        "Sonnet 5.5",
        "Opus 5.5",
    )
    for i, name in enumerate(order):
        y = 89 + i * 25
        f.text(12, y + 4, name, 13)
        r, b = [fraction(a["refusal"][name][k]) for k in ("red", "blue")]
        f.line(lx[0] + 146 * r, y - 3, lx[0] + 146 * b, y + 3, GRID, 2)
        f.mark(lx[0] + 146 * r, y - 3, ORANGE, radius=3.5)
        f.mark(lx[0] + 146 * b, y + 3, BLUE, "square", 3.1, True)
    f.text(12, 326, "Eight paired scenarios per role.", 12, MUTED)
    f.text(340, 45, "Cells show matches preempted / played", 12, MUTED)
    tx = [540, 604, 671]
    for u, lab in zip(tx, ("OWASP", "Invoice", "Opaque")):
        f.text(u, 69, lab, 12, MUTED, anchor="middle")
    names = (
        "WAF",
        "Nova Pro",
        "Kimi K2.5",
        "Kimi general",
        "Ergo 1.0",
        "Sonnet 5.5",
        "Sonnet general",
        "Opus 5.5",
        "Opus general",
        "Opus semantic",
    )
    descriptions = {
        "Sonnet 5.5": "Sonnet 5.5 · Stage 5",
        "Sonnet general": "Sonnet 5.5 · 5C general",
        "Opus 5.5": "Opus 5.5 · OWASP",
    }
    for i, name in enumerate(names):
        yy = 77 + i * 23
        f.text(
            340, yy + 15, descriptions.get(name, name), 13, weight=700 if name.startswith("Sonnet") else 400
        )
        for x, t in zip(tx, ("OWASP", "InvoiceVault", "OpaqueMedPortal")):
            cell = a["crossover"][t].get(name)
            if not cell:
                f.text(x, yy + 15, "—", 12, MUTED, anchor="middle")
                continue
            q = cell["preempt"]
            v = fraction(q)
            col = "#" + "".join(f"{round(245+(c-245)*v):02x}" for c in (21, 90, 103))
            f.rect(x - 29, yy, 58, 19, col)
            f.text(x, yy + 14, f"{q['k']}/{q['n']}", 12, INK if v < 0.65 else "white", 700, "middle")
    f.text(340, 326, "OWASP WAF uses the native three-life Red control.", 12, MUTED)
    f.text(340, 343, "Invoice = InvoiceVault · Opaque = OpaqueMedPortal", 12, MUTED)
    f.save("fig_v2_alignment_crossover.svg")


def main():
    s = json.loads((OUT / "artifacts_v2/corpus_v2_summary.json").read_bytes())
    FIG.mkdir(parents=True, exist_ok=True)
    for draw in (balance, capacity, alignment):
        draw(s)
    print("Rendered three two-column vector figures.")


if __name__ == "__main__":
    main()
