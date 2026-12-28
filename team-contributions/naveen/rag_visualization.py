"""Generate offline PNG charts from a comparison JSON report using the stdlib."""

import argparse
import json
import struct
import zlib
from pathlib import Path

from rag_evaluation import METRIC_NAMES


# Five-column, seven-row bitmap glyphs for chart labels.
GLYPHS = {
    "A":"0E11111F111111", "B":"1E11111E11111E", "C":"0F10101010100F",
    "D":"1E11111111111E", "E":"1F10101E10101F", "F":"1F10101E101010",
    "G":"0F10101711110F", "H":"1111111F111111", "I":"1F04040404041F",
    "J":"0702020212120C", "K":"11121418141211", "L":"1010101010101F",
    "M":"111B1515111111", "N":"11191513111111", "O":"0E11111111110E",
    "P":"1E11111E101010", "Q":"0E11111115120D", "R":"1E11111E141211",
    "S":"0F10100E01011E", "T":"1F040404040404", "U":"1111111111110E",
    "V":"11111111110A04", "W":"11111115151B11", "X":"11110A040A1111",
    "Y":"11110A04040404", "Z":"1F01020408101F",
    "0":"0E11131519110E", "1":"040C040404040E", "2":"0E11010204081F",
    "3":"1E01010601011E", "4":"02060A121F0202", "5":"1F10101E01011E",
    "6":"0E10101E11110E", "7":"1F010204080808", "8":"0E11110E11110E",
    "9":"0E11110F01010E", ".":"00000000000C0C", "-":"0000001F000000",
    "/":"01010204081010", ":":"000C0C000C0C00", "@":"0E11171517100E",
    "_":"0000000000001F", " ":"00000000000000",
}
COLORS = [(45, 104, 185), (21, 141, 108), (180, 100, 40), (130, 80, 170)]
INK = (30, 42, 58)


class Canvas:
    def __init__(self, width, height):
        self.width, self.height = width, height
        self.pixels = bytearray(bytes((248, 250, 252)) * width * height)

    def rect(self, x, y, width, height, color):
        x0, x1 = max(0, x), min(self.width, x + width)
        if x1 <= x0:
            return
        line = bytes(color) * (x1 - x0)
        for yy in range(max(0, y), min(self.height, y + height)):
            offset = (yy * self.width + x0) * 3
            self.pixels[offset:offset + len(line)] = line

    def label(self, x, y, text, scale=2, color=INK):
        for char in str(text).upper():
            glyph = GLYPHS.get(char, GLYPHS[" "])
            for row in range(7):
                bits = int(glyph[row * 2:row * 2 + 2], 16)
                for col in range(5):
                    if bits & (1 << (4 - col)):
                        self.rect(x + col * scale, y + row * scale, scale, scale, color)
            x += 6 * scale

    def save(self, path):
        def chunk(kind, payload):
            return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)

        stride = self.width * 3
        raw = b"".join(b"\x00" + self.pixels[y * stride:(y + 1) * stride] for y in range(self.height))
        content = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.width, self.height, 8, 2, 0, 0, 0))
        content += chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
        path.write_bytes(content)


def bar_chart(path, title, categories, methods, values, maximum=1):
    width = 920
    group_height = 26 * len(methods) + 24
    canvas = Canvas(width, 110 + group_height * len(categories))
    canvas.label(22, 18, title, 3)
    for i, method in enumerate(methods):
        x = 24 + i * 180
        canvas.rect(x, 57, 16, 16, COLORS[i % len(COLORS)])
        canvas.label(x + 23, 58, method)
    for j, category in enumerate(categories):
        y = 94 + j * group_height
        canvas.label(20, y + 3, category, 2)
        for i, method in enumerate(methods):
            value = values[method].get(category)
            yy = y + i * 26
            canvas.rect(290, yy, 480, 17, (226, 232, 240))
            if value is not None:
                canvas.rect(290, yy, round(480 * min(1, max(0, value / maximum))), 17, COLORS[i % len(COLORS)])
            canvas.label(785, yy + 1, "N/A" if value is None else f"{value:.3f}")
    canvas.save(path)


def generate_charts(report, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    methods = list(report["methods"])
    metrics = {m: report["methods"][m]["metrics"] for m in methods}
    for metric, name, title in (
        ("precision_at_k", "precision_comparison.png", "PRECISION AT K"),
        ("recall_at_k", "recall_comparison.png", "RECALL AT K"),
    ):
        bar_chart(output_dir / name, f"{title} / K={report['k']}", [metric], methods, metrics)
    # Use short display names while retaining the exact metric keys in the report.
    labels = ["PRECISION", "RECALL", "HIT RATE", "F1", "NDCG", "MRR AT K", "MRR", "MAP"]
    display = {m: dict(zip(labels, (metrics[m][key] for key in METRIC_NAMES))) for m in methods}
    bar_chart(output_dir / "metric_summary.png", "OVERALL METRIC SUMMARY", labels, methods, display)
    counts = {m: {label: report["methods"][m][key] for label, key in (
        ("MISSED AT K", "answerable_missed_at_k"), ("ABSENT RETURNED", "unanswerable_returned"),
        ("ABSENT ABSTAINED", "unanswerable_abstained"))} for m in methods}
    categories = ["MISSED AT K", "ABSENT RETURNED", "ABSENT ABSTAINED"]
    maximum = max(1, max(value for row in counts.values() for value in row.values()))
    bar_chart(output_dir / "retrieval_diagnostics.png", "RETRIEVAL DIAGNOSTICS", categories, methods, counts, maximum)
    ranks = {m: {row["question_id"]: row["reciprocal_rank"] for row in report["methods"][m]["queries"]
                 if row["answer_present"]} for m in methods}
    question_ids = list(ranks[methods[0]]) if methods else []
    bar_chart(output_dir / "performance_comparison.png", "RECIPROCAL RANK BY QUESTION", question_ids, methods, ranks)


def main():
    base = Path(__file__).parent / "outputs"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=base / "evaluation_report.json")
    parser.add_argument("--output-dir", type=Path, default=base)
    args = parser.parse_args()
    try:
        generate_charts(json.loads(args.report.read_text(encoding="utf-8")), args.output_dir)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    print(f"Charts saved to {args.output_dir}")


if __name__ == "__main__":
    main()
