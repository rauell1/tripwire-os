"""Evidence export to CSV and to a simple PDF report, with no third party packages."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Sequence

# A4 landscape, in PDF points.
PAGE_WIDTH = 842
PAGE_HEIGHT = 595
MARGIN = 36
FONT_SIZE = 7.5
LINE_HEIGHT = 11
CHAR_WIDTH = FONT_SIZE * 0.6  # Courier is fixed width: 600/1000 em.


def write_csv(path: Path | str, headers: Sequence[str], rows: Sequence[Sequence[str]]) -> int:
    """Write rows as UTF-8 CSV (with a BOM so Excel reads accents). Returns the row count."""
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(list(headers))
        for row in rows:
            writer.writerow([_csv_safe(str(cell)) for cell in row])
    return len(rows)


def _csv_safe(value: str) -> str:
    """Stop spreadsheet apps treating a cell as a formula."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def _pdf_text(value: str) -> str:
    data = value.encode("latin-1", "replace").decode("latin-1")
    return data.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _fit(value: str, width: int) -> str:
    text = " ".join(str(value).split())
    if len(text) <= width:
        return text.ljust(width)
    return text[: max(0, width - 3)] + "..." if width > 3 else text[:width]


def column_widths(headers: Sequence[str], rows: Sequence[Sequence[str]], total: int) -> list[int]:
    """Share ``total`` characters between columns by content length, 6 chars minimum."""
    count = len(headers)
    gaps = 2 * (count - 1)
    natural = [len(str(header)) for header in headers]
    for row in rows:
        for index, cell in enumerate(row[:count]):
            natural[index] = max(natural[index], len(" ".join(str(cell).split())))
    available = max(count * 6, total - gaps)
    if sum(natural) <= available:
        return natural
    widths = [6] * count
    spare = available - sum(widths)
    extra = [max(0, width - 6) for width in natural]
    extra_total = sum(extra) or 1
    for index in range(count):
        widths[index] += int(spare * extra[index] / extra_total)
    return widths


def write_pdf(path: Path | str, title: str, subtitle: str, headers: Sequence[str],
              rows: Sequence[Sequence[str]]) -> int:
    """Write a black and white table report. Returns the number of pages."""
    chars = int((PAGE_WIDTH - 2 * MARGIN) / CHAR_WIDTH)
    widths = column_widths(headers, rows, chars)

    def line(cells: Sequence[str]) -> str:
        return "  ".join(_fit(str(cell), widths[index]) for index, cell in enumerate(cells[: len(widths)])).rstrip()

    top = PAGE_HEIGHT - MARGIN
    body_top = top - 44
    per_page = max(1, int((body_top - MARGIN - 14) // LINE_HEIGHT))
    chunks = [rows[start:start + per_page] for start in range(0, len(rows), per_page)] or [[]]
    rule = "-" * min(chars, sum(widths) + 2 * (len(widths) - 1))

    streams: list[bytes] = []
    for page_number, chunk in enumerate(chunks, start=1):
        ops = ["BT", f"/F2 13 Tf {MARGIN} {top - 12} Td ({_pdf_text(title)}) Tj", "ET",
               "BT", f"/F1 8 Tf {MARGIN} {top - 26} Td ({_pdf_text(subtitle)}) Tj", "ET",
               "BT", f"/F2 {FONT_SIZE} Tf {MARGIN} {body_top} Td ({_pdf_text(line(headers))}) Tj", "ET",
               "BT", f"/F1 {FONT_SIZE} Tf {MARGIN} {body_top - 8} Td ({_pdf_text(rule)}) Tj", "ET",
               "BT", f"/F1 {FONT_SIZE} Tf {LINE_HEIGHT} TL {MARGIN} {body_top - 8 - LINE_HEIGHT} Td"]
        for index, row in enumerate(chunk):
            ops.append(("" if index == 0 else "T* ") + f"({_pdf_text(line(row))}) Tj")
        if not chunk:
            ops.append("(No events in this date range.) Tj")
        ops.append("ET")
        footer = f"Page {page_number} of {len(chunks)}"
        ops += ["BT", f"/F1 7 Tf {PAGE_WIDTH - MARGIN - len(footer) * 4.2:.1f} {MARGIN - 14} Td ({footer}) Tj", "ET"]
        streams.append("\n".join(ops).encode("latin-1"))

    # Objects: 1 catalog, 2 pages, 3 Courier, 4 Courier-Bold, then a page and its content per page.
    objects: list[bytes] = [b"", b"", b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
                            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>"]
    kids: list[str] = []
    for stream in streams:
        page_id = len(objects) + 1
        kids.append(f"{page_id} 0 R")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {page_id + 1} 0 R >>".encode("ascii"))
        objects.append(b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream")
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>".encode("ascii")

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(output))
        output += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref = len(output)
    output += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii")
    for offset in offsets:
        output += f"{offset:010d} 00000 n \n".encode("ascii")
    output += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii")
    Path(path).write_bytes(bytes(output))
    return len(chunks)
