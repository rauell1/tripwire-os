"""A small QR code encoder with no dependencies.

Used for pairing a laptop with the Fleet Server and for the two-step sign-in
key. Byte mode, error correction level M, versions 1 to 15 (up to 412 bytes),
which covers every code TripWire shows.
"""

from __future__ import annotations

# Error correction codewords per block, then the (block count, data codewords
# per block) groups, for level M.
_BLOCKS_M = {
    1: (10, [(1, 16)]),
    2: (16, [(1, 28)]),
    3: (26, [(1, 44)]),
    4: (18, [(2, 32)]),
    5: (24, [(2, 43)]),
    6: (16, [(4, 27)]),
    7: (18, [(4, 31)]),
    8: (22, [(2, 38), (2, 39)]),
    9: (22, [(3, 36), (2, 37)]),
    10: (26, [(4, 43), (1, 44)]),
    11: (30, [(1, 50), (4, 51)]),
    12: (22, [(6, 36), (2, 37)]),
    13: (22, [(8, 37), (1, 38)]),
    14: (24, [(4, 40), (5, 41)]),
    15: (24, [(5, 41), (5, 42)]),
}

_ALIGNMENT = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
    9: [6, 26, 46], 10: [6, 28, 50], 11: [6, 30, 54], 12: [6, 32, 58], 13: [6, 34, 62], 14: [6, 26, 46, 66],
    15: [6, 26, 48, 70],
}

_REMAINDER_BITS = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0, 12: 0, 13: 0, 14: 3, 15: 3}

_EC_LEVEL_M_BITS = 0  # format bits for level M


def _gf_multiply(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z & 0xFF


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_multiply(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_multiply(root, 0x02)
    return result


def _rs_remainder(data: list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_multiply(coef, factor)
    return result


def _data_capacity(version: int) -> int:
    _, groups = _BLOCKS_M[version]
    return sum(count * size for count, size in groups)


def _choose_version(length: int) -> int:
    for version in _BLOCKS_M:
        count_bits = 8 if version < 10 else 16
        if 4 + count_bits + 8 * length <= _data_capacity(version) * 8:
            return version
    raise ValueError("Text is too long for a QR code.")


def _codewords(payload: bytes, version: int) -> list[int]:
    count_bits = 8 if version < 10 else 16
    bits: list[int] = []

    def put(value: int, width: int) -> None:
        bits.extend((value >> i) & 1 for i in reversed(range(width)))

    put(0b0100, 4)
    put(len(payload), count_bits)
    for byte in payload:
        put(byte, 8)
    capacity = _data_capacity(version) * 8
    put(0, min(4, capacity - len(bits)))
    put(0, (-len(bits)) % 8)
    data = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(data) < _data_capacity(version):
        data.append(pad)
        pad ^= 0xEC ^ 0x11

    ec_len, groups = _BLOCKS_M[version]
    divisor = _rs_divisor(ec_len)
    blocks: list[list[int]] = []
    ecs: list[list[int]] = []
    offset = 0
    for count, size in groups:
        for _ in range(count):
            block = data[offset:offset + size]
            offset += size
            blocks.append(block)
            ecs.append(_rs_remainder(block, divisor))
    out: list[int] = []
    for i in range(max(len(b) for b in blocks)):
        out.extend(block[i] for block in blocks if i < len(block))
    for i in range(ec_len):
        out.extend(ec[i] for ec in ecs)
    return out


class QRCode:
    """A finished QR code: ``modules[y][x]`` is True for a dark square."""

    def __init__(self, text: str | bytes) -> None:
        payload = text.encode("utf-8") if isinstance(text, str) else bytes(text)
        self.version = _choose_version(len(payload))
        self.size = self.version * 4 + 17
        size = self.size
        self.modules = [[False] * size for _ in range(size)]
        self._function = [[False] * size for _ in range(size)]
        self._draw_function_patterns()
        self._draw_codewords(_codewords(payload, self.version))
        best_mask, best_score = 0, None
        for mask in range(8):
            self._apply_mask(mask)
            self._draw_format_bits(mask)
            score = self._penalty()
            if best_score is None or score < best_score:
                best_mask, best_score = mask, score
            self._apply_mask(mask)  # XOR again to undo
        self._apply_mask(best_mask)
        self._draw_format_bits(best_mask)
        self.mask = best_mask

    # Function patterns -------------------------------------------------
    def _set_function(self, x: int, y: int, dark: bool) -> None:
        self.modules[y][x] = dark
        self._function[y][x] = True

    def _draw_function_patterns(self) -> None:
        size = self.size
        for i in range(size):
            self._set_function(6, i, i % 2 == 0)
            self._set_function(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < size and 0 <= y < size:
                        self._set_function(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        positions = _ALIGNMENT[self.version]
        last = len(positions) - 1
        for i, cx in enumerate(positions):
            for j, cy in enumerate(positions):
                if (i == 0 and j == 0) or (i == 0 and j == last) or (i == last and j == 0):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self._set_function(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
        self._draw_format_bits(0)
        if self.version >= 7:
            rem = self.version
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.version << 12 | rem
            for i in range(18):
                bit = bool((bits >> i) & 1)
                a, b = size - 11 + i % 3, i // 3
                self._set_function(a, b, bit)
                self._set_function(b, a, bit)

    def _draw_format_bits(self, mask: int) -> None:
        data = _EC_LEVEL_M_BITS << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412

        def bit(i: int) -> bool:
            return bool((bits >> i) & 1)

        size = self.size
        for i in range(6):
            self._set_function(8, i, bit(i))
        self._set_function(8, 7, bit(6))
        self._set_function(8, 8, bit(7))
        self._set_function(7, 8, bit(8))
        for i in range(9, 15):
            self._set_function(14 - i, 8, bit(i))
        for i in range(8):
            self._set_function(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self._set_function(8, size - 15 + i, bit(i))
        self._set_function(8, size - 8, True)

    # Data ----------------------------------------------------------------
    def _draw_codewords(self, codewords: list[int]) -> None:
        size = self.size
        total_bits = len(codewords) * 8 + _REMAINDER_BITS[self.version]
        index = 0
        right = size - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(size):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = size - 1 - vert if upward else vert
                    if not self._function[y][x] and index < total_bits:
                        if index < len(codewords) * 8:
                            self.modules[y][x] = bool((codewords[index >> 3] >> (7 - (index & 7))) & 1)
                        index += 1
            right -= 2

    def _apply_mask(self, mask: int) -> None:
        tests = (
            lambda x, y: (x + y) % 2 == 0,
            lambda x, y: y % 2 == 0,
            lambda x, y: x % 3 == 0,
            lambda x, y: (x + y) % 3 == 0,
            lambda x, y: (x // 3 + y // 2) % 2 == 0,
            lambda x, y: x * y % 2 + x * y % 3 == 0,
            lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
            lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
        )
        test = tests[mask]
        for y in range(self.size):
            for x in range(self.size):
                if not self._function[y][x] and test(x, y):
                    self.modules[y][x] = not self.modules[y][x]

    def _penalty(self) -> int:
        size, m = self.size, self.modules
        score = 0
        for lines in (m, [list(col) for col in zip(*m)]):
            for line in lines:
                run, colour = 0, None
                for value in line:
                    if value == colour:
                        run += 1
                    else:
                        if run >= 5:
                            score += run - 2
                        colour, run = value, 1
                if run >= 5:
                    score += run - 2
        for y in range(size - 1):
            for x in range(size - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    score += 3
        dark = sum(sum(row) for row in m)
        score += abs(dark * 20 - size * size * 10) // (size * size) * 10
        return score

    # Output ----------------------------------------------------------------
    def to_svg(self, border: int = 4, scale: int = 6) -> str:
        """A black-on-white SVG, scaled with the page."""
        full = self.size + border * 2
        parts = []
        for y, row in enumerate(self.modules):
            for x, dark in enumerate(row):
                if dark:
                    parts.append(f"M{x + border},{y + border}h1v1h-1z")
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {full} {full}" width="{full * scale}" '
            f'height="{full * scale}" shape-rendering="crispEdges" role="img" aria-label="QR code">'
            f'<rect width="100%" height="100%" fill="#ffffff"/><path d="{"".join(parts)}" fill="#000000"/></svg>'
        )

    def to_text(self) -> str:
        """Block characters for a terminal, two rows per line."""
        border = 2
        size = self.size + border * 2

        # Terminals print light text on a dark background, so the light
        # squares are the ones drawn.
        def dark(x: int, y: int) -> bool:
            x, y = x - border, y - border
            return not (0 <= x < self.size and 0 <= y < self.size and self.modules[y][x])

        lines = []
        for y in range(0, size, 2):
            line = []
            for x in range(size):
                top, bottom = dark(x, y), dark(x, y + 1)
                line.append("█" if top and bottom else "▀" if top else "▄" if bottom else " ")
            lines.append("".join(line))
        return "\n".join(lines)


def qr_svg(text: str) -> str:
    return QRCode(text).to_svg()


def scan_qr_with_webcam(device_index: int = 0, *, timeout: float = 30.0,
                        should_stop=lambda: False) -> tuple[str | None, str]:
    """Read a QR code held up to the webcam. Needs the optional camera package (OpenCV)."""
    import time

    try:
        import cv2  # type: ignore[import-not-found]
    except ImportError:
        return None, "The webcam scanner needs the camera add-on (OpenCV). Type the pairing code instead."
    capture = cv2.VideoCapture(device_index)
    if not capture or not capture.isOpened():
        return None, "Could not open the webcam. Is another app using it?"
    detectors = [cv2.QRCodeDetector()]
    if hasattr(cv2, "QRCodeDetectorAruco"):
        detectors.append(cv2.QRCodeDetectorAruco())
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline and not should_stop():
            ok, frame = capture.read()
            if not ok or frame is None:
                time.sleep(0.1)
                continue
            for detector in detectors:
                try:
                    text, _points, _ = detector.detectAndDecode(frame)
                except cv2.error:
                    continue
                if text:
                    return text, "QR code read."
    finally:
        capture.release()
    return None, "No QR code was seen. Hold the phone closer and keep it still, or type the code."


def webcam_scanner_available() -> bool:
    import importlib.util

    return importlib.util.find_spec("cv2") is not None
