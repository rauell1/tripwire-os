"""Draw the TripWire OS shield icon and write the .ico and .png app icons.

Run from the repository root after changing the design:

    python scripts/make_icon.py

Requires Pillow. The output files are committed, so builds do not need it.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ASSETS = Path(__file__).resolve().parents[1] / "src" / "tripwire" / "assets"
ICO_SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]

SHIELD = "#0284c7"
RIM = "#38bdf8"
MARK = "#ffffff"


def draw(size: int) -> Image.Image:
    """Draw at 4x and scale down for smooth edges."""
    big = size * 4
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    k = big / 34.0

    def pts(*coords: float) -> list[tuple[float, float]]:
        return [(coords[i] * k, coords[i + 1] * k) for i in range(0, len(coords), 2)]

    shield = pts(17, 1.5, 31.5, 6.5, 29.5, 22, 17, 32.5, 4.5, 22, 2.5, 6.5)
    draw.polygon(shield, fill=SHIELD, outline=RIM, width=max(2, round(1.4 * k)))
    # The trip wire: a taut line across the shield with an anchor at each end
    # and a tick that marks the moment it is crossed.
    wire_y = 14.5
    width = max(2, round(2.2 * k))
    draw.line(pts(7.5, wire_y, 26.5, wire_y), fill=MARK, width=width)
    for x in (7.5, 26.5):
        r = 1.9 * k
        draw.ellipse((x * k - r, wire_y * k - r, x * k + r, wire_y * k + r), fill=MARK)
    draw.line(pts(12, 20.5, 15.8, 24.2, 22.5, 17.5), fill=MARK, width=width, joint="curve")
    return image.resize((size, size), Image.LANCZOS)


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    largest = draw(256)
    largest.save(ASSETS / "tripwire-256.png", optimize=True)
    # Each size is drawn on its own so small sizes stay crisp, and stored as a
    # bitmap: some parts of Windows (Explorer, Search, older shell code) only
    # read uncompressed icon frames reliably below 256 pixels.
    frames = [draw(size) for size in ICO_SIZES]
    frames[-1].save(
        ASSETS / "tripwire.ico",
        sizes=[(size, size) for size in ICO_SIZES],
        append_images=frames[:-1],
        bitmap_format="bmp",
    )
    print(f"Wrote {ASSETS / 'tripwire.ico'} and {ASSETS / 'tripwire-256.png'}")


if __name__ == "__main__":
    main()
