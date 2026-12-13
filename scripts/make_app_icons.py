"""Draw the TripWire shield for the Fleet Console app and the Android app.

Usage:
    python scripts/make_app_icons.py src/tripwire/server/static android/app/src/main/res

The first folder gets the web app icons. The second, optional, gets the
Android launcher icon and the small white notification icon.
"""
import sys
from pathlib import Path
from PIL import Image, ImageDraw

OUTER, INNER, WHITE, BG = (56, 189, 248), (7, 132, 201), (255, 255, 255), (11, 16, 32)

def shield(size, scale_in=1.0, bg=None, mono=False):
    S = size * 4
    im = Image.new("RGBA", (S, S), bg + (255,) if bg else (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    k = S / 256 * scale_in
    o = (S - 256 * k) / 2
    P = lambda pts: [(o + x * k, o + y * k) for x, y in pts]
    outer = [(128, 12), (240, 52), (240, 150), (128, 246), (16, 150), (16, 52)]
    inner = [(128, 26), (226, 62), (226, 144), (128, 230), (30, 144), (30, 62)]
    if mono:
        d.polygon(P(outer), fill=WHITE + (255,))
        cut = (0, 0, 0, 0)
        d.line(P([(58, 104), (198, 104)]), fill=cut, width=int(14 * k))
        for cx in (58, 198):
            d.ellipse([o + (cx - 13) * k, o + 91 * k, o + (cx + 13) * k, o + 117 * k], fill=cut)
        d.line(P([(92, 150), (122, 180), (172, 128)]), fill=cut, width=int(18 * k), joint="curve")
    else:
        d.polygon(P(outer), fill=OUTER + (255,))
        d.polygon(P(inner), fill=INNER + (255,))
        d.line(P([(58, 104), (198, 104)]), fill=WHITE, width=int(12 * k))
        for cx in (58, 198):
            d.ellipse([o + (cx - 12) * k, o + 92 * k, o + (cx + 12) * k, o + 116 * k], fill=WHITE)
        d.line(P([(92, 150), (122, 180), (172, 128)]), fill=WHITE, width=int(16 * k), joint="curve")
    return im.resize((size, size), Image.LANCZOS)

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
shield(192, 0.92).save(out / "icon-192.png", optimize=True)
shield(512, 0.92).save(out / "icon-512.png", optimize=True)
shield(512, 0.62, bg=BG).save(out / "maskable-512.png", optimize=True)
shield(180, 0.80, bg=BG).convert("RGB").save(out / "apple-touch-180.png", optimize=True)
shield(96, 0.95, mono=True).save(out / "badge-96.png", optimize=True)
if len(sys.argv) > 2:  # Android launcher and notification icons
    res = Path(sys.argv[2])
    for name, px in {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}.items():
        folder = res / f"mipmap-{name}"; folder.mkdir(parents=True, exist_ok=True)
        shield(px, 0.70, bg=BG).save(folder / "ic_launcher.png", optimize=True)
    for name, px in {"mdpi": 24, "hdpi": 36, "xhdpi": 48, "xxhdpi": 72, "xxxhdpi": 96}.items():
        folder = res / f"drawable-{name}"; folder.mkdir(parents=True, exist_ok=True)
        shield(px, 0.95, mono=True).save(folder / "ic_notification.png", optimize=True)
