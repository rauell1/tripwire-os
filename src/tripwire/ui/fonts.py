"""Font families and sizes for the desktop app.

Sizes pass through a zoom factor so the Text size and Layout settings can
make everything bigger or tighter in one place.
"""

from __future__ import annotations

import sys
import tkinter as tk

_FONTS: dict[str, str] = {"ui": "Segoe UI", "mono": "Consolas"}


def init_fonts(root: tk.Misc) -> None:
    """Choose the UI and monospace font families for this OS."""
    if sys.platform == "win32":
        _FONTS.update(ui="Segoe UI", mono="Consolas")
        return
    from tkinter import font as tkfont

    try:
        _FONTS["ui"] = tkfont.nametofont("TkDefaultFont", root=root).actual("family")
        _FONTS["mono"] = tkfont.nametofont("TkFixedFont", root=root).actual("family")
    except (tk.TclError, TypeError):
        pass


_FONT_ZOOM = [1.0]


def set_font_zoom(zoom: float) -> None:
    """Scale every font F() and M() hand out (text size and compact settings)."""
    _FONT_ZOOM[0] = zoom


def _zoomed(size: int) -> int:
    return max(7, int(round(size * _FONT_ZOOM[0])))


def F(size: int, weight: str = "normal") -> tuple[str, int, str]:
    """UI font tuple."""
    return (_FONTS["ui"], _zoomed(size), weight)


def M(size: int) -> tuple[str, int]:
    """Monospace font tuple."""
    return (_FONTS["mono"], _zoomed(size))
