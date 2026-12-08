"""Small reusable Tk widgets: drawn navigation icons and a scrollable page."""

from __future__ import annotations

import math
import sys
import tkinter as tk
from tkinter import ttk


def draw_nav_icon(canvas: tk.Canvas, key: str, color: str, size: int) -> None:
    """Draw a simple line icon for a sidebar page on ``canvas``.

    Icons are drawn from shapes rather than font glyphs, so they look the same
    on every OS and scale with the display.
    """
    canvas.delete("all")
    s = size / 18.0
    w = max(1, round(1.6 * s))

    def p(*coords: float) -> list[float]:
        return [c * s for c in coords]

    if key == "overview":  # house
        canvas.create_line(*p(2, 9, 9, 3, 16, 9), fill=color, width=w, capstyle="round", joinstyle="round")
        canvas.create_line(*p(4, 8, 4, 15, 14, 15, 14, 8), fill=color, width=w, joinstyle="round")
        canvas.create_line(*p(8, 15, 8, 11, 10, 11, 10, 15), fill=color, width=w)
    elif key == "rules":  # sliders
        for y, knob in ((4, 12), (9, 6), (14, 10)):
            canvas.create_line(*p(2, y, 16, y), fill=color, width=w, capstyle="round")
            r = 2.0
            canvas.create_oval(*p(knob - r, y - r, knob + r, y + r), fill=canvas["bg"], outline=color, width=w)
    elif key == "storage":  # external drive
        canvas.create_rectangle(*p(2, 5, 16, 13), outline=color, width=w)
        canvas.create_line(*p(5, 9, 10, 9), fill=color, width=w, capstyle="round")
        canvas.create_oval(*p(12, 8, 14, 10), fill=color, outline=color)
    elif key == "evidence":  # list with bullets
        for y in (4, 9, 14):
            canvas.create_rectangle(*p(2, y - 1, 4, y + 1), fill=color, outline=color)
            canvas.create_line(*p(7, y, 16, y), fill=color, width=w, capstyle="round")
    elif key == "protection":  # shield with tick
        canvas.create_polygon(*p(9, 2, 15, 4.5, 14, 11, 9, 16, 4, 11, 3, 4.5), fill="", outline=color, width=w, joinstyle="round")
        canvas.create_line(*p(6.2, 9, 8.3, 11, 12, 6.8), fill=color, width=w, capstyle="round", joinstyle="round")
    elif key == "updates":  # circular arrow
        canvas.create_arc(*p(3, 3, 15, 15), start=40, extent=280, style="arc", outline=color, width=w)
        canvas.create_polygon(*p(15.5, 2.5, 15.5, 8, 10.5, 6.5), fill=color, outline=color)
    elif key == "settings":  # gear: ring with eight teeth
        for index in range(8):
            angle = index * math.pi / 4
            x1, y1 = 9 + 5.2 * math.cos(angle), 9 + 5.2 * math.sin(angle)
            x2, y2 = 9 + 7.6 * math.cos(angle), 9 + 7.6 * math.sin(angle)
            canvas.create_line(*p(x1, y1, x2, y2), fill=color, width=max(2, round(2.2 * s)), capstyle="round")
        canvas.create_oval(*p(3.8, 3.8, 14.2, 14.2), outline=color, width=w)
        canvas.create_oval(*p(7, 7, 11, 11), outline=color, width=w)
    else:
        canvas.create_oval(*p(5, 5, 13, 13), outline=color, width=w)


class ScrollablePage(ttk.Frame):
    """A page whose content scrolls vertically when the window is too short.

    Put child widgets in :attr:`body`. The mouse wheel scrolls the page only
    while the pointer is over it.
    """

    def __init__(self, parent: tk.Misc, background: str, style: str = "Page.TFrame") -> None:
        super().__init__(parent, style=style)
        self.canvas = tk.Canvas(self, bg=background, highlightthickness=0, borderwidth=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.body = ttk.Frame(self.canvas, style=style)
        self._window = self.canvas.create_window(0, 0, window=self.body, anchor="nw")
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.body.bind("<Configure>", self._on_body_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self.bind("<Enter>", self._bind_wheel)
        self.bind("<Leave>", self._unbind_wheel)

    def _on_body_configure(self, _event: tk.Event) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        self._update_scrollbar()

    def _on_canvas_configure(self, event: tk.Event) -> None:
        self.canvas.itemconfigure(self._window, width=event.width)
        self._update_scrollbar()

    def _update_scrollbar(self) -> None:
        needed = self.body.winfo_reqheight() > self.canvas.winfo_height() > 1
        if needed and not self.scrollbar.winfo_ismapped():
            self.scrollbar.pack(side="right", fill="y", before=self.canvas)
        elif not needed and self.scrollbar.winfo_ismapped():
            self.scrollbar.pack_forget()
            self.canvas.yview_moveto(0)

    def _bind_wheel(self, _event: tk.Event) -> None:
        if sys.platform.startswith("linux"):
            self.bind_all("<Button-4>", self._on_wheel_linux, add="+")
            self.bind_all("<Button-5>", self._on_wheel_linux, add="+")
        else:
            self.bind_all("<MouseWheel>", self._on_wheel, add="+")

    def _unbind_wheel(self, _event: tk.Event) -> None:
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.unbind_all(sequence)

    def _scroll(self, units: int) -> None:
        if self.scrollbar.winfo_ismapped():
            self.canvas.yview_scroll(units, "units")

    def _on_wheel(self, event: tk.Event) -> None:
        delta = event.delta if sys.platform == "darwin" else event.delta // 120
        self._scroll(-delta)

    def _on_wheel_linux(self, event: tk.Event) -> None:
        self._scroll(-1 if event.num == 4 else 1)
