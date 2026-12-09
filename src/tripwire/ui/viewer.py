"""Full-size evidence photo viewer with Previous and Next."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import ttk
from typing import Any, Callable

from .fonts import F


class PhotoViewer(tk.Toplevel):
    """Shows one photo at a time from ``items``, a list of event records with photos."""

    def __init__(self, app: Any, items: list[dict[str, Any]], index: int,
                 describe: Callable[[dict[str, Any]], str],
                 resolve: Callable[[dict[str, Any]], Path | None]) -> None:
        super().__init__(app.root)
        self.app = app
        self.p = app.p
        self.items = items
        self.index = max(0, min(index, len(items) - 1))
        self.describe = describe
        self.resolve = resolve
        self._photo = None
        self._source = None
        self._resize_job: str | None = None
        self.title("Evidence photo")
        self.configure(bg=self.p.bg)
        self.transient(app.root)
        width, height = app.px(820), app.px(620)
        self.geometry(f"{width}x{height}")
        self.minsize(app.px(480), app.px(380))

        header = tk.Frame(self, bg=self.p.bg)
        header.pack(fill="x", padx=app.px(16), pady=(app.px(12), app.px(6)))
        self.caption = tk.Label(header, bg=self.p.bg, fg=self.p.text, font=F(11, "bold"), anchor="w")
        self.caption.pack(side="left", fill="x", expand=True)
        self.position = tk.Label(header, bg=self.p.bg, fg=self.p.text_muted, font=F(9))
        self.position.pack(side="right")

        footer = tk.Frame(self, bg=self.p.bg)
        footer.pack(side="bottom", fill="x", padx=app.px(16), pady=(app.px(6), app.px(12)))
        self.prev_button = ttk.Button(footer, text="← Previous", command=self.previous)
        self.prev_button.pack(side="left")
        self.next_button = ttk.Button(footer, text="Next →", command=self.next)
        self.next_button.pack(side="left", padx=(app.px(8), 0))
        ttk.Button(footer, text="Close", command=self.destroy).pack(side="right")
        ttk.Button(footer, text="Open in photo app", command=self._open_external).pack(side="right", padx=(0, app.px(8)))
        tk.Label(footer, text="Use the arrow keys to move between photos", bg=self.p.bg, fg=self.p.text_subtle,
                 font=F(9)).pack(side="left", padx=app.px(14))

        self.canvas = tk.Label(self, bg=self.p.surface_alt, fg=self.p.text_subtle, font=F(10),
                               highlightthickness=1, highlightbackground=self.p.border)
        self.canvas.pack(fill="both", expand=True, padx=app.px(16))
        self.canvas.bind("<Configure>", self._on_resize)
        for key, action in (("<Left>", self.previous), ("<Right>", self.next), ("<Prior>", self.previous),
                            ("<Next>", self.next), ("<Escape>", self.destroy)):
            self.bind(key, lambda _e, run=action: run())
        self._load()
        app._center_dialog(self)
        self.focus_set()

    def previous(self) -> None:
        if self.index > 0:
            self.index -= 1
            self._load()

    def next(self) -> None:
        if self.index < len(self.items) - 1:
            self.index += 1
            self._load()

    def _open_external(self) -> None:
        path = self.resolve(self.items[self.index])
        if path:
            self.app._open_path(path)

    def _load(self) -> None:
        record = self.items[self.index]
        path = self.resolve(record)
        self.caption.configure(text=self.describe(record))
        self.position.configure(text=f"Photo {self.index + 1} of {len(self.items)}")
        self.prev_button.state(["!disabled"] if self.index > 0 else ["disabled"])
        self.next_button.state(["!disabled"] if self.index < len(self.items) - 1 else ["disabled"])
        try:
            from PIL import Image  # type: ignore[import-not-found]

            if path is None:
                raise FileNotFoundError("The photo file is not available right now (is the USB drive connected?).")
            with Image.open(path) as image:
                image.load()
                self._source = image.copy()
        except Exception as exc:  # missing Pillow, unreadable or removed file
            self._source = None
            self._photo = None
            self.canvas.configure(image="", text=f"Could not show this photo here.\n\n{exc}")
            return
        self._render()

    def _on_resize(self, _event=None) -> None:
        if self._resize_job:
            self.after_cancel(self._resize_job)
        self._resize_job = self.after(80, self._render)

    def _render(self) -> None:
        self._resize_job = None
        if self._source is None or not self.winfo_exists():
            return
        from PIL import ImageTk  # type: ignore[import-not-found]

        width = max(50, self.canvas.winfo_width() - 8)
        height = max(50, self.canvas.winfo_height() - 8)
        image = self._source.copy()
        scale = min(width / image.width, height / image.height, 1.0 if image.width > 320 else 2.0)
        size = (max(1, int(image.width * scale)), max(1, int(image.height * scale)))
        if size != image.size:
            image = image.resize(size)
        self._photo = ImageTk.PhotoImage(image)
        self.canvas.configure(image=self._photo, text="")
