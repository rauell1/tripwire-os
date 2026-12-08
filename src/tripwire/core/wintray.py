"""A Windows notification-area (system tray) icon using only ctypes.

Used by the desktop app to keep running in the notification area, and by the
background agent to show desktop alerts as notifications. It runs its own
hidden window and message loop on a background thread; callbacks run on that
thread, so callers hand work to their own thread (Tk's ``after``).
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from typing import Callable

MenuItem = tuple[str, Callable[[], None], bool] | None  # (label, action, enabled) or a separator


def tray_supported() -> bool:
    return sys.platform == "win32"


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT), ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON), ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR), ("hIconSm", wintypes.HICON),
        ]

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT), ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON), ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD), ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", GUID), ("hBalloonIcon", wintypes.HICON),
        ]

    def _proto(dll, name, restype, *argtypes):
        func = getattr(dll, name)
        func.restype = restype
        func.argtypes = argtypes
        return func

    RegisterClassExW = _proto(_user32, "RegisterClassExW", wintypes.ATOM, ctypes.POINTER(WNDCLASSEXW))
    UnregisterClassW = _proto(_user32, "UnregisterClassW", wintypes.BOOL, wintypes.LPCWSTR, wintypes.HINSTANCE)
    CreateWindowExW = _proto(_user32, "CreateWindowExW", wintypes.HWND, wintypes.DWORD, wintypes.LPCWSTR,
                             wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                             wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID)
    DestroyWindow = _proto(_user32, "DestroyWindow", wintypes.BOOL, wintypes.HWND)
    DefWindowProcW = _proto(_user32, "DefWindowProcW", LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                            wintypes.LPARAM)
    GetMessageW = _proto(_user32, "GetMessageW", wintypes.BOOL, ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                         wintypes.UINT, wintypes.UINT)
    TranslateMessage = _proto(_user32, "TranslateMessage", wintypes.BOOL, ctypes.POINTER(wintypes.MSG))
    DispatchMessageW = _proto(_user32, "DispatchMessageW", LRESULT, ctypes.POINTER(wintypes.MSG))
    PostMessageW = _proto(_user32, "PostMessageW", wintypes.BOOL, wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                          wintypes.LPARAM)
    PostQuitMessage = _proto(_user32, "PostQuitMessage", None, ctypes.c_int)
    RegisterWindowMessageW = _proto(_user32, "RegisterWindowMessageW", wintypes.UINT, wintypes.LPCWSTR)
    LoadImageW = _proto(_user32, "LoadImageW", wintypes.HANDLE, wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                        ctypes.c_int, ctypes.c_int, wintypes.UINT)
    LoadIconW = _proto(_user32, "LoadIconW", wintypes.HICON, wintypes.HINSTANCE, ctypes.c_void_p)
    DestroyIcon = _proto(_user32, "DestroyIcon", wintypes.BOOL, wintypes.HICON)
    CreatePopupMenu = _proto(_user32, "CreatePopupMenu", wintypes.HMENU)
    AppendMenuW = _proto(_user32, "AppendMenuW", wintypes.BOOL, wintypes.HMENU, wintypes.UINT, ctypes.c_size_t,
                         wintypes.LPCWSTR)
    TrackPopupMenu = _proto(_user32, "TrackPopupMenu", ctypes.c_int, wintypes.HMENU, wintypes.UINT, ctypes.c_int,
                            ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.LPVOID)
    DestroyMenu = _proto(_user32, "DestroyMenu", wintypes.BOOL, wintypes.HMENU)
    SetForegroundWindow = _proto(_user32, "SetForegroundWindow", wintypes.BOOL, wintypes.HWND)
    GetCursorPos = _proto(_user32, "GetCursorPos", wintypes.BOOL, ctypes.POINTER(wintypes.POINT))
    GetModuleHandleW = _proto(_kernel32, "GetModuleHandleW", wintypes.HMODULE, wintypes.LPCWSTR)
    Shell_NotifyIconW = _proto(_shell32, "Shell_NotifyIconW", wintypes.BOOL, wintypes.DWORD,
                               ctypes.POINTER(NOTIFYICONDATAW))

WM_NULL, WM_DESTROY, WM_CLOSE = 0x0000, 0x0002, 0x0010
WM_LBUTTONUP, WM_RBUTTONUP = 0x0202, 0x0205
WM_APP = 0x8000
CALLBACK_MESSAGE = WM_APP + 1
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 0x01, 0x02, 0x04, 0x10
NIIF_INFO, NIIF_WARNING, NIIF_USER = 0x01, 0x02, 0x04
IMAGE_ICON, LR_LOADFROMFILE = 1, 0x10
MF_STRING, MF_GRAYED, MF_SEPARATOR = 0x0000, 0x0001, 0x0800
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x0002, 0x0080, 0x0100
IDI_APPLICATION = 32512


class TrayIcon:
    """One notification-area icon with a click action, a right-click menu and notifications."""

    def __init__(
        self,
        tooltip: str,
        icon_path: Path | None = None,
        *,
        on_activate: Callable[[], None] | None = None,
        menu: Callable[[], list[MenuItem]] | None = None,
    ) -> None:
        self.tooltip = tooltip[:127]
        self.icon_path = icon_path
        self.on_activate = on_activate
        self.menu = menu
        self.added = False
        self._hwnd = None
        self._hicon = None
        self._owns_icon = False
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._lock = threading.Lock()
        self._wndproc = None  # kept alive for as long as the window exists
        self._class_name = f"TripWireTray{id(self)}"
        self._taskbar_created = 0

    # -- public API ------------------------------------------------------

    def start(self, timeout: float = 5.0) -> bool:
        """Show the icon. Returns True once Windows has accepted it."""
        if not tray_supported():
            return False
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="tripwire-tray", daemon=True)
            self._thread.start()
        self._ready.wait(timeout)
        return self.added

    def notify(self, title: str, message: str, *, warning: bool = False) -> bool:
        """Show a notification from this icon (a toast on Windows 10 and 11)."""
        if not self.added:
            return False
        with self._lock:
            data = self._data(NIF_INFO)
            data.szInfoTitle = title[:63]
            data.szInfo = message[:255]
            if self._hicon and self._owns_icon:
                data.dwInfoFlags = NIIF_USER
                data.hBalloonIcon = self._hicon
            else:
                data.dwInfoFlags = NIIF_WARNING if warning else NIIF_INFO
            return bool(Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(data)))

    def stop(self, timeout: float = 5.0) -> None:
        """Remove the icon and end its thread."""
        if self._hwnd:
            PostMessageW(self._hwnd, WM_CLOSE, 0, 0)
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # -- window thread ---------------------------------------------------

    def _data(self, flags: int) -> "NOTIFYICONDATAW":
        data = NOTIFYICONDATAW()
        data.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        data.hWnd = self._hwnd
        data.uID = 1
        data.uFlags = flags
        return data

    def _add_icon(self) -> bool:
        data = self._data(NIF_MESSAGE | NIF_ICON | NIF_TIP)
        data.uCallbackMessage = CALLBACK_MESSAGE
        data.hIcon = self._hicon
        data.szTip = self.tooltip
        with self._lock:
            self.added = bool(Shell_NotifyIconW(NIM_ADD, ctypes.byref(data)))
        return self.added

    def _load_icon(self) -> None:
        if self.icon_path is not None and Path(self.icon_path).is_file():
            handle = LoadImageW(None, str(self.icon_path), IMAGE_ICON, 0, 0, LR_LOADFROMFILE)
            if handle:
                self._hicon = handle
                self._owns_icon = True
                return
        self._hicon = LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))

    def _show_menu(self) -> None:
        items = self.menu() if self.menu else []
        if not items:
            return
        menu = CreatePopupMenu()
        actions: dict[int, Callable[[], None]] = {}
        try:
            for index, item in enumerate(items, start=1):
                if item is None:
                    AppendMenuW(menu, MF_SEPARATOR, 0, None)
                    continue
                label, action, enabled = item
                AppendMenuW(menu, MF_STRING | (0 if enabled else MF_GRAYED), index, label)
                actions[index] = action
            point = wintypes.POINT()
            GetCursorPos(ctypes.byref(point))
            SetForegroundWindow(self._hwnd)  # lets the menu close when you click elsewhere
            chosen = TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                    point.x, point.y, 0, self._hwnd, None)
            PostMessageW(self._hwnd, WM_NULL, 0, 0)
        finally:
            DestroyMenu(menu)
        if chosen in actions:
            actions[chosen]()

    def _window_proc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == CALLBACK_MESSAGE:
                event = lparam & 0xFFFF
                if event == WM_LBUTTONUP and self.on_activate:
                    self.on_activate()
                elif event == WM_RBUTTONUP:
                    self._show_menu()
                return 0
            if msg == self._taskbar_created and msg:
                self._add_icon()  # Explorer restarted; put the icon back
                return 0
            if msg == WM_CLOSE:
                DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                with self._lock:
                    if self.added:
                        Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._data(0)))
                    self.added = False
                PostQuitMessage(0)
                return 0
        except Exception:  # never let a Python error escape into Windows
            return 0
        return DefWindowProcW(hwnd, msg, wparam, lparam)

    def _run(self) -> None:
        instance = GetModuleHandleW(None)
        try:
            self._wndproc = WNDPROC(self._window_proc)
            wc = WNDCLASSEXW()
            wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
            wc.lpfnWndProc = self._wndproc
            wc.hInstance = instance
            wc.lpszClassName = self._class_name
            if not RegisterClassExW(ctypes.byref(wc)):
                return
            self._taskbar_created = RegisterWindowMessageW("TaskbarCreated")
            # A hidden top-level window (never shown): the menu needs a window
            # that can take the foreground, which message-only windows cannot.
            self._hwnd = CreateWindowExW(0, self._class_name, self._class_name, 0, 0, 0, 0, 0,
                                         None, None, instance, None)
            if not self._hwnd:
                return
            self._load_icon()
            self._add_icon()
        finally:
            self._ready.set()
        try:
            msg = wintypes.MSG()
            while GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                TranslateMessage(ctypes.byref(msg))
                DispatchMessageW(ctypes.byref(msg))
        finally:
            if self._hicon and self._owns_icon:
                DestroyIcon(self._hicon)
            self._hicon = None
            self._hwnd = None
            UnregisterClassW(self._class_name, instance)
