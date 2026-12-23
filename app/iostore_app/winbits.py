"""Small Windows helpers for the IO Store app: one copy per person, bringing the window to the front,
the app's own name in Windows (taskbar, notifications), its folder and its log."""

from __future__ import annotations

import ctypes
import json
import logging
import logging.handlers
import os
import subprocess
import sys
import time
from pathlib import Path

import pywintypes  # noqa: F401  (loads the pywin32 base DLLs first)
import win32api
import win32event
import winerror

from . import APP_ID

HERE = Path(__file__).resolve().parent
UI = HERE / "ui"
ICON = UI / "io-store.ico"
LAUNCHER = HERE.parent / "IOStore.pyw"

# named in this Windows session only (Local\), so each person signed in has their own
TRAY_MUTEX = "Local\\InfoOrigin.IOStore.Tray"
WINDOW_MUTEX = "Local\\InfoOrigin.IOStore.Window"
SHOW_EVENT = "Local\\InfoOrigin.IOStore.ShowWindow"
TRAY_CLASS = "InfoOrigin.IOStore.Tray"
ASFW_ANY = ctypes.c_uint(0xFFFFFFFF)            # any process may bring its window to the front
DETACHED = 0x00000008                           # DETACHED_PROCESS


def app_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    d = Path(base) / "IOStore"
    d.mkdir(parents=True, exist_ok=True)
    return d


def setup_log(name: str) -> logging.Logger:
    logs = app_dir() / "logs"
    logs.mkdir(exist_ok=True)
    root = logging.getLogger("iostore")
    root.setLevel(logging.INFO)
    if not root.handlers:
        fh = logging.handlers.RotatingFileHandler(logs / f"{name}.log", maxBytes=1024 * 1024, backupCount=3,
                                                  encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
        root.addHandler(fh)
    log = logging.getLogger(f"iostore.{name}")
    sys.excepthook = lambda t, v, tb: log.critical("Stopped by an error", exc_info=(t, v, tb))
    return log


def set_app_id() -> None:
    """Group this process under "IO Store" in the taskbar and in notifications (not under Python)."""
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(ctypes.c_wchar_p(APP_ID))
    except (AttributeError, OSError):
        pass


class Single:
    """Holds a named mutex while this part of the app runs. ok is False when another copy already runs."""

    def __init__(self, name: str):
        self.handle = win32event.CreateMutex(None, False, name)
        self.ok = win32api.GetLastError() != winerror.ERROR_ALREADY_EXISTS

    @staticmethod
    def running(name: str) -> bool:
        try:
            h = win32event.OpenMutex(0x00100000, False, name)       # SYNCHRONIZE
        except pywintypes.error:
            return False
        h.Close()
        return True


def show_event():
    """The event the window waits on: when it is set, the window comes to the front."""
    return win32event.CreateEvent(None, False, False, SHOW_EVENT)


def ask_window_to_show() -> bool:
    try:
        h = win32event.OpenEvent(0x0002, False, SHOW_EVENT)       # EVENT_MODIFY_STATE
    except pywintypes.error:
        return False
    try:
        ctypes.windll.user32.AllowSetForegroundWindow(ASFW_ANY)
        win32event.SetEvent(h)
        return True
    finally:
        h.Close()


def pythonw() -> str:
    """The program that starts the app's parts: IOStore.exe in the laptop package (Task Manager shows "IO Store",
    rc.39), else pythonw.exe next to this Python (while IO Store is built, and packages from before rc.39)."""
    exe = sys.executable
    own = os.path.join(os.path.dirname(exe), "IOStore.exe")
    if os.path.basename(exe).lower() != "iostore.exe" and os.path.exists(own):
        return own
    if exe.lower().endswith("python.exe"):
        alt = exe[:-len("python.exe")] + "pythonw.exe"
        if os.path.exists(alt):
            return alt
    return exe


def start_part(flag: str) -> None:
    """Start the window (--window) or the small icon (--tray) as its own process."""
    ctypes.windll.user32.AllowSetForegroundWindow(ASFW_ANY)
    subprocess.Popen([pythonw(), str(LAUNCHER), flag], close_fds=True, creationflags=DETACHED,
                     cwd=str(LAUNCHER.parent))


def open_window() -> None:
    """Show the window: bring it to the front if it is open, otherwise start it."""
    if Single.running(WINDOW_MUTEX) and ask_window_to_show():
        return
    start_part("--window")


def find_tray() -> int:
    """The small icon's hidden window in this session (0 when it is not running)."""
    import win32gui
    try:
        return win32gui.FindWindow(TRAY_CLASS, None) or 0
    except Exception:  # noqa: BLE001 - some pywin32 versions raise when nothing is found
        return 0


def quit_all() -> int:
    """Ask the small icon and the window of this Windows session to close (used before an update)."""
    import win32con
    import win32gui
    found = []
    tray = find_tray()
    if tray:
        found.append(tray)

    def each(hwnd, _):
        if win32gui.GetWindowText(hwnd) == "IO Store" and win32gui.GetClassName(hwnd).startswith("WindowsForms"):
            found.append(hwnd)
        return True
    win32gui.EnumWindows(each, None)
    for hwnd in found:
        try:
            win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
        except Exception:  # noqa: BLE001 - it may have closed by itself
            pass
    print(f"OK    asked {len(found)} IO Store part(s) to close", flush=True)
    return 0


def read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    for attempt in range(10):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 9:
                raise
            time.sleep(0.2)
