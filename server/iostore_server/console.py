"""The server's window on Windows: a click in it must never stop the server.

In a Windows console window a click starts "selecting text" (QuickEdit), and while text is selected Windows
holds every program that writes to that window. A server that writes a line for each request then stops
answering everyone until somebody presses Esc in the window. Two things prevent that:

  - QuickEdit is turned off for the server's window (text can still be copied: window menu, Edit, Mark);
  - the lines for the window are written by a helper thread, so a window that is held (or a full pipe, on
    Linux) never holds up the server. The lines wait (at most 2000; more are dropped and counted).

The log file (server.log) is written as before.
"""

from __future__ import annotations

import atexit
import copy
import logging
import queue
import sys
import threading
import time

QUEUE_LINES = 2000
QUICK_EDIT = 0x0040
EXTENDED_FLAGS = 0x0080


def _console_input():
    """(kernel32, handle) for this process's console input, or None when there is no console (a service)."""
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                              wintypes.DWORD, wintypes.HANDLE]
    k.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k.CreateFileW("CONIN$", 0x80000000 | 0x40000000, 0x1 | 0x2, None, 3, 0, None)   # read/write, shared
    if not h or h == ctypes.c_void_p(-1).value:
        return None
    return k, h


def quick_edit_on() -> bool | None:
    """Whether a click in this process's window would hold the program (None: no console, or not Windows)."""
    if sys.platform != "win32":
        return None
    try:
        got = _console_input()
        if got is None:
            return None
        k, h = got
        try:
            import ctypes
            from ctypes import wintypes
            mode = wintypes.DWORD()
            if not k.GetConsoleMode(h, ctypes.byref(mode)):
                return None
            return bool(mode.value & QUICK_EDIT)
        finally:
            k.CloseHandle(h)
    except Exception:  # noqa: BLE001 - never a reason not to start
        return None


def no_quick_edit() -> bool:
    """Turn off QuickEdit for this process's window. True when it was done; False without a console."""
    if sys.platform != "win32":
        return False
    try:
        got = _console_input()
        if got is None:
            return False
        k, h = got
        try:
            import ctypes
            from ctypes import wintypes
            mode = wintypes.DWORD()
            if not k.GetConsoleMode(h, ctypes.byref(mode)):
                return False
            return bool(k.SetConsoleMode(h, (mode.value & ~QUICK_EDIT) | EXTENDED_FLAGS))
        finally:
            k.CloseHandle(h)
    except Exception:  # noqa: BLE001 - never a reason not to start
        return False


class QueuedConsole(logging.Handler):
    """Writes log lines to the window (or stdout/stderr) from its own thread: the caller never waits."""

    def __init__(self, stream=None, size: int = QUEUE_LINES):
        super().__init__()
        self.inner = logging.StreamHandler(stream)
        self.lines: queue.Queue = queue.Queue(size)
        self.dropped = 0
        self.writer = threading.Thread(target=self._write, name="console-writer", daemon=True)
        self.writer.start()
        atexit.register(self.drain, 1.0)

    def setFormatter(self, fmt) -> None:  # noqa: N802 - logging's name
        super().setFormatter(fmt)
        self.inner.setFormatter(fmt)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.lines.put_nowait(record)
        except queue.Full:
            self.dropped += 1

    def _write(self) -> None:
        while True:
            record = self.lines.get()
            try:
                if self.dropped:
                    n, self.dropped = self.dropped, 0
                    self.inner.stream.write(f"({n} line(s) for this window were left out while it was held)\n")
                self.inner.handle(record)
            except Exception:  # noqa: BLE001 - a broken window never stops the program
                pass
            finally:
                self.lines.task_done()

    def drain(self, seconds: float = 1.0) -> bool:
        """Wait (at most `seconds`) until the waiting lines are written. True when none are left."""
        end = time.monotonic() + seconds
        while self.lines.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.02)
        return not self.lines.unfinished_tasks


def uvicorn_log_config() -> dict:
    """uvicorn's own log setup, with each window handler replaced by a QueuedConsole."""
    from uvicorn.config import LOGGING_CONFIG
    cfg = copy.deepcopy(LOGGING_CONFIG)
    for name, h in list(cfg.get("handlers", {}).items()):
        if h.get("class") == "logging.StreamHandler":
            new = {"()": "iostore_server.console.QueuedConsole", "stream": h.get("stream", "ext://sys.stderr")}
            for key in ("formatter", "level", "filters"):
                if key in h:
                    new[key] = h[key]
            cfg["handlers"][name] = new
    return cfg
