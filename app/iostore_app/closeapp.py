"""Close an app for its update, and open it again after (the small icon next to the clock does it, as the person).

Like the Microsoft Store, an update of an app that is open waits until the app is closed (agent: work.py). When the
person clicks Close and update, or at IT's deadline, the agent asks this person's IO Store app to close it:

    1. Each window of the app's programs (in this person's session) is asked to close, the way the X button does
       (WM_CLOSE): the app can ask to save work, and closes by itself.
    2. After up to CLOSE_WAIT_SECONDS: an app that still shows a window (it may be asking to save) is left open, and
       the person is told; at IT's deadline (force) it is ended. Programs of the app with no window (helpers) are
       ended once its windows are closed.
    3. After the update, the programs that had a window are started again (the same program file; when the update
       moved it, the app's Start menu shortcut).

Only this person's own programs are touched (their session); never a program outside the app's folders.
"""

from __future__ import annotations

import ctypes
import ntpath
import os
import time
from ctypes import wintypes

CLOSE_WAIT_SECONDS = 25
FORCE_WAIT_SECONDS = 60
WM_CLOSE = 0x0010
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
GW_OWNER = 4


def _k32():
    return ctypes.WinDLL("kernel32", use_last_error=True)


def _u32():
    return ctypes.WinDLL("user32", use_last_error=True)


def my_session() -> int:
    k = _k32()
    k.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    out = wintypes.DWORD(0)
    k.ProcessIdToSessionId(os.getpid(), ctypes.byref(out))
    return int(out.value)


def _programs() -> dict[int, str]:
    """pid -> program file, for the programs in this person's session."""
    k = _k32()
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    arr = (wintypes.DWORD * 4096)()
    got = wintypes.DWORD(0)
    psapi.EnumProcesses.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    if not psapi.EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(got)):
        return {}
    k.OpenProcess.restype = wintypes.HANDLE
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                             ctypes.POINTER(wintypes.DWORD)]
    k.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    me = my_session()
    out = {}
    for pid in arr[:got.value // ctypes.sizeof(wintypes.DWORD)]:
        if pid in (0, 4, os.getpid()):
            continue
        sess = wintypes.DWORD(0)
        if not k.ProcessIdToSessionId(pid, ctypes.byref(sess)) or sess.value != me:
            continue
        h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            continue
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(1024)
            if k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                out[int(pid)] = buf.value
        finally:
            k.CloseHandle(h)
    return out


def in_folders(path: str, folders: list[str]) -> bool:
    low = (path or "").lower()
    return any(low.startswith(str(f).rstrip("\\").lower() + "\\") for f in folders if f)


def _windows() -> dict[int, list[int]]:
    """pid -> its visible top-level windows (the ones the X button closes)."""
    u = _u32()
    found: dict[int, list[int]] = {}
    proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    u.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    u.IsWindowVisible.argtypes = [wintypes.HWND]
    u.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    u.GetWindow.restype = wintypes.HWND

    def each(hwnd, _lp):
        if u.IsWindowVisible(hwnd) and not u.GetWindow(hwnd, GW_OWNER):
            pid = wintypes.DWORD(0)
            u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            found.setdefault(int(pid.value), []).append(hwnd)
        return True
    u.EnumWindows.argtypes = [proto, wintypes.LPARAM]
    u.EnumWindows(proto(each), 0)
    return found


def _end(pid: int) -> bool:
    k = _k32()
    k.OpenProcess.restype = wintypes.HANDLE
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    h = k.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        return False
    try:
        k.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        return bool(k.TerminateProcess(h, 1))
    finally:
        k.CloseHandle(h)


def close_programs(folders: list[str], force: bool = False, log=None, programs=None, windows=None, post=None,
                   end=None, sleep=time.sleep, clock=time.monotonic, wait_seconds: float | None = None) -> dict:
    """Close this person's programs of an app (its folders). Returns {"closed": [program files that had a window,
    to start again], "ended": [names ended], "still_open": [names left open]}. The arguments after log are for the
    self-test (made-up programs and windows, a shorter wait)."""
    programs = programs or _programs
    windows = windows or _windows
    post = post or (lambda hwnd: _u32().PostMessageW(hwnd, WM_CLOSE, 0, 0))
    end = end or _end
    mine = {pid: path for pid, path in programs().items() if in_folders(path, folders)}
    if not mine:
        return {"closed": [], "ended": [], "still_open": []}
    wins = windows()
    gui = {pid: path for pid, path in mine.items() if wins.get(pid)}
    for pid in gui:
        for hwnd in wins.get(pid, []):
            try:
                post(hwnd)                          # like the X button: the app may ask to save work
            except Exception:  # noqa: BLE001 - another window of it may close
                pass
    if log:
        log.info("Closing %d program(s) of an app for its update: %s", len(gui),
                 ", ".join(sorted({ntpath.basename(p) for p in gui.values()})) or "no windows")
    until = clock() + (wait_seconds if wait_seconds is not None else FORCE_WAIT_SECONDS if force else CLOSE_WAIT_SECONDS)
    while clock() < until:
        running = programs()
        if not any(pid in running for pid in gui):
            break
        sleep(0.5)
    now = {pid: path for pid, path in programs().items() if in_folders(path, folders)}
    wins = windows()
    still = {pid: path for pid, path in now.items() if wins.get(pid)}
    ended = []
    if still and not force:                         # it may be asking to save: the person finishes there
        return {"closed": sorted(set(gui.values())), "ended": [],
                "still_open": sorted({ntpath.basename(p) for p in still.values()})}
    for pid, path in now.items():                   # helpers with no window (or, at IT's deadline, everything)
        if end(pid):
            ended.append(ntpath.basename(path))
    left = {pid: path for pid, path in programs().items() if in_folders(path, folders)}
    for _ in range(20):                             # Windows lists an ended program for a moment more (up to 5 s)
        if not ended or not left:
            break
        sleep(0.25)
        left = {pid: path for pid, path in programs().items() if in_folders(path, folders)}
    return {"closed": sorted(set(gui.values())), "ended": sorted(set(ended)),
            "still_open": sorted({ntpath.basename(p) for p in left.values()})}


def _shortcut_for(name: str) -> str:
    """The Start menu shortcut of an app by its name (Git -> Git Bash.lnk is not it; Git.lnk is)."""
    from . import appicons
    want = appicons.plain(name)
    if len(want) < 3:
        return ""
    for folder in appicons.start_menus(None, True):
        for root, _dirs, files in os.walk(folder):
            for f in files:
                if f.lower().endswith(".lnk") and appicons.plain(f[:-4]) == want:
                    return os.path.join(root, f)
    return ""


def reopen(paths: list[str], name: str, start=None, exists=os.path.isfile) -> list[str]:
    """Start the app's programs again after its update: each program file that is still there; when the update
    moved them (a new version folder), the app's Start menu shortcut. Returns what was started."""
    start = start or os.startfile
    started = []
    for p in paths:
        if p and exists(p) and p not in started:
            try:
                start(p)
                started.append(p)
            except OSError:
                pass
    if paths and not started:
        lnk = _shortcut_for(name)
        if lnk:
            try:
                start(lnk)
                started.append(lnk)
            except OSError:
                pass
    return started
