r"""Asking the IO Store agent on this laptop (Windows only): one question per connection on
\\.\pipe\IOStore.Agent, each way a 4-byte length (little-endian) and UTF-8 JSON.

The app opens the pipe for "identification" only, so the agent can see who is asking but cannot act as
this person. Before asking, it checks that the other end really is the IO Store agent: a Windows
service (session 0) or a program running with admin rights. A program the person started could not be
either, so it could not pretend to be the agent.
"""

from __future__ import annotations

import ctypes
import json
import struct
import time
from ctypes import wintypes

import pywintypes  # noqa: F401  (loads the pywin32 base DLLs first)
import win32api
import win32con
import win32event
import win32file
import win32pipe
import win32security
import winerror

PIPE_NAME = r"\\.\pipe\IOStore.Agent"
ACCESS = win32con.GENERIC_READ | 0x0002          # read + FILE_WRITE_DATA (no right to make pipe instances)
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
MAX_ANSWER = 8 * 1024 * 1024

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
_k32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
_k32.GetNamedPipeServerSessionId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
_k32.GetNamedPipeServerSessionId.restype = wintypes.BOOL

TEXT_NOT_RUNNING = ("The IO Store service is not running on this laptop. Restart the laptop; if this message "
                    "stays, please tell IT.")
TEXT_BUSY = "The IO Store service is busy. Try again in a moment."
TEXT_NOT_TRUSTED = ("Something else is answering in place of the IO Store service, so the app stopped. "
                    "Please tell IT.")
TEXT_NO_ANSWER = "The IO Store service did not answer in time. Try again in a moment."


class AgentUnavailable(Exception):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.message, self.code = message, code


def _overlapped():
    ov = pywintypes.OVERLAPPED()
    ov.hEvent = win32event.CreateEvent(None, True, False, None)
    return ov


def _wait(h, ov, deadline: float) -> int:
    left = int((deadline - time.monotonic()) * 1000)
    if left <= 0 or win32event.WaitForSingleObject(ov.hEvent, left) != win32event.WAIT_OBJECT_0:
        try:
            win32file.CancelIo(h)
            win32file.GetOverlappedResult(h, ov, True)
        except pywintypes.error:
            pass
        raise AgentUnavailable(TEXT_NO_ANSWER, "timeout")
    return win32file.GetOverlappedResult(h, ov, False)


def _read(h, n: int, deadline: float) -> bytes:
    out = bytearray()
    while len(out) < n:
        ov = _overlapped()
        buf = win32file.AllocateReadBuffer(min(n - len(out), 1024 * 1024))
        try:
            win32file.ReadFile(h, buf, ov)
            got = _wait(h, ov, deadline)
        except pywintypes.error as exc:
            raise AgentUnavailable(TEXT_NO_ANSWER, f"read_{exc.winerror}") from None
        if got == 0:
            raise AgentUnavailable(TEXT_NO_ANSWER, "closed")
        out += bytes(buf[:got])
    return bytes(out)


def _write(h, data: bytes, deadline: float) -> None:
    ov = _overlapped()
    try:
        win32file.WriteFile(h, data, ov)
        sent = _wait(h, ov, deadline)
    except pywintypes.error as exc:
        raise AgentUnavailable(TEXT_NO_ANSWER, f"write_{exc.winerror}") from None
    if sent != len(data):
        raise AgentUnavailable(TEXT_NO_ANSWER, "short_write")


def _trusted(h) -> bool:
    """The other end is a Windows service, or a program with admin rights (the agent while we build)."""
    handle = int(h)
    session = wintypes.ULONG(0xFFFFFFFF)
    if not _k32.GetNamedPipeServerSessionId(handle, ctypes.byref(session)):
        return False
    if session.value == 0:
        return True
    pid = wintypes.ULONG(0)
    if not _k32.GetNamedPipeServerProcessId(handle, ctypes.byref(pid)) or not pid.value:
        return False
    try:
        ph = win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
    except pywintypes.error:
        return False
    try:
        try:
            tok = win32security.OpenProcessToken(ph, win32con.TOKEN_QUERY)
        except pywintypes.error:
            # Windows hides the token of a program that runs with more rights than this one: that is the agent
            return True
        try:
            return bool(win32security.GetTokenInformation(tok, win32security.TokenElevation))
        finally:
            tok.Close()
    finally:
        ph.Close()


def _open(deadline: float):
    while True:
        try:
            return win32file.CreateFile(PIPE_NAME, ACCESS, 0, None, win32con.OPEN_EXISTING,
                                        win32file.FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT
                                        | SECURITY_IDENTIFICATION, None)
        except pywintypes.error as exc:
            if exc.winerror == winerror.ERROR_FILE_NOT_FOUND:
                raise AgentUnavailable(TEXT_NOT_RUNNING, "not_running") from None
            if exc.winerror != winerror.ERROR_PIPE_BUSY:
                raise AgentUnavailable(TEXT_NOT_RUNNING, f"open_{exc.winerror}") from None
        left = int((deadline - time.monotonic()) * 1000)
        if left <= 0:
            raise AgentUnavailable(TEXT_BUSY, "busy")
        try:
            win32pipe.WaitNamedPipe(PIPE_NAME, min(left, 2000))
        except pywintypes.error:
            time.sleep(0.2)


def ask(op: str, data: dict | None = None, timeout: float = 45.0) -> dict:
    """Ask the agent one question. Returns its answer ({"ok": ...}); raises AgentUnavailable when there is none."""
    deadline = time.monotonic() + timeout
    h = _open(deadline)
    try:
        if not _trusted(h):
            raise AgentUnavailable(TEXT_NOT_TRUSTED, "not_trusted")
        body = json.dumps({"v": 1, "op": op, "data": data or {}}, ensure_ascii=True,
                          separators=(",", ":")).encode("ascii")
        _write(h, struct.pack("<I", len(body)) + body, deadline)
        size = struct.unpack("<I", _read(h, 4, deadline))[0]
        if not 0 < size <= MAX_ANSWER:
            raise AgentUnavailable(TEXT_NO_ANSWER, "bad_size")
        answer = json.loads(_read(h, size, deadline).decode("utf-8"))
    except ValueError:
        raise AgentUnavailable(TEXT_NO_ANSWER, "bad_answer") from None
    finally:
        h.Close()
    return answer if isinstance(answer, dict) else {"ok": False, "error": TEXT_NO_ANSWER, "code": "bad_answer"}


def safe_ask(op: str, data: dict | None = None, timeout: float = 45.0) -> dict:
    """Like ask(), but never raises: problems come back as {"ok": false, "error": ..., "code": ...}."""
    try:
        return ask(op, data, timeout)
    except AgentUnavailable as exc:
        return {"ok": False, "error": exc.message, "code": exc.code, "agent": False}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"The IO Store service could not be asked ({type(exc).__name__}).",
                "code": "client", "agent": False}
