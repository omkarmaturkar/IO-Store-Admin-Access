r"""The local pipe the IO Store app uses to talk to this agent (Windows only).

    \\.\pipe\IOStore.Agent

Who may connect: people signed in on this laptop (the INTERACTIVE group), SYSTEM and administrators.
Connections from other computers are refused twice over: the pipe rejects remote clients, and network
logons are denied in its permissions. People may read and write, but may not create pipe instances, so
nobody can put a pipe of their own in front of the agent's; and the agent creates its first instance with
FILE_FLAG_FIRST_PIPE_INSTANCE, so it notices when another program took the name first.

Each connection carries one question and one answer, each sent as a 4-byte length (little-endian) and
UTF-8 JSON. The agent learns which Windows account is asking from the pipe itself (it reads the caller's
token while briefly impersonating it), never from what the caller writes.

Slow or stuck callers cannot hold the agent: every read and write has a time limit, and at most
MAX_WORKERS questions are answered at the same time.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import struct
import threading
import time

import pywintypes  # noqa: F401  (loads the pywin32 base DLLs first)
import win32api
import win32event
import win32file
import win32pipe
import win32security
import winerror

from . import changes

log = logging.getLogger("iostore.pipe")

PIPE_NAME = r"\\.\pipe\IOStore.Agent"
# D:P protected list. Deny network logons; SYSTEM and Administrators full; INTERACTIVE users read + write data
# only (0x12008B = FILE_GENERIC_READ | FILE_WRITE_DATA: no FILE_CREATE_PIPE_INSTANCE, no WRITE_DAC).
PIPE_SDDL = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;IU)"
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
MAX_INSTANCES = 32
MAX_WORKERS = 16                  # each person's app keeps up to two "wait" questions open
MAX_QUESTION = 64 * 1024
MAX_ANSWER = 8 * 1024 * 1024
READ_MS = 10_000
WRITE_MS = 30_000
CLOSE_MS = 5_000
IDENTITY_SECONDS = 600


_advapi = ctypes.WinDLL("advapi32", use_last_error=True)
_advapi.ImpersonateNamedPipeClient.argtypes = [ctypes.c_void_p]
_advapi.ImpersonateNamedPipeClient.restype = ctypes.c_int


def _impersonate(h) -> bool:
    """Act as the caller for a moment, only to read who it is (RevertToSelf follows at once)."""
    return bool(_advapi.ImpersonateNamedPipeClient(int(h)))


class PipeTimeout(Exception):
    pass


class PipeClosed(Exception):
    pass


def _event():
    ov = pywintypes.OVERLAPPED()
    ov.hEvent = win32event.CreateEvent(None, True, False, None)
    return ov


def _finish(h, ov, ms: int) -> int:
    """Wait for one overlapped read or write; returns the bytes moved."""
    if win32event.WaitForSingleObject(ov.hEvent, ms) != win32event.WAIT_OBJECT_0:
        try:
            win32file.CancelIo(h)
            win32file.GetOverlappedResult(h, ov, True)      # wait until the cancel is done before ov goes away
        except pywintypes.error:
            pass
        raise PipeTimeout()
    try:
        return win32file.GetOverlappedResult(h, ov, False)
    except pywintypes.error as exc:
        if exc.winerror in (winerror.ERROR_BROKEN_PIPE, winerror.ERROR_PIPE_NOT_CONNECTED,
                            winerror.ERROR_NO_DATA, winerror.ERROR_OPERATION_ABORTED):
            raise PipeClosed() from None
        raise


def read_exact(h, n: int, ms: int) -> bytes:
    out = bytearray()
    deadline = time.monotonic() + ms / 1000
    while len(out) < n:
        left = int((deadline - time.monotonic()) * 1000)
        if left <= 0:
            raise PipeTimeout()
        ov = _event()
        buf = win32file.AllocateReadBuffer(n - len(out))
        try:
            win32file.ReadFile(h, buf, ov)
        except pywintypes.error as exc:
            if exc.winerror in (winerror.ERROR_BROKEN_PIPE, winerror.ERROR_PIPE_NOT_CONNECTED):
                raise PipeClosed() from None
            raise
        got = _finish(h, ov, left)
        if got == 0:
            raise PipeClosed()
        out += bytes(buf[:got])
    return bytes(out)


def write_all(h, data: bytes, ms: int) -> None:
    deadline = time.monotonic() + ms / 1000
    view = memoryview(data)
    while view:
        left = int((deadline - time.monotonic()) * 1000)
        if left <= 0:
            raise PipeTimeout()
        ov = _event()
        chunk = view.tobytes()       # kept alive until the write is finished
        try:
            win32file.WriteFile(h, chunk, ov)
        except pywintypes.error as exc:
            if exc.winerror in (winerror.ERROR_BROKEN_PIPE, winerror.ERROR_NO_DATA, winerror.ERROR_PIPE_NOT_CONNECTED):
                raise PipeClosed() from None
            raise
        sent = _finish(h, ov, left)
        if sent <= 0:
            raise PipeClosed()
        view = view[sent:]


class PipeServer:
    def __init__(self, handler, agent=None, name: str = PIPE_NAME):
        self.handler = handler              # handler(question: dict, caller: dict) -> answer dict
        self.agent = agent
        self.name = name
        self.sa = win32security.SECURITY_ATTRIBUTES()
        self.sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            PIPE_SDDL, win32security.SDDL_REVISION_1)
        self.sa.bInheritHandle = False
        self.slots = threading.BoundedSemaphore(MAX_WORKERS)
        self.count_lock = threading.Lock()
        self.open = 0                       # pipe instances of ours that exist now
        self.identities: dict[str, tuple[float, dict]] = {}
        self.squat_reported = False

    # ------------------------------------------------------------------ instances
    def _create(self):
        with self.count_lock:
            first = self.open == 0
        mode = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
        if first:
            mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        pmode = win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
        h = win32pipe.CreateNamedPipe(self.name, mode, pmode, MAX_INSTANCES, 65536, 65536, 0, self.sa)
        with self.count_lock:
            self.open += 1
        return h

    def _close(self, h) -> None:
        try:
            win32pipe.DisconnectNamedPipe(h)
        except pywintypes.error:
            pass
        try:
            h.Close()
        except pywintypes.error:
            pass
        with self.count_lock:
            self.open -= 1

    def _report_squat(self) -> None:
        log.error("Another program already uses the IO Store pipe name (%s): the IO Store app cannot reach this "
                  "agent. Trying again every 30 seconds.", self.name)
        if not self.squat_reported and self.agent is not None:
            self.squat_reported = True
            self.agent.files.add_events([changes.event(
                "AGENT_PROBLEM", "Another program took the name of the IO Store app's connection to the agent. "
                "The IO Store app on this laptop cannot reach the agent until that program stops.",
                {"pipe": self.name})])

    # ------------------------------------------------------------------ the loop
    def run(self, stop: threading.Event) -> None:
        log.info("Waiting for the IO Store app on %s", self.name)
        while not stop.is_set():
            try:
                h = self._create()
            except pywintypes.error as exc:
                if exc.winerror == winerror.ERROR_ACCESS_DENIED and self.open == 0:
                    self._report_squat()
                else:
                    log.error("The IO Store pipe could not be made: %s", exc)
                stop.wait(30)
                continue
            if not self._wait_connect(h, stop):
                self._close(h)
                continue
            while not self.slots.acquire(timeout=1):
                if stop.is_set():
                    self._close(h)
                    return
            threading.Thread(target=self._serve, args=(h,), name="app-question", daemon=True).start()
        log.info("IO Store pipe closed")

    def _wait_connect(self, h, stop: threading.Event) -> bool:
        ov = _event()
        try:
            rc = win32pipe.ConnectNamedPipe(h, ov)
        except pywintypes.error as exc:
            log.warning("Waiting for the IO Store app failed: %s", exc)
            stop.wait(1)
            return False
        if rc == winerror.ERROR_PIPE_CONNECTED:
            return True
        while True:
            if win32event.WaitForSingleObject(ov.hEvent, 1000) == win32event.WAIT_OBJECT_0:
                try:
                    win32file.GetOverlappedResult(h, ov, False)
                    return True
                except pywintypes.error:
                    return False
            if stop.is_set():
                try:
                    win32file.CancelIo(h)
                    win32file.GetOverlappedResult(h, ov, True)
                except pywintypes.error:
                    pass
                return False

    # ------------------------------------------------------------------ one question
    def _serve(self, h) -> None:
        try:
            size = struct.unpack("<I", read_exact(h, 4, READ_MS))[0]
            if not 0 < size <= MAX_QUESTION:
                return
            body = read_exact(h, size, READ_MS)
            caller = self._caller(h)
            try:
                question = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                question = None
            if not isinstance(question, dict):
                answer = {"ok": False, "error": "The question could not be read.", "code": "bad_question"}
            elif caller is None:
                answer = {"ok": False, "error": "Windows did not say who is asking.", "code": "no_caller"}
            else:
                answer = self.handler(question, caller)
            raw = json.dumps(answer, ensure_ascii=True, separators=(",", ":")).encode("ascii")
            if len(raw) > MAX_ANSWER:
                raw = json.dumps({"ok": False, "error": "The answer is too large.", "code": "too_large"}).encode()
            write_all(h, struct.pack("<I", len(raw)) + raw, WRITE_MS)
            try:                             # let the app read everything and close its end first
                read_exact(h, 1, CLOSE_MS)
            except (PipeClosed, PipeTimeout):
                pass
        except (PipeClosed, PipeTimeout):
            pass
        except Exception:  # noqa: BLE001 - one bad connection never stops the pipe
            log.exception("Problem answering the IO Store app")
        finally:
            self._close(h)
            self.slots.release()

    def _caller(self, h) -> dict | None:
        """Who is on the other end, read from Windows (the caller's own token)."""
        if not _impersonate(h):
            log.warning("Could not see who connected to the IO Store pipe (error %s)", ctypes.get_last_error())
            return None
        try:
            tok = win32security.OpenThreadToken(win32api.GetCurrentThread(), win32security.TOKEN_QUERY, True)
            try:
                sid_obj = win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
                session = int(win32security.GetTokenInformation(tok, win32security.TokenSessionId))
                elevated = bool(win32security.GetTokenInformation(tok, win32security.TokenElevation))
            finally:
                tok.Close()
        except pywintypes.error as exc:
            log.warning("Could not read who connected to the IO Store pipe: %s", exc)
            sid_obj = None
        finally:
            try:
                win32security.RevertToSelf()
            except pywintypes.error:
                # never keep running as someone else: stop the whole agent (Windows starts the service again)
                log.critical("Could not stop acting as the IO Store app's user; stopping the agent")
                logging.shutdown()
                os._exit(70)
        if sid_obj is None:
            return None
        sid = win32security.ConvertSidToStringSid(sid_obj)
        return dict(self._identity(sid, sid_obj), sid=sid, session_id=session, elevated=elevated)

    def _identity(self, sid: str, sid_obj) -> dict:
        now = time.monotonic()
        cached = self.identities.get(sid)
        if cached and now - cached[0] < IDENTITY_SECONDS:
            return cached[1]
        from .winsys import identity_for_sid
        try:
            name, domain, _t = win32security.LookupAccountSid(None, sid_obj)
            account = f"{domain}\\{name}" if domain else name
        except pywintypes.error:
            account = sid
        try:
            ident = identity_for_sid(sid)
        except Exception:  # noqa: BLE001
            ident = {"upn": "", "display_name": ""}
        out = {"account": account, "upn": ident.get("upn") or "",
               "display_name": ident.get("display_name") or account.split("\\")[-1]}
        self.identities[sid] = (now, out)
        return out
