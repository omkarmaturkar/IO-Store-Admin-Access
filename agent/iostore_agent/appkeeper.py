"""Keeps the IO Store app (the small icon next to the clock) running for everyone signed in.

Only when the agent runs as the Windows service of the laptop package. The small icon asks the agent something
over the local pipe at least every 40 seconds (appapi.py tells this part who asked). When a person signed in to
this laptop has not asked for 90 seconds, their small icon is not running (it was ended, it crashed, or it never
started), so it is started in their Windows session, as them (never as SYSTEM, never with admin rights).

A new Windows session (someone signs in) gets 3 minutes first: Windows starts the small icon at sign-in itself.
At most once every 2 minutes per session. Starting it a second time is harmless: the small icon runs once per
person and a second copy ends at once. An icon that does not come up after 4 starts within an hour is
reported once to IT as a failed repair, and not started again until it asks or the person signs in again.

An icon that had been running and stopped (closed in Task Manager, for example) is started again and written
to the agent's log, but not reported to IT as a laptop repair: it says nothing about the laptop, and 3 of them
in a day would mark the laptop "keeps needing repairs" in the admin panel.
"""

from __future__ import annotations

import logging
import sys
import threading

from .selfcare import awake_seconds

log = logging.getLogger("iostore.appkeeper")

FIRST_WAIT_SECONDS = 30
CHECK_SECONDS = 30
QUIET_SECONDS = 90
SIGN_IN_SECONDS = 180
GAP_SECONDS = 120
FAILED_AFTER = 4


def due(sessions: list[tuple[int, str]], seen: dict[str, float], launched: dict[int, list[float]], now: float,
        started: float, first: dict[int, float] | None = None) -> list[tuple[int, str]]:
    """Which (session, SID) need the small icon started now. Pure, so it can be tested anywhere.
    first: when each session was first seen (a new sign-in gets SIGN_IN_SECONDS for Windows to start the icon)."""
    out = []
    for session_id, sid in sessions:
        last = seen.get(sid)
        if last is not None and now - last < QUIET_SECONDS:
            continue
        if now - started < QUIET_SECONDS:
            continue                          # the agent just started: give the running icons time to call
        if first is not None and now - first.get(session_id, now) < SIGN_IN_SECONDS:
            continue                          # just signed in: Windows starts the icon itself (Run at sign-in)
        tries = [t for t in launched.get(session_id, []) if now - t < 3600]
        if tries and now - tries[-1] < GAP_SECONDS:
            continue
        out.append((session_id, sid))
    return out


class AppKeeper:
    def __init__(self, care, launcher, pythonw):
        self.care = care
        self.launcher = launcher              # ...\IO Store\app\IOStore.pyw
        self.pythonw = pythonw                # ...\IO Store\python\pythonw.exe
        self.seen: dict[str, float] = {}      # person's SID -> when their app last asked the agent
        self.first: dict[int, float] = {}     # Windows session -> when it was first seen (with this person)
        self.session_sid: dict[int, str] = {}
        self.launched: dict[int, list[float]] = {}
        self.failed_told: set[str] = set()   # people whose icon did not come up after 4 starts (not tried again)
        self.starts = 0                       # icons this keeper started (health.json shows both counts)
        self.restarts = 0                     # ... of which had been running in that session and stopped
        self.lock = threading.Lock()
        self.clock = awake_seconds            # stops while the laptop sleeps (the self-test gives its own clock)
        self.started = self.clock()

    def contact(self, sid: str) -> None:
        with self.lock:
            self.seen[sid] = self.clock()
            self.failed_told.discard(sid)

    def run(self, stop: threading.Event) -> None:
        if sys.platform != "win32":
            stop.wait()
            return
        stop.wait(FIRST_WAIT_SECONDS)
        while not stop.is_set():
            self.round()
            stop.wait(CHECK_SECONDS)

    def round(self) -> None:
        sessions = active_sessions()
        now = self.clock()
        with self.lock:
            current = {s: sid for s, sid, _tok in sessions}
            for s, sid in current.items():
                if self.session_sid.get(s) != sid:          # a new sign-in (or another person in that session)
                    self.session_sid[s] = sid
                    self.first[s] = now
                    self.launched.pop(s, None)
            for s in [s for s in self.first if s not in current]:
                self.first.pop(s, None)
                self.session_sid.pop(s, None)
                self.launched.pop(s, None)
            todo = due(list(current.items()), self.seen, self.launched, now, self.started, self.first)
        tokens = {s: tok for s, _sid, tok in sessions}
        try:
            for session_id, sid in todo:
                tries = [t for t in self.launched.get(session_id, []) if now - t < 3600]
                if len(tries) >= FAILED_AFTER:
                    if sid not in self.failed_told:
                        self.failed_told.add(sid)
                        self.care.failed("app_wont_start", f"The IO Store app does not start for the person in "
                                         f"Windows session {session_id}, although it was started {len(tries)} times "
                                         "in the last hour", {"session": session_id, "sid": sid})
                    continue
                try:
                    pid = launch(tokens[session_id], self.pythonw, self.launcher)
                except Exception as exc:  # noqa: BLE001
                    log.warning("Could not start the IO Store app in session %s: %s", session_id, exc)
                    pid = None
                self.launched[session_id] = tries + [now]
                # "again" only when the app had been running in this same session (not after signing in again)
                was_running = self.seen.get(sid, -1.0) >= self.first.get(session_id, now)
                if pid:
                    self.starts += 1
                if pid and was_running:
                    self.restarts += 1
                    log.info("The IO Store app had stopped in session %s; started again (process %s)", session_id, pid)
                elif pid:
                    log.info("IO Store app started in session %s (process %s)", session_id, pid)
        finally:
            for tok in tokens.values():
                try:
                    tok.Close()
                except Exception:  # noqa: BLE001
                    pass


def active_sessions() -> list[tuple[int, str, object]]:
    """(session, person's SID, their token) for every Windows session with a person signed in and active."""
    import pywintypes
    import win32security
    import win32ts

    out = []
    for s in win32ts.WTSEnumerateSessions(win32ts.WTS_CURRENT_SERVER_HANDLE):
        if s.get("State") != win32ts.WTSActive or not s.get("SessionId"):
            continue
        try:
            token = win32ts.WTSQueryUserToken(s["SessionId"])
        except pywintypes.error:
            continue                          # nobody signed in (the sign-in screen)
        try:
            sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])
        except pywintypes.error:
            token.Close()
            continue
        out.append((s["SessionId"], sid, token))
    return out


def launch(token, pythonw, launcher) -> int:
    """Start the small icon as the person of this token, on their desktop."""
    import win32con
    import win32process
    import win32profile

    env = win32profile.CreateEnvironmentBlock(token, False)
    si = win32process.STARTUPINFO()
    si.lpDesktop = "winsta0\\default"
    cmd = f'"{pythonw}" -B "{launcher}" --tray'
    hp, ht, pid, _tid = win32process.CreateProcessAsUser(
        token, str(pythonw), cmd, None, None, False, win32con.CREATE_UNICODE_ENVIRONMENT, env,
        str(launcher.parent), si)
    hp.Close()
    ht.Close()
    return pid
