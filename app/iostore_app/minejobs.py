"""Uninstalls from the person's own profile, run in the background of the IO Store window (rc.29).

The page used to wait for one long call (up to 30 minutes, while an uninstaller ran). When that answer never came
back, it showed "Uninstalling..." for ever. Now the page's call only starts the uninstall and gets its answer at
once; the uninstall runs in a thread here, and the page asks state() every few seconds until it has ended. The
state lives in the window's Python side, so a page that is reloaded finds its uninstalls again.

Every step is written in the window's log (window.log): asked, started, and how it ended.
Plain Python (no Windows calls), so it is checked anywhere (tests/selftest_step10.py).
"""

from __future__ import annotations

import threading
import time


class MineJobs:
    """run(key, log) -> {"ok", "message"|"error", "code"} does one uninstall (mine.uninstall); after() is called
    when one has ended (the agent reads the installed apps again)."""

    def __init__(self, run, log, after=None, clock=time.monotonic):
        self._run, self._log, self._after, self._clock = run, log, after, clock
        self._lock = threading.Lock()
        self._jobs: dict[str, dict] = {}

    def start(self, key: str, name: str = "") -> dict:
        key = str(key or "")[:260]
        if not key:
            return {"ok": False, "error": "Choose an app first.", "code": "bad_key"}
        with self._lock:
            j = self._jobs.get(key)
            if j is not None and j["result"] is None:
                return {"ok": True, "started": True, "already": True}
            self._jobs[key] = {"name": str(name or "")[:200], "started": self._clock(), "result": None, "ended": None}
        self._log.info("Uninstall from the person's own profile asked: %s", key)
        threading.Thread(target=self._work, args=(key,), name="uninstall-mine", daemon=True).start()
        return {"ok": True, "started": True}

    def _work(self, key: str) -> None:
        try:
            r = self._run(key, self._log)
            if not isinstance(r, dict):
                r = {"ok": False, "error": "It did not work (no answer).", "code": "internal"}
        except Exception as exc:  # noqa: BLE001 - every uninstall gets an answer
            self._log.exception("Uninstall from the person's own profile failed: %s", key)
            r = {"ok": False, "error": f"It did not work ({type(exc).__name__}).", "code": "internal"}
        self._log.info("Uninstall from the person's own profile ended: %s: %s", key,
                       "done" if r.get("ok") else f"not done ({r.get('code')}: {r.get('error')})")
        with self._lock:
            j = self._jobs.get(key)
            if j is not None:
                j["result"], j["ended"] = r, self._clock()
        if self._after is not None:
            try:
                self._after()
            except Exception:  # noqa: BLE001 - only a hint to the agent
                pass

    def state(self) -> dict:
        """{"busy": [keys still running], "done": {key: answer}}. Each answer is given once, then forgotten."""
        with self._lock:
            busy = [k for k, j in self._jobs.items() if j["result"] is None]
            done = {k: dict(j["result"], name=j["name"]) for k, j in self._jobs.items() if j["result"] is not None}
            for k in done:
                self._jobs.pop(k, None)
        return {"ok": True, "busy": busy, "done": done}
