"""The agent looks after itself.

Guarded parts     every side part of the agent (live link, jobs, program watch, app connection, Store apps,
                  network watch) runs under a guard. A part that stops because of an error is started again
                  after 5 seconds (then longer, up to 5 minutes).
Stuck             the main loop and the live link say "alive" on every round. If the main loop is silent for
                  15 minutes (or the live link for 10), the agent writes down why and ends itself, so the
                  Windows service starts it fresh. This happens only when it runs as a service; in a window
                  it is only written to the log.
Memory            above 600 MB for 5 minutes, the agent restarts itself the same way (never during a job).
Files             agent.json and device-key.pem have a checked copy in backup\\. A damaged or missing one is
                  put back. A damaged state.json is put aside and the last good copy is used. The data folder
                  is set back to SYSTEM and Administrators only if someone opened it up.
health.json       written every 30 seconds: version, process, the last "alive" of each part. The watchdog of
                  the laptop package reads it.
Unclean stop      run.json says whether the last run ended cleanly. If not, the restart is a repair.

What IT sees: every repair is an AGENT_REPAIRED event (activity log only). A repair that does not work is
AGENT_REPAIR_FAILED, and 3 or more repairs within a day is AGENT_UNSTABLE: both are red alerts. After a day
without repairs, AGENT_STABLE closes them.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

from . import VERSION, changes

log = logging.getLogger("iostore.selfcare")

MONITOR_SECONDS = 30
BEAT_LIMITS = {"main": 15 * 60, "live": 10 * 60}      # seconds without "alive" before the agent is stuck
MEMORY_LIMIT_MB = 600
MEMORY_ROUNDS = 10                                     # x 30 s = 5 minutes above the limit
THREAD_FAILS_PER_HOUR = 5                              # a part that fails this often: the repair is not working
UNSTABLE_REPAIRS = 3                                   # repairs within a day before IT is told
STATE_BACKUP_SECONDS = 600
RESTART_EXIT_CODE = 75                                 # the service starts the agent again after this
FIRST_RETRY_SECONDS = 5.0                              # a failed part starts again after this (then doubles)
ISO = "%Y-%m-%dT%H:%M:%SZ"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _now()).strftime(ISO)


def _parse(text) -> datetime | None:
    try:
        return datetime.strptime(str(text), ISO).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def awake_seconds() -> float:
    """A clock that stops while the laptop sleeps or hibernates (Windows: QueryUnbiasedInterruptTime), so a laptop
    that wakes up after hours is not taken for a stuck agent or a stopped app. Elsewhere: time.monotonic."""
    if sys.platform == "win32":
        t = ctypes.c_ulonglong()
        try:
            if ctypes.windll.kernel32.QueryUnbiasedInterruptTime(ctypes.byref(t)):
                return t.value / 10_000_000
        except (AttributeError, OSError):
            pass
    return time.monotonic()


def memory_mb() -> float | None:
    """This process's private memory in MB (Windows), or resident memory (elsewhere)."""
    if sys.platform == "win32":
        class Counters(ctypes.Structure):
            _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                        ("PrivateUsage", ctypes.c_size_t)]
        try:
            c = Counters()
            c.cb = ctypes.sizeof(c)
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            if k32.K32GetProcessMemoryInfo(ctypes.c_void_p(k32.GetCurrentProcess()), ctypes.byref(c), c.cb):
                return c.PrivateUsage / 1024 ** 2
        except Exception:  # noqa: BLE001
            return None
        return None
    try:
        with open("/proc/self/status", encoding="ascii") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024
    except OSError:
        return None
    return None


class Care:
    def __init__(self, files, self_restart: bool = False):
        self.files = files
        self.self_restart = self_restart            # True when the Windows service runs the agent
        self.agent = None
        self.started_utc = _iso()
        self.beats: dict[str, float] = {"main": awake_seconds(), "live": awake_seconds()}
        self.threads: dict[str, threading.Thread] = {}
        self.thread_fails: dict[str, list[float]] = {}
        self.lock = threading.Lock()
        self.high_memory_rounds = 0
        self.last_state_backup = 0.0
        self.stuck_logged: set[str] = set()
        self.exiting = False

    # ------------------------------------------------------------------ start and stop
    def attach(self, agent) -> None:
        self.agent = agent

    def on_start(self, repairs: list) -> None:
        """repairs: what files.check_and_repair() found before the agent read its files (agent.py)."""
        for kind, what, detail in repairs:
            if kind == "repaired":
                self.repaired(what, detail)
            else:
                self.failed(what, detail)
        last = self.files.read_run()
        if last and not last.get("clean"):
            reason = last.get("exit_reason") or "it stopped unexpectedly (crash, power cut or it was ended)"
            self.repaired("restarted", f"The agent was started again after {reason}",
                          {"last_pid": last.get("pid"), "last_started_utc": last.get("started_utc"),
                           "exit_reason": last.get("exit_reason") or ""})
        self.files.write_run({"pid": os.getpid(), "version": VERSION, "started_utc": self.started_utc,
                              "clean": False, "exit_reason": ""})
        self.read_watchdog_notes()

    def mark_stopping(self, why: str) -> None:
        """Windows stops the service (or shuts down): this run ends cleanly even if Windows ends the process before
        the agent has finished (at shut-down it waits only a few seconds), so it is not reported as a crash."""
        try:
            run = self.files.read_run() or {}
            run.update({"clean": True, "stopped_utc": _iso(), "stop_reason": why})
            self.files.write_run(run)
        except Exception:  # noqa: BLE001
            log.exception("Could not write run.json")

    def on_clean_stop(self) -> None:
        run = self.files.read_run() or {}
        run.update({"clean": True, "stopped_utc": _iso()})
        try:
            self.files.write_run(run)
        except OSError:
            pass

    # ------------------------------------------------------------------ guarded parts
    def guard(self, name: str, target, stop: threading.Event) -> threading.Thread:
        def runner():
            delay = FIRST_RETRY_SECONDS
            while not stop.is_set():
                try:
                    target(stop)
                    if stop.is_set():
                        return
                    raise RuntimeError("it ended by itself")
                except Exception as exc:  # noqa: BLE001 - the guard restarts the part
                    log.exception("The agent part '%s' stopped", name)
                    now = time.monotonic()
                    with self.lock:
                        fails = [t for t in self.thread_fails.get(name, []) if now - t < 3600] + [now]
                        self.thread_fails[name] = fails
                    detail = {"part": name, "error": f"{type(exc).__name__}: {exc}"[:300], "in_last_hour": len(fails)}
                    if len(fails) == 1:
                        self.repaired("part_restarted", f"The agent part '{name}' stopped because of an error "
                                      "and was started again", detail)
                    elif len(fails) == THREAD_FAILS_PER_HOUR:
                        self.failed("part_keeps_failing", f"The agent part '{name}' failed {len(fails)} times in "
                                    "an hour, although it was started again each time", detail)
                    if stop.wait(delay):
                        return
                    delay = min(delay * 2, 300.0)

        t = threading.Thread(target=runner, name=name, daemon=True)
        t.start()
        self.threads[name] = t
        return t

    def beat(self, name: str) -> None:
        self.beats[name] = awake_seconds()

    # ------------------------------------------------------------------ the monitor (its own thread)
    def monitor(self, stop: threading.Event) -> None:
        try:
            self.write_health()                  # at once, so the watchdog and doctor see the new process
        except Exception:  # noqa: BLE001
            log.exception("Could not write health.json")
        while not stop.wait(MONITOR_SECONDS):
            for step in (self.check_beats, self.check_memory, self.write_health, self.backup_state,
                         self.read_watchdog_notes, self.check_stability):
                try:
                    step()
                except Exception:  # noqa: BLE001 - one step never stops the others
                    log.exception("Self-care step %s failed", step.__name__)

    def check_beats(self) -> None:
        now = awake_seconds()
        for name, limit in BEAT_LIMITS.items():
            silent = now - self.beats.get(name, now)
            if silent < limit:
                self.stuck_logged.discard(name)
                continue
            if name in self.stuck_logged:
                continue
            self.stuck_logged.add(name)
            what = f"the {name} loop was stuck for {int(silent // 60)} minutes"
            log.error("Self-care: %s", what)
            self.restart(what)

    def check_memory(self) -> None:
        mb = memory_mb()
        if mb is None or mb < MEMORY_LIMIT_MB:
            self.high_memory_rounds = 0
            return
        self.high_memory_rounds += 1
        busy = self.agent is not None and self.agent.work is not None and self.agent.work.current
        if self.high_memory_rounds >= MEMORY_ROUNDS and not busy:
            self.restart(f"it used {mb:.0f} MB of memory for more than 5 minutes")

    def restart(self, why: str) -> None:
        """End the process so the Windows service starts it fresh. In a window: only logged."""
        if not self.self_restart:
            log.warning("Self-care would restart the agent now (%s), but it does not run as a service", why)
            return
        if self.exiting:
            return
        self.exiting = True
        log.error("Self-care: restarting the agent because %s", why)
        try:
            run = self.files.read_run() or {}
            run.update({"clean": False, "exit_reason": why, "stopped_utc": _iso()})
            self.files.write_run(run)
            if self.agent is not None:
                self.agent._save_state()
        finally:
            logging.shutdown()
            os._exit(RESTART_EXIT_CODE)

    def write_health(self) -> None:
        now = awake_seconds()
        agent = self.agent
        net = (agent.state.get("net") if agent is not None else None) or {}
        care = (agent.state.get("care") if agent is not None else None) or {}
        mb = memory_mb()
        self.files.write_health({
            "version": VERSION, "pid": os.getpid(), "started_utc": self.started_utc, "written_utc": _iso(),
            "service": self.self_restart, "registered": bool(agent is not None and agent.client is not None),
            "beats_seconds_ago": {k: int(now - v) for k, v in self.beats.items()},
            "parts": {k: t.is_alive() for k, t in self.threads.items()},
            "net": net.get("state") or "unknown", "memory_mb": round(mb, 1) if mb is not None else None,
            "repairs_24h": len(self._recent(care)),
            "app_keeper": self._keeper_counts(),
        })

    def _keeper_counts(self) -> dict | None:
        keeper = getattr(self.agent, "keeper", None) if self.agent is not None else None
        if keeper is None:
            return None
        return {"starts": int(getattr(keeper, "starts", 0)), "restarts": int(getattr(keeper, "restarts", 0))}

    def backup_state(self) -> None:
        if time.monotonic() - self.last_state_backup < STATE_BACKUP_SECONDS or self.agent is None:
            return
        self.last_state_backup = time.monotonic()
        self.files.backup_state()

    def read_watchdog_notes(self) -> None:
        """Repairs done by the laptop package's watchdog while the agent was not running (watchdog.json)."""
        for note in self.files.take_watchdog_notes():
            what = str(note.get("what") or "watchdog")[:60]
            text = str(note.get("text") or what)[:300]
            detail = {"by": "watchdog", "at_utc": str(note.get("utc") or "")[:20]}
            if note.get("ok", True):
                self.repaired(what, text, detail)
            else:
                self.failed(what, text, detail)

    # ------------------------------------------------------------------ telling IT
    def _care(self) -> dict:
        state = self.agent.state if self.agent is not None else None
        if state is None:
            return {}
        care = state.get("care")
        if not isinstance(care, dict):
            care = {}
            state["care"] = care
        return care

    @staticmethod
    def _recent(care: dict) -> list[str]:
        day_ago = _now() - timedelta(hours=24)
        return [t for t in care.get("repairs") or [] if (_parse(t) or day_ago) > day_ago]

    def _state_lock(self):
        return self.agent.state_lock if self.agent is not None else self.lock

    def _remember(self, failed: bool) -> list[str]:
        with self._state_lock():
            care = self._care()
            recent = self._recent(care) + [_iso()]
            care["repairs"] = recent[-50:]
            care["last_problem_utc"] = _iso()
            if failed:
                care["failed_sent"] = True
        return recent

    def repaired(self, what: str, text: str, detail: dict | None = None) -> None:
        log.warning("Self-care repair: %s", text)
        self.files.add_events([changes.event("AGENT_REPAIRED", text, {"repair": what, **(detail or {})})])
        recent = self._remember(failed=False)
        self._maybe_unstable(recent)

    def failed(self, what: str, text: str, detail: dict | None = None) -> None:
        log.error("Self-care could not repair: %s", text)
        self.files.add_events([changes.event("AGENT_REPAIR_FAILED", text, {"repair": what, **(detail or {})})])
        recent = self._remember(failed=True)
        self._maybe_unstable(recent)

    def _maybe_unstable(self, recent: list[str]) -> None:
        with self._state_lock():
            care = self._care()
            if len(recent) < UNSTABLE_REPAIRS or care.get("unstable_sent"):
                return
            care["unstable_sent"] = True
        self.files.add_events([changes.event(
            "AGENT_UNSTABLE", f"The agent needed {len(recent)} repairs in the last day",
            {"repairs_24h": len(recent)})])

    def check_stability(self) -> None:
        """A day without repairs after IT was told: AGENT_STABLE closes the alerts."""
        with self._state_lock():
            care = self._care()
            if not (care.get("unstable_sent") or care.get("failed_sent")):
                return
            last = _parse(care.get("last_problem_utc"))
            if last and _now() - last < timedelta(hours=24):
                return
            care["unstable_sent"] = False
            care["failed_sent"] = False
        self.files.add_events([changes.event("AGENT_STABLE", "The agent has worked without problems for a day", {})])
        if self.agent is not None:
            self.agent._save_state()


def doctor(files) -> list[tuple[str, bool, str]]:
    """Checks for `iostore_agent doctor`: (name, ok, text). Repairs the files it can, like a start does."""
    out: list[tuple[str, bool, str]] = []
    for kind, what, detail in files.check_and_repair():
        out.append((f"Files: {what}", kind == "repaired", detail))
    cfg_ok = files.registered()
    out.append(("Registered", cfg_ok, files.config().get("name", "") if cfg_ok else "not registered yet"))
    backup_ok = files.identity_backup_ok()
    out.append(("Copy of the identity", backup_ok or not cfg_ok,
                "in backup\\" if backup_ok else ("not needed yet" if not cfg_ok else "missing")))
    health = files.read_health()
    if health:
        age = (_now() - (_parse(health.get("written_utc")) or _now())).total_seconds()
        running = age < MONITOR_SECONDS * 4
        out.append(("Agent running", running,
                    f"version {health.get('version')}, process {health.get('pid')}, checked {int(age)} s ago"
                    if running else f"its last sign of life was {int(age // 60)} minutes ago"))
        parts = health.get("parts") or {}
        down = [k for k, v in parts.items() if not v]
        out.append(("Agent parts", not down, "all running" if not down else "stopped: " + ", ".join(down)))
        out.append(("Connection to the server", health.get("net") == "ok", str(health.get("net"))))
    else:
        out.append(("Agent running", False, "no health.json: the agent has not run yet"))
    out.append(("Events waiting to be sent", True, str(files.outbox_count())))
    return out


def as_json(items) -> str:
    return json.dumps([{"check": n, "ok": ok, "text": t} for n, ok, t in items], indent=2)
