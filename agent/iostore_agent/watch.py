"""Watching programs that start on the laptop.

Always:                    "Reset this PC" and Sysprep are stopped when a person (not Windows itself)
                           starts them.
During admin time and the  programs the person opens with admin rights are recorded, and command lines that
10 minutes after it:       turn BitLocker off or pause it are stopped. After the end (when IT's rules close
                           the programs opened with admin rights), a program that still starts with the
                           person's admin rights is stopped too.

Every stop is a red alert (PROGRAM_BLOCKED). The lists come from the server (policy) with each heartbeat.
Remote-support and screen-sharing apps (AnyDesk, UltraViewer, TeamViewer, Quick Assist...) are never stopped.
New programs are found by comparing the list of running processes every 2 seconds (4 when not watching).
"""

from __future__ import annotations

import logging
import re
import threading
import time

from . import changes

log = logging.getLogger("iostore.watch")

SYSTEM_SID = "S-1-5-18"
SERVICE_SIDS = ("S-1-5-18", "S-1-5-19", "S-1-5-20")
CMDLINE_PROGRAMS = {"manage-bde.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe", "powershell_ise.exe"}
QUIET = {"conhost.exe", "consent.exe", "dllhost.exe", "backgroundtaskhost.exe", "runtimebroker.exe"}
MAX_OPENED_EVENTS = 300           # per admin time
BLOCK_REPEAT_SECONDS = 3600       # the same program stopped again within an hour is not reported again


class Watcher:
    def __init__(self, agent, work, actions=None):
        self.agent = agent
        self.work = work
        if actions is None:
            from . import winact  # Windows only
            actions = winact
        self.x = actions
        self.known: dict[int, dict | None] = {}
        self.first = True
        self.opened_paths: set[str] = set()
        self.opened_for = None
        self.opened_count = 0
        self.last_block: dict[str, float] = {}

    def run(self, stop: threading.Event) -> None:
        from .winsys import com
        with com():
            while not stop.is_set():
                watching, _sid = self.work.watching()
                try:
                    self.round()
                except Exception:  # noqa: BLE001 - keep watching whatever happens
                    log.exception("Program watch problem")
                stop.wait(2 if watching else 4)

    # ------------------------------------------------------------------ one round
    def round(self) -> list[dict]:
        """Look at programs that started since the last round. Returns the events made (for tests)."""
        policy = self.work.policy
        watching, sid = self.work.watching()
        session_key = (self.work.state.get("admin") or self.work.state.get("admin_last") or {}).get("started_utc") \
            if watching else None
        if session_key != self.opened_for:
            self.opened_for, self.opened_paths, self.opened_count = session_key, set(), 0
        now_pids = set(self.x.pids())
        for gone in [p for p in self.known if p not in now_pids]:
            del self.known[gone]
        events = []
        for pid in sorted(now_pids - set(self.known)):
            info = self.x.process_info(pid)
            self.known[pid] = info
            if not info or not info.get("name"):
                continue
            ev = self._look(info, policy, watching, sid, pre_existing=self.first)
            if ev:
                events.append(ev)
        self.first = False
        if events:
            self.agent.files.add_events(events)
        return events

    def _look(self, info: dict, policy: dict, watching: bool, sid: str, pre_existing: bool) -> dict | None:
        name = info["name"].lower()
        owner = info.get("sid") or ""
        if owner not in SERVICE_SIDS and name in {n.lower() for n in policy.get("reset_tools") or []}:
            return self._block(info, "resetting the laptop is not allowed", "reset")
        if not watching or pre_existing:
            return None
        if owner not in SERVICE_SIDS and name in CMDLINE_PROGRAMS and policy.get("bitlocker_off"):
            try:
                cmd = self.x.process_cmdline(info["pid"])
            except Exception:  # noqa: BLE001
                cmd = ""
            if cmd and any(re.search(p, cmd, re.IGNORECASE) for p in policy["bitlocker_off"]):
                return self._block(info, "turning BitLocker off is not allowed", "bitlocker", cmd)
        after = self.work.after_admin() if hasattr(self.work, "after_admin") else None
        if after and info.get("elevated") and owner and owner == after.get("sid") and owner != self._me():
            return self._block(info, "admin time has ended", "after_admin_time")
        if info.get("elevated") and owner and owner == sid and name not in QUIET:
            key = (info.get("path") or name).lower()
            if key in self.opened_paths or self.opened_count >= MAX_OPENED_EVENTS:
                return None
            self.opened_paths.add(key)
            self.opened_count += 1
            return changes.event("PROGRAM_OPENED", f"Opened with admin rights: {info.get('path') or name}",
                                 {"name": name, "path": info.get("path"), "admin_time": True})
        return None

    def _me(self) -> str:
        """The account the agent runs as (its own programs are never stopped)."""
        if getattr(self, "_my_sid", None) is None:
            import os
            try:
                self._my_sid = str((self.x.process_info(os.getpid()) or {}).get("sid") or "")
            except Exception:  # noqa: BLE001
                self._my_sid = ""
        return self._my_sid

    def _block(self, info: dict, why: str, kind: str, cmd: str = "") -> dict | None:
        stopped = self.x.stop_process(info["pid"])
        key = (info.get("path") or info["name"]).lower()
        now = time.monotonic()
        if now - self.last_block.get(key, -1e9) < BLOCK_REPEAT_SECONDS:
            return None
        self.last_block[key] = now
        label = info.get("path") or info["name"]
        summary = (f"Stopped {info['name']}: {why}" if stopped
                   else f"Could not stop {info['name']} ({why})")
        log.warning("%s (%s)", summary, label)
        return changes.event("PROGRAM_BLOCKED", summary, {"name": info["name"], "path": info.get("path"), "kind": kind,
                                                          "stopped": stopped, "owner_sid": info.get("sid"),
                                                          "command_line": cmd[:300]})
