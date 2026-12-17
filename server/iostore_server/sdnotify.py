"""Telling systemd (the Linux service manager) that the server is ready and still healthy.

On the VM the service file says Type=notify and WatchdogSec=: systemd waits for READY=1 before it counts the
server as started, and expects WATCHDOG=1 again and again. The server sends WATCHDOG=1 only after a quick
database read worked, so a server that hangs (its request loop or its database stuck) stops sending, and
systemd ends it and starts it fresh.

Anywhere else (Windows while building, a test run) NOTIFY_SOCKET is not set and nothing is sent.
"""

from __future__ import annotations

import asyncio
import logging
import os
import socket

log = logging.getLogger("iostore.sdnotify")

CHECK_TIMEOUT = 15.0        # seconds a database read may take before it counts as stuck
FAILURES_BEFORE_SILENCE = 3  # after this many failed checks in a row, WATCHDOG=1 is no longer sent


class Notifier:
    def __init__(self):
        addr = os.environ.get("NOTIFY_SOCKET", "")
        if addr.startswith("@"):
            addr = "\0" + addr[1:]          # an abstract socket name
        self.addr = addr
        try:
            usec = int(os.environ.get("WATCHDOG_USEC", "0"))
        except ValueError:
            usec = 0
        # only the process systemd started may send (WATCHDOG_PID, when set, names it)
        pid = os.environ.get("WATCHDOG_PID")
        if pid and pid != str(os.getpid()):
            usec = 0
        self.watchdog_seconds = usec / 1_000_000
        self.failures = 0

    @property
    def enabled(self) -> bool:
        return bool(self.addr) and hasattr(socket, "AF_UNIX")

    def send(self, message: str) -> bool:
        if not self.enabled:
            return False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
                s.connect(self.addr)
                s.sendall(message.encode("utf-8"))
            return True
        except OSError as exc:
            log.warning("Could not tell systemd %r: %s", message, exc)
            return False

    async def watchdog(self, check) -> None:
        """Send WATCHDOG=1 at a third of the watchdog time, after check() (run in a thread) answered."""
        if not self.enabled or self.watchdog_seconds <= 0:
            return
        every = max(1.0, self.watchdog_seconds / 3)
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(every)
            try:
                await asyncio.wait_for(loop.run_in_executor(None, check), CHECK_TIMEOUT)
                self.failures = 0
                self.send("WATCHDOG=1")
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - a failed check only means no WATCHDOG=1 this time
                self.failures += 1
                log.error("Health check for systemd failed (%d in a row): %s", self.failures, exc or type(exc).__name__)
                if self.failures < FAILURES_BEFORE_SILENCE:
                    self.send("WATCHDOG=1")
